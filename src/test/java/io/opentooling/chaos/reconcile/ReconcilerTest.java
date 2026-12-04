package io.opentooling.chaos.reconcile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentooling.chaos.Json;
import io.opentooling.chaos.gremlin.GremlinApi;
import io.opentooling.chaos.gremlin.GremlinApiException;
import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.model.ExperimentSpec;
import io.opentooling.chaos.model.ExperimentStatus;
import io.opentooling.chaos.model.Phase;
import io.opentooling.chaos.policy.AccessChecker;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyConfig;
import io.opentooling.chaos.policy.Target;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

class ReconcilerTest {

  static final Instant NOW = Instant.parse("2026-11-30T10:00:00Z");

  /** The cluster: one experiment, some target objects, and an RBAC rule for access checks. */
  static final class FakeStore implements ExperimentStore {
    Experiment exp;
    final Map<String, String> uids = new HashMap<>(); // "ns/KIND/name" -> uid
    final List<String> events = new ArrayList<>();
    final List<String> asked = new ArrayList<>();
    int statusWrites;
    int failStatusWrite = -1; // fail the n-th status write (1-based)
    boolean deleted;

    @Override
    public Optional<Experiment> getFresh(String namespace, String name) {
      return Optional.ofNullable(deleted ? null : exp);
    }

    @Override
    public void patchStatus(Experiment e, ExperimentStatus status) {
      statusWrites++;
      if (statusWrites == failStatusWrite) {
        throw new IllegalStateException("etcd unavailable");
      }
      exp = exp.withStatus(status.copy());
    }

    @Override
    public void addFinalizer(Experiment e) {
      List<String> f = new ArrayList<>(exp.finalizers());
      f.add(Annotations.FINALIZER);
      exp = new Experiment(exp.namespace(), exp.name(), exp.generation(), exp.deleting(), f, exp.annotations(), exp.spec(), exp.status());
    }

    @Override
    public void removeFinalizer(Experiment e) {
      deleted = true; // deleting with no finalizers left
    }

    @Override
    public Optional<String> uidOf(Target t) {
      return Optional.ofNullable(uids.get(t.namespace() + "/" + t.kind() + "/" + t.name()));
    }

    @Override
    public AccessChecker accessFor(Map<String, String> annotations) {
      String user = annotations.get(Annotations.REQUESTED_BY);
      if (user == null) {
        return null;
      }
      return ns -> {
        asked.add(user + "@" + ns);
        return user.equals("alice") && ns.equals("team-a-stage");
      };
    }

    @Override
    public void event(Experiment e, String type, String reason, String message) {
      events.add(type + " " + reason);
    }
  }

  static final class FakeGremlin implements GremlinApi {
    final List<String> created = new ArrayList<>();
    final List<String> apis = new ArrayList<>();
    final List<String> halted = new ArrayList<>();
    String stage = "Running", lifecycle = "Active";
    GremlinApiException createError;

    @Override
    public String create(String api, JsonNode body) throws GremlinApiException {
      if (createError != null) {
        throw createError;
      }
      created.add(Json.MAPPER.writeValueAsString(body));
      apis.add(api);
      return "attack-1";
    }

    @Override
    public Attack get(String api, String id) {
      return new Attack(stage, lifecycle);
    }

    @Override
    public void halt(String api, String id, String reason) {
      halted.add(id);
    }
  }

  static final String CHECKOUT = "{\"namespace\":\"team-a\",\"kind\":\"DEPLOYMENT\",\"name\":\"checkout\"}";

  FakeStore store;
  FakeGremlin gremlin;
  Instant now;
  Reconciler reconciler;

  @BeforeEach
  void setUp() {
    store = new FakeStore();
    gremlin = new FakeGremlin();
    now = NOW;
    Clock clock = new Clock() {
      @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
      @Override public Clock withZone(java.time.ZoneId zone) { return this; }
      @Override public Instant instant() { return now; }
    };
    Policy policy = new Policy(new PolicyConfig("prod-eu", List.of("chaos-platform"), List.of("openshift-*"),
        Duration.ofMinutes(10), List.of(), 0));
    reconciler = new Reconciler(store, gremlin, policy, Duration.ofSeconds(15), clock);
    store.uids.put("team-a/DEPLOYMENT/checkout", "uid-1");
    store.uids.put("team-a-stage/DEPLOYMENT/checkout", "uid-2");
  }

  static Experiment experiment(String ns, String objects, Map<String, String> annotations) {
    ExperimentSpec spec = new ExperimentSpec();
    spec.experiment = Json.MAPPER.readTree(
        "{\"impactDefinition\":{\"commandType\":\"CPU\"},\"targetDefinition\":{\"strategy\":{\"k8sObjects\":[" + objects + "]}}}");
    return new Experiment(ns, "cpu", 1, false, List.of(), annotations, spec, new ExperimentStatus());
  }

  Reconciler.Result run() throws Exception {
    return reconciler.reconcile(store.exp);
  }

  /** First pass adds the finalizer, second does the work. */
  Reconciler.Result runTwice() throws Exception {
    run();
    return run();
  }

  @Test
  void launchesInOwnNamespace() throws Exception {
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    Reconciler.Result first = run();
    assertTrue(store.exp.finalizers().contains(Annotations.FINALIZER));
    assertEquals(Duration.ofSeconds(1), first.requeueAfter());

    Reconciler.Result r = run();
    ExperimentStatus s = store.exp.status();
    assertEquals(Phase.RUNNING, s.phase);
    assertEquals("attack-1", s.attackId);
    assertEquals("2026-11-30T10:10:00Z", s.haltAt);
    assertEquals("uid-1", s.targets.get(0).uid());
    assertEquals(Duration.ofSeconds(15), r.requeueAfter());
    String body = gremlin.created.get(0);
    assertTrue(body.contains("\"clusterId\":\"prod-eu\"") && body.contains("\"uid\":\"uid-1\""), body);
    assertTrue(store.events.contains("Normal Launched"));
  }

  /** The format the Gremlin web app generates, with no spec.api. */
  static Experiment webAppExperiment(String ns, String deployment) {
    ExperimentSpec spec = new ExperimentSpec();
    spec.experiment = Json.MAPPER.readTree("""
        {"attackConfiguration": {
           "command": {"infraCommandType": "cpu", "infraCommandArgs": {"cliArgs": ["cpu", "-l", "60"]}},
           "sampling": {"type": "Even", "percent": 100},
           "targets": [{"targetingStrategy": {"type": "Kubernetes", "isAll": false,
             "containerSelection": {"selectionType": "ANY", "containerNames": []},
             "names": [{"kind": "DEPLOYMENT", "name": "%s", "namespace": "%s", "owningTeamId": "t"}]}}]},
         "includeNewTargets": true}
        """.formatted(deployment, ns));
    return new Experiment(ns, "web", 1, false, List.of(), Map.of(), spec, new ExperimentStatus());
  }

  @Test
  void runsWhatTheGremlinWebAppGenerates() throws Exception {
    store.exp = webAppExperiment("team-a", "checkout");
    runTwice();
    assertEquals(Phase.RUNNING, store.exp.status().phase);
    assertEquals(List.of("Attacks"), gremlin.apis, "sent to POST /attacks");
    assertEquals("uid-1", store.exp.status().targets.get(0).uid(), "the object was looked up");
    JsonNode sent = Json.MAPPER.readTree(gremlin.created.get(0));
    JsonNode name = sent.path("attackConfiguration").path("targets").get(0).path("targetingStrategy").path("names").get(0);
    assertEquals("prod-eu", name.get("clusterId").asString(), "this cluster's ID filled in");
    assertTrue(sent.get("includeNewTargets").asBoolean());

    setUp();
    store.exp = webAppExperiment("team-a", "nope");
    runTwice();
    assertEquals(Phase.REJECTED, store.exp.status().phase);
    assertTrue(store.exp.status().message.contains("does not exist"), store.exp.status().message);
  }

  @Test
  void crossNamespaceNeedsARecordedRequesterWithAccess() throws Exception {
    String objects = CHECKOUT + ",{\"namespace\":\"team-a-stage\",\"kind\":\"DEPLOYMENT\",\"name\":\"checkout\"}";

    store.exp = experiment("team-a", objects, Map.of()); // webhook bypassed: no requester
    runTwice();
    assertEquals(Phase.REJECTED, store.exp.status().phase);
    assertTrue(gremlin.created.isEmpty());

    store.exp = experiment("team-a", objects, Map.of(Annotations.REQUESTED_BY, "alice"));
    runTwice();
    assertEquals(Phase.RUNNING, store.exp.status().phase);
    assertEquals(List.of("alice@team-a-stage"), store.asked);

    store.exp = experiment("team-a", objects, Map.of(Annotations.REQUESTED_BY, "bob"));
    runTwice();
    assertEquals(Phase.REJECTED, store.exp.status().phase);
    assertTrue(store.exp.status().message.contains("team-a-stage"), store.exp.status().message);
  }

  @Test
  void missingOrMismatchedTargetIsRejected() throws Exception {
    store.exp = experiment("team-a", "{\"namespace\":\"team-a\",\"kind\":\"DEPLOYMENT\",\"name\":\"nope\"}", Map.of());
    runTwice();
    assertEquals(Phase.REJECTED, store.exp.status().phase);
    assertTrue(store.exp.status().message.contains("does not exist"));
    assertTrue(store.events.contains("Warning TargetNotFound"));

    store.exp = experiment("team-a", "{\"namespace\":\"team-a\",\"kind\":\"DEPLOYMENT\",\"name\":\"checkout\",\"uid\":\"someone-elses\"}", Map.of());
    runTwice();
    assertEquals(Phase.REJECTED, store.exp.status().phase);
    assertTrue(store.exp.status().message.contains("has uid uid-1"), store.exp.status().message);
  }

  @Test
  void privilegedNamespaceSkipsTenantRules() throws Exception {
    store.exp = experiment("chaos-platform", "{\"namespace\":\"openshift-ingress\",\"kind\":\"DEPLOYMENT\",\"name\":\"router-default\"}", Map.of());
    runTwice();
    assertEquals(Phase.RUNNING, store.exp.status().phase);
    assertTrue(store.exp.status().privileged);
  }

  @Test
  void watchesToCompletion() throws Exception {
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    runTwice();
    gremlin.stage = "Distributed";
    run();
    assertEquals("Distributed", store.exp.status().stage);
    assertEquals(Phase.RUNNING, store.exp.status().phase);

    gremlin.stage = "Successful";
    gremlin.lifecycle = "Complete";
    Reconciler.Result r = run();
    assertEquals(Phase.SUCCEEDED, store.exp.status().phase);
    assertNotNull(store.exp.status().finishedAt);
    assertNull(r.requeueAfter());
    run(); // terminal: nothing more happens
    assertEquals(1, gremlin.created.size());
    assertTrue(gremlin.halted.isEmpty());
  }

  @Test
  void maxDurationAndSpecHalt() throws Exception {
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    runTwice();
    now = NOW.plus(Duration.ofMinutes(11));
    run();
    assertEquals(Phase.HALTED, store.exp.status().phase);
    assertEquals(List.of("attack-1"), gremlin.halted);

    setUp();
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    runTwice();
    store.exp.spec().halt = true;
    run();
    assertEquals(Phase.HALTED, store.exp.status().phase);
    assertTrue(store.exp.status().message.contains("spec.halt"));
  }

  @Test
  void pollIsShortenedToTheHaltTime() throws Exception {
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    runTwice();
    now = NOW.plus(Duration.ofMinutes(9).plusSeconds(55));
    assertEquals(Duration.ofSeconds(5), run().requeueAfter());
  }

  @Test
  void deletionHaltsTheAttack() throws Exception {
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    runTwice();
    Experiment e = store.exp;
    store.exp = new Experiment(e.namespace(), e.name(), e.generation() + 1, true, e.finalizers(), e.annotations(), e.spec(), e.status());
    run();
    assertEquals(List.of("attack-1"), gremlin.halted);
    assertTrue(store.deleted);
  }

  @Test
  void anAttackThatCannotBeRecordedIsHalted() throws Exception {
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    run();
    store.failStatusWrite = 2; // the Running write, after Gremlin accepted the attack
    assertThrows(IllegalStateException.class, this::run);
    assertEquals(List.of("attack-1"), gremlin.halted);

    // The next pass finds a launch with no attack ID and reports it rather than relaunching.
    run();
    assertEquals(Phase.FAILED, store.exp.status().phase);
    assertEquals(1, gremlin.created.size());
  }

  @Test
  void gremlinErrors() throws Exception {
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    gremlin.createError = new GremlinApiException(400, "bad impact");
    runTwice();
    assertEquals(Phase.FAILED, store.exp.status().phase);
    assertTrue(store.exp.status().message.contains("bad impact"));

    setUp();
    store.exp = experiment("team-a", CHECKOUT, Map.of());
    gremlin.createError = new GremlinApiException(503, "maintenance");
    run();
    assertThrows(GremlinApiException.class, this::run);
    assertEquals(Phase.PENDING, store.exp.status().phase);
  }

  @Test
  void workQueueDedupesAndBacksOff() throws Exception {
    Instant[] t = {NOW};
    Clock clock = new Clock() {
      @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
      @Override public Clock withZone(java.time.ZoneId zone) { return this; }
      @Override public Instant instant() { return t[0]; }
    };
    WorkQueue q = new WorkQueue(clock);
    q.addAfter("a", Duration.ofSeconds(30));
    q.add("a"); // brought forward
    q.addAfter("a", Duration.ofSeconds(60)); // later: ignored
    assertEquals(1, q.size());
    assertEquals("a", q.poll());
    assertNull(q.poll(), "superseded entries are skipped");

    q.retry("b");
    assertNull(q.poll());
    t[0] = NOW.plusSeconds(1);
    assertEquals("b", q.poll());
    q.retry("b");
    t[0] = NOW.plusSeconds(2);
    assertNull(q.poll(), "second failure waits 2s");
    t[0] = NOW.plusSeconds(3);
    assertEquals("b", q.poll());
  }
}
