package io.opentooling.chaos.it;

import static io.opentooling.chaos.it.Support.await;
import static io.opentooling.chaos.it.Support.cpuAttack;
import static io.opentooling.chaos.it.Support.deployment;
import static io.opentooling.chaos.it.Support.experiment;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.dsl.base.PatchContext;
import io.fabric8.kubernetes.client.dsl.base.PatchType;
import io.fabric8.kubernetes.client.server.mock.EnableKubernetesMockClient;
import io.opentooling.chaos.kube.ExperimentController;
import io.opentooling.chaos.kube.KubernetesExperimentStore;
import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.model.GremlinExperiment;
import io.opentooling.chaos.model.Phase;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyConfig;
import io.opentooling.chaos.reconcile.Reconciler;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * The whole controller (informer, work queue, reconciler, store) against fabric8's mock API server,
 * with a fake Gremlin: experiments go from creation to a running attack, are halted and deleted.
 */
@EnableKubernetesMockClient(crud = true)
class ExperimentControllerIT {

  static KubernetesClient client;
  static final Duration WAIT = Duration.ofSeconds(20);

  Support.FakeGremlin gremlin;
  ExperimentController controller;

  @BeforeAll
  static void cluster() {
    Support.installCrd(client);
    client.resource(deployment("team-a", "checkout")).create();
  }

  @BeforeEach
  void start() {
    gremlin = new Support.FakeGremlin();
    Policy policy = new Policy(new PolicyConfig("it-cluster", List.of("chaos-platform"), List.of("kube-*"),
        Duration.ofMinutes(10), List.of(), 0));
    Reconciler reconciler = new Reconciler(new KubernetesExperimentStore(client), gremlin, policy,
        Duration.ofMillis(200), Clock.systemUTC());
    controller = new ExperimentController(client, reconciler, false, "chaos-operator", "it");
    controller.start();
  }

  @AfterEach
  void stop() {
    controller.stop();
  }

  GremlinExperiment get(String name) {
    return client.resources(GremlinExperiment.class).inNamespace("team-a").withName(name).get();
  }

  GremlinExperiment awaitPhase(String name, String phase) {
    return await(name + " to be " + phase, WAIT, () -> get(name),
        gx -> gx.getStatus() != null && phase.equals(gx.getStatus().phase));
  }

  @Test
  void runsAnAttackToCompletion() {
    String uid = client.apps().deployments().inNamespace("team-a").withName("checkout").get().getMetadata().getUid();
    client.resource(experiment("team-a", "complete", cpuAttack("team-a", "DEPLOYMENT", "checkout"), Map.of())).create();

    GremlinExperiment gx = awaitPhase("complete", Phase.RUNNING);
    assertEquals("attack-1", gx.getStatus().attackId);
    assertEquals(uid, gx.getStatus().targets.get(0).uid());
    assertTrue(gx.getMetadata().getFinalizers().contains(Annotations.FINALIZER));
    JsonNode sent = gremlin.created.get(0).path("targetDefinition").path("strategy").path("k8sObjects").get(0);
    assertEquals("it-cluster", sent.get("clusterId").asString());
    assertEquals(uid, sent.get("uid").asString());

    gremlin.stage = "Successful";
    gremlin.lifecycle = "Complete";
    gx = awaitPhase("complete", Phase.SUCCEEDED);
    assertEquals("Successful", gx.getStatus().stage);
    assertTrue(gremlin.halted.isEmpty());
  }

  @Test
  void runsTheGremlinWebAppFormat() {
    String webApp = """
        {"attackConfiguration": {
           "command": {"infraCommandType": "cpu", "infraCommandArgs": {"cliArgs": ["cpu", "-l", "60"]}},
           "sampling": {"type": "Even", "percent": 100},
           "targets": [{"targetingStrategy": {"type": "Kubernetes", "isAll": false,
             "names": [{"kind": "DEPLOYMENT", "name": "checkout", "namespace": "team-a", "owningTeamId": "t"}]}}]},
         "includeNewTargets": true}
        """;
    client.resource(experiment("team-a", "web-app", webApp, Map.of())).create();
    GremlinExperiment gx = awaitPhase("web-app", Phase.RUNNING);
    assertEquals("Attacks", gremlin.apis.get(gremlin.apis.size() - 1));
    assertEquals("it-cluster", gremlin.created.get(gremlin.created.size() - 1).path("attackConfiguration").path("targets")
        .get(0).path("targetingStrategy").path("names").get(0).get("clusterId").asString());
    // Every target is the named Deployment. (Not a count: fabric8's mock server applies merge
    // patches with Jackson's updating reader, which appends to lists where a real API server
    // replaces them; the k3s test checks the exact list on a real one.)
    assertTrue(gx.getStatus().targets.stream().allMatch(t -> "team-a".equals(t.namespace()) && "checkout".equals(t.name())),
        String.valueOf(gx.getStatus().targets));
  }

  @Test
  void specHaltStopsTheAttack() {
    client.resource(experiment("team-a", "halt", cpuAttack("team-a", "DEPLOYMENT", "checkout"), Map.of())).create();
    String attack = awaitPhase("halt", Phase.RUNNING).getStatus().attackId;

    // A merge patch, as kubectl patch sends: no resourceVersion, so no conflict with the
    // operator writing the status at the same moment.
    client.resources(GremlinExperiment.class).inNamespace("team-a").withName("halt")
        .patch(PatchContext.of(PatchType.JSON_MERGE), "{\"spec\":{\"halt\":true}}");
    GremlinExperiment gx = awaitPhase("halt", Phase.HALTED);
    assertTrue(gx.getStatus().message.contains("spec.halt"), gx.getStatus().message);
    assertEquals(List.of(attack), gremlin.halted);
  }

  @Test
  void deletingARunningExperimentHaltsItsAttackFirst() {
    client.resource(experiment("team-a", "delete", cpuAttack("team-a", "DEPLOYMENT", "checkout"), Map.of())).create();
    String attack = awaitPhase("delete", Phase.RUNNING).getStatus().attackId;

    client.resources(GremlinExperiment.class).inNamespace("team-a").withName("delete").delete();
    await("delete to be gone", WAIT, () -> get("delete") == null ? "gone" : "present", "gone"::equals);
    assertEquals(List.of(attack), gremlin.halted);
  }

  @Test
  void anotherTeamsNamespaceIsRejectedWithoutARecordedRequester() {
    client.resource(experiment("team-a", "reject",
        cpuAttack("team-a", "DEPLOYMENT", "checkout", "team-b", "DEPLOYMENT", "checkout"), Map.of())).create();
    GremlinExperiment gx = awaitPhase("reject", Phase.REJECTED);
    assertTrue(gx.getStatus().message.contains("team-b"), gx.getStatus().message);
    assertTrue(gremlin.created.isEmpty());
    assertTrue(client.v1().events().inNamespace("team-a").list().getItems().stream()
        .anyMatch(e -> "PolicyDenied".equals(e.getReason()) && "reject".equals(e.getInvolvedObject().getName())));
  }

  @Test
  void aMissingTargetIsRejected() {
    client.resource(experiment("team-a", "missing", cpuAttack("team-a", "STATEFULSET", "nope"), Map.of())).create();
    GremlinExperiment gx = awaitPhase("missing", Phase.REJECTED);
    assertTrue(gx.getStatus().message.contains("does not exist"), gx.getStatus().message);
  }
}
