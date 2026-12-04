package io.opentooling.chaos.e2e;

import static io.opentooling.chaos.e2e.Support.cpuAttack;
import static io.opentooling.chaos.e2e.Support.deployment;
import static io.opentooling.chaos.e2e.Support.experiment;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.fabric8.kubernetes.api.model.NamespaceBuilder;
import io.fabric8.kubernetes.api.model.rbac.ClusterRoleBuilder;
import io.fabric8.kubernetes.api.model.rbac.RoleBindingBuilder;
import io.fabric8.kubernetes.client.Config;
import io.fabric8.kubernetes.client.ConfigBuilder;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.dsl.base.PatchContext;
import io.fabric8.kubernetes.client.dsl.base.PatchType;
import io.fabric8.kubernetes.client.KubernetesClientBuilder;
import io.fabric8.kubernetes.client.KubernetesClientException;
import io.opentooling.chaos.Json;
import io.opentooling.chaos.admission.Admission;
import io.opentooling.chaos.kube.ExperimentController;
import io.opentooling.chaos.kube.KubernetesExperimentStore;
import io.opentooling.chaos.kube.SubjectAccessReviewChecker;
import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.model.ExperimentStatus;
import io.opentooling.chaos.model.GremlinExperiment;
import io.opentooling.chaos.model.Phase;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyConfig;
import io.opentooling.chaos.reconcile.Reconciler;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.k3s.K3sContainer;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.databind.node.ObjectNode;

/**
 * End to end on a real API server (k3s): the chart's CRD with its validation, real RBAC deciding
 * the tenancy boundary through SubjectAccessReviews, and the operator running experiments.
 *
 * <p>Tenants: alice can edit team-a and team-a-stage; bob can edit team-a only. They get
 * GremlinExperiment access the way the chart grants it: a ClusterRole aggregated into the
 * built-in edit role.
 */
class K3sEndToEndTest {

  static final Duration WAIT = Duration.ofSeconds(60);
  static final List<String> AUTHENTICATED = List.of("system:authenticated");

  static K3sContainer k3s;
  static Config adminConfig;
  static KubernetesClient admin;

  @BeforeAll
  static void cluster() {
    k3s = new K3sContainer(DockerImageName.parse(System.getProperty("chaos.k3sImage", "rancher/k3s:v1.37.2-k3s1")));
    k3s.start();
    adminConfig = Config.fromKubeconfig(k3s.getKubeConfigYaml());
    admin = new KubernetesClientBuilder().withConfig(adminConfig).build();

    Support.installCrd(admin);
    admin.apiextensions().v1().customResourceDefinitions().withName("gremlinexperiments.chaos.opentooling.io")
        .waitUntilCondition(crd -> crd != null && crd.getStatus() != null && crd.getStatus().getConditions().stream()
            .anyMatch(c -> "Established".equals(c.getType()) && "True".equals(c.getStatus())), 60, TimeUnit.SECONDS);

    for (String ns : List.of("team-a", "team-a-stage", "team-b")) {
      admin.resource(new NamespaceBuilder().withNewMetadata().withName(ns).endMetadata().build()).create();
    }

    // As templates/rbac.yaml in the chart (tenantRoles.aggregate=true).
    admin.resource(new ClusterRoleBuilder()
        .withNewMetadata().withName("chaos-operator-experiments-edit")
          .addToLabels("rbac.authorization.k8s.io/aggregate-to-admin", "true")
          .addToLabels("rbac.authorization.k8s.io/aggregate-to-edit", "true")
        .endMetadata()
        .addNewRule().withApiGroups("chaos.opentooling.io").withResources("gremlinexperiments")
          .withVerbs("create", "delete", "deletecollection", "get", "list", "patch", "update", "watch").endRule()
        .build()).create();
    bindEdit("alice", "team-a");
    bindEdit("alice", "team-a-stage");
    bindEdit("bob", "team-a");

    // Role aggregation is asynchronous: wait until it has reached the edit role.
    SubjectAccessReviewChecker alice = new SubjectAccessReviewChecker(admin, "alice", null, AUTHENTICATED, null);
    Support.await("the tenant role to aggregate into edit", WAIT, () -> alice.canTarget("team-a"), Boolean::booleanValue);
  }

  static void bindEdit(String user, String namespace) {
    admin.resource(new RoleBindingBuilder()
        .withNewMetadata().withName(user + "-edit").withNamespace(namespace).endMetadata()
        .withNewRoleRef().withApiGroup("rbac.authorization.k8s.io").withKind("ClusterRole").withName("edit").endRoleRef()
        .addNewSubject().withApiGroup("rbac.authorization.k8s.io").withKind("User").withName(user).endSubject()
        .build()).create();
  }

  @AfterAll
  static void stop() {
    if (admin != null) {
      admin.close();
    }
    if (k3s != null) {
      k3s.stop();
    }
  }

  static KubernetesClient as(String user) {
    return new KubernetesClientBuilder().withConfig(new ConfigBuilder(adminConfig)
        .withImpersonateUsername(user).withImpersonateGroups("system:authenticated").build()).build();
  }

  static Policy policy() {
    return new Policy(new PolicyConfig("e2e-cluster", List.of("chaos-platform"), List.of("kube-*"),
        Duration.ofMinutes(10), List.of(), 0));
  }

  static int code(Runnable r) {
    return assertThrows(KubernetesClientException.class, r::run).getCode();
  }

  @Test
  void theCrdRejectsWhatTheApiDoesNotAllow() {
    GremlinExperiment badApi = experiment("team-a", "bad-api", cpuAttack("team-a", "POD", "x"), Map.of());
    badApi.getSpec().api = "Bogus";
    assertEquals(422, code(() -> admin.resource(badApi).create()));

    GremlinExperiment badDuration = experiment("team-a", "bad-duration", cpuAttack("team-a", "POD", "x"), Map.of());
    badDuration.getSpec().maxDuration = "five minutes";
    assertEquals(422, code(() -> admin.resource(badDuration).create()));

    GremlinExperiment ok = experiment("team-a", "immutable", cpuAttack("team-a", "POD", "x"), Map.of());
    ok.getSpec().maxDuration = "5m";
    admin.resource(ok).create();
    assertEquals(422, code(() -> admin.resources(GremlinExperiment.class).inNamespace("team-a").withName("immutable")
        .edit(gx -> {
          gx.getSpec().maxDuration = "50m";
          return gx;
        })), "spec.maxDuration is immutable (CEL transition rule)");
    admin.resource(ok).delete();
  }

  @Test
  void rbacDecidesWhichNamespacesATeamMayTarget() {
    SubjectAccessReviewChecker alice = new SubjectAccessReviewChecker(admin, "alice", null, AUTHENTICATED, null);
    SubjectAccessReviewChecker bob = new SubjectAccessReviewChecker(admin, "bob", null, AUTHENTICATED, null);
    assertTrue(alice.canTarget("team-a-stage"));
    assertFalse(alice.canTarget("team-b"));
    assertTrue(bob.canTarget("team-a"));
    assertFalse(bob.canTarget("team-a-stage"));

    // The admission webhook's decision, with the real access checks behind it.
    Admission admission = new Admission(policy(),
        (user, uid, groups, extra) -> new SubjectAccessReviewChecker(admin, user, uid, groups, extra), "operator");
    String twoNamespaces = cpuAttack("team-a", "DEPLOYMENT", "orders", "team-a-stage", "DEPLOYMENT", "orders");
    assertTrue(admission.admit(request("alice", twoNamespaces)).allowed());
    Admission.Result refused = admission.admit(request("bob", twoNamespaces));
    assertFalse(refused.allowed());
    assertTrue(refused.message().contains("team-a-stage"), refused.message());
  }

  static ObjectNode request(String user, String experimentJson) {
    ObjectNode r = Json.MAPPER.createObjectNode();
    r.put("uid", "e2e").put("operation", "CREATE").put("namespace", "team-a");
    ObjectNode ui = r.putObject("userInfo");
    ui.put("username", user);
    ui.putArray("groups").add("system:authenticated");
    ObjectNode obj = r.putObject("object");
    obj.putObject("metadata").put("name", "x").put("namespace", "team-a");
    obj.putObject("spec").set("experiment", Json.MAPPER.readTree(experimentJson));
    return r;
  }

  @Test
  void tenantsCanRunExperimentsInTheirNamespaceButNotWriteStatusOrGoElsewhere() {
    try (KubernetesClient bob = as("bob")) {
      GremlinExperiment mine = bob.resource(
          experiment("team-a", "bobs", cpuAttack("team-a", "POD", "x"), Map.of())).create();
      assertEquals("bobs", mine.getMetadata().getName());

      ExperimentStatus forged = new ExperimentStatus();
      forged.phase = Phase.SUCCEEDED;
      mine.setStatus(forged);
      mine.getMetadata().setResourceVersion(null);
      assertEquals(403, code(() -> bob.resource(mine).patchStatus()), "tenants cannot fake a status");

      assertEquals(403, code(() -> bob.resource(
          experiment("team-b", "elsewhere", cpuAttack("team-b", "POD", "x"), Map.of())).create()));
      admin.resource(mine).delete();
    }
  }

  @Test
  void theOperatorRunsHaltsAndCleansUpExperiments() {
    String ordersA = admin.resource(deployment("team-a", "orders")).create().getMetadata().getUid();
    String ordersStage = admin.resource(deployment("team-a-stage", "orders")).create().getMetadata().getUid();

    Support.FakeGremlin gremlin = new Support.FakeGremlin();
    Reconciler reconciler = new Reconciler(new KubernetesExperimentStore(admin), gremlin, policy(),
        Duration.ofMillis(500), Clock.systemUTC());
    ExperimentController controller = new ExperimentController(admin, reconciler, false, "default", "e2e");
    controller.start();
    try {
      // Alice may use team-a-stage, so her experiment from team-a may target it. The annotations
      // are what the admission webhook records.
      Map<String, String> byAlice = Map.of(Annotations.REQUESTED_BY, "alice", Annotations.REQUESTER_GROUPS, "[\"system:authenticated\"]");
      admin.resource(experiment("team-a", "orders",
          cpuAttack("team-a", "DEPLOYMENT", "orders", "team-a-stage", "DEPLOYMENT", "orders"), byAlice)).create();
      GremlinExperiment gx = awaitPhase("orders to run", WAIT, () -> get("orders"), Phase.RUNNING);

      // The status survived the CRD's schema (nothing pruned), and the targets are pinned to the
      // real objects.
      assertEquals("attack-1", gx.getStatus().attackId);
      assertEquals(List.of(ordersA, ordersStage), gx.getStatus().targets.stream().map(t -> t.uid()).toList());
      assertEquals("Running", gx.getStatus().conditions.get(0).reason);
      assertTrue(gx.getStatus().haltAt != null && gx.getStatus().startedAt != null);
      assertEquals("e2e-cluster", gremlin.created.get(0).path("targetDefinition").path("strategy").path("k8sObjects")
          .get(1).get("clusterId").asString());

      // A merge patch, as kubectl patch sends: no resourceVersion, so no conflict with the
      // operator writing the status at the same moment.
      admin.resources(GremlinExperiment.class).inNamespace("team-a").withName("orders")
          .patch(PatchContext.of(PatchType.JSON_MERGE), "{\"spec\":{\"halt\":true}}");
      awaitPhase("orders to halt", WAIT, () -> get("orders"), Phase.HALTED);
      assertEquals(List.of("attack-1"), gremlin.halted);

      // Bob may not use team-a-stage: the operator refuses, even though the object exists.
      admin.resource(experiment("team-a", "bobs-orders",
          cpuAttack("team-a-stage", "DEPLOYMENT", "orders"), Map.of(Annotations.REQUESTED_BY, "bob"))).create();
      GremlinExperiment refused = awaitPhase("bobs-orders to be rejected", WAIT, () -> get("bobs-orders"), Phase.REJECTED);
      assertTrue(refused.getStatus().message.contains("team-a-stage"), refused.getStatus().message);
      assertEquals(1, gremlin.created.size());

      admin.resources(GremlinExperiment.class).inNamespace("team-a").withName("orders").delete();
      Support.await("orders to be deleted", WAIT, () -> get("orders") == null ? "gone" : "present", "gone"::equals);
    } finally {
      controller.stop();
    }
  }

  static GremlinExperiment get(String name) {
    return admin.resources(GremlinExperiment.class).inNamespace("team-a").withName(name).get();
  }

  static GremlinExperiment awaitPhase(String what, Duration timeout, java.util.function.Supplier<GremlinExperiment> get, String phase) {
    return Support.await(what, timeout, get, gx -> gx.getStatus() != null && phase.equals(gx.getStatus().phase));
  }
}
