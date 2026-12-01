package io.opentooling.chaos.it;

import static io.opentooling.chaos.it.Support.cpuAttack;
import static io.opentooling.chaos.it.Support.deployment;
import static io.opentooling.chaos.it.Support.experiment;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.fabric8.kubernetes.api.model.Event;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.server.mock.EnableKubernetesMockClient;
import io.opentooling.chaos.kube.KubernetesExperimentStore;
import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.model.ExperimentStatus;
import io.opentooling.chaos.model.GremlinExperiment;
import io.opentooling.chaos.model.Phase;
import io.opentooling.chaos.model.TargetRef;
import io.opentooling.chaos.policy.Target;
import io.opentooling.chaos.reconcile.Experiment;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The operator's Kubernetes reads and writes, against fabric8's mock API server in CRUD mode. */
@EnableKubernetesMockClient(crud = true)
class KubernetesExperimentStoreIT {

  static KubernetesClient client;

  KubernetesExperimentStore store() {
    return new KubernetesExperimentStore(client);
  }

  @BeforeAll
  static void crd() {
    // The chart's CRD, so the mock serves the status subresource as a real API server does.
    Support.installCrd(client);
  }

  GremlinExperiment create(String name) {
    return client.resource(experiment("team-a", name, cpuAttack("team-a", "DEPLOYMENT", "checkout"), Map.of())).create();
  }

  @Test
  void statusIsWrittenToTheSubresourceAndKeepsTheSpec() {
    Experiment exp = KubernetesExperimentStore.view(create("status"));
    ExperimentStatus s = new ExperimentStatus();
    s.phase = Phase.RUNNING;
    s.attackId = "attack-9";
    s.targets = List.of(new TargetRef("team-a", "DEPLOYMENT", "checkout", "uid-1"));
    store().patchStatus(exp, s);

    GremlinExperiment back = client.resources(GremlinExperiment.class).inNamespace("team-a").withName("status").get();
    assertEquals(Phase.RUNNING, back.getStatus().phase);
    assertEquals("attack-9", back.getStatus().attackId);
    assertEquals("uid-1", back.getStatus().targets.get(0).uid());
    assertEquals("CPU", back.getSpec().experiment.path("impactDefinition").path("commandType").asString());

    // A second write merges: fields it leaves out are kept.
    ExperimentStatus stage = new ExperimentStatus();
    stage.stage = "Distributed";
    store().patchStatus(exp, stage);
    back = client.resources(GremlinExperiment.class).inNamespace("team-a").withName("status").get();
    assertEquals("Distributed", back.getStatus().stage);
    assertEquals("attack-9", back.getStatus().attackId);

    Optional<Experiment> fresh = store().getFresh("team-a", "status");
    assertEquals("attack-9", fresh.orElseThrow().status().attackId);
    assertTrue(store().getFresh("team-a", "nope").isEmpty());
  }

  @Test
  void finalizerIsAddedOnceAndRemovingItLetsDeletionFinish() {
    Experiment exp = KubernetesExperimentStore.view(create("finalizer"));
    store().addFinalizer(exp);
    store().addFinalizer(exp);
    GremlinExperiment gx = client.resources(GremlinExperiment.class).inNamespace("team-a").withName("finalizer").get();
    assertEquals(List.of(Annotations.FINALIZER), gx.getMetadata().getFinalizers());

    client.resource(gx).delete();
    gx = client.resources(GremlinExperiment.class).inNamespace("team-a").withName("finalizer").get();
    assertNotNull(gx, "held by the finalizer");
    assertTrue(KubernetesExperimentStore.view(gx).deleting());

    store().removeFinalizer(KubernetesExperimentStore.view(gx));
    assertNull(client.resources(GremlinExperiment.class).inNamespace("team-a").withName("finalizer").get());
    store().removeFinalizer(KubernetesExperimentStore.view(gx)); // already gone: no error
  }

  @Test
  void targetsResolveToTheLiveObjectsUid() {
    String uid = client.resource(deployment("team-a", "checkout")).create().getMetadata().getUid();
    assertNotNull(uid);
    assertEquals(Optional.of(uid), store().uidOf(new Target("team-a", "DEPLOYMENT", "checkout", null)));
    assertEquals(Optional.empty(), store().uidOf(new Target("team-b", "DEPLOYMENT", "checkout", null)),
        "same name in another namespace is a different object");
    assertEquals(Optional.empty(), store().uidOf(new Target("team-a", "ROLLOUT", "checkout", null)),
        "a kind the cluster does not serve is not found");
  }

  @Test
  void requesterIsReadFromTheAnnotations() {
    assertNull(store().accessFor(Map.of()));
    assertNotNull(store().accessFor(Map.of(Annotations.REQUESTED_BY, "alice", Annotations.REQUESTER_GROUPS, "[\"team-a\"]")));
  }

  @Test
  void eventsAreRecordedOnTheExperiment() {
    Experiment exp = KubernetesExperimentStore.view(create("events"));
    store().event(exp, "Warning", "PolicyDenied", "nope");
    List<Event> events = client.v1().events().inNamespace("team-a").list().getItems();
    Event e = events.stream().filter(x -> "PolicyDenied".equals(x.getReason())).findFirst().orElseThrow();
    assertEquals("events", e.getInvolvedObject().getName());
    assertEquals("GremlinExperiment", e.getInvolvedObject().getKind());
    assertEquals("Warning", e.getType());
    assertFalse(e.getMetadata().getName().isEmpty());
  }
}
