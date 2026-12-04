package io.opentooling.chaos.e2e;

import io.fabric8.kubernetes.api.model.apiextensions.v1.CustomResourceDefinition;
import io.fabric8.kubernetes.api.model.apps.Deployment;
import io.fabric8.kubernetes.api.model.apps.DeploymentBuilder;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.opentooling.chaos.Json;
import io.opentooling.chaos.gremlin.GremlinApi;
import io.opentooling.chaos.model.ExperimentSpec;
import io.opentooling.chaos.model.GremlinExperiment;
import io.fabric8.kubernetes.api.model.ObjectMeta;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;
import java.util.function.Supplier;
import tools.jackson.databind.JsonNode;

/** Shared by the tests in this suite. */
final class Support {

  /** The CRD the chart installs, read from the chart itself. */
  static Path crdFile() {
    return Path.of(System.getProperty("chaos.repoDir", "."), "charts", "chaos-operator", "crds",
        "chaos.opentooling.io_gremlinexperiments.yaml");
  }

  static CustomResourceDefinition installCrd(KubernetesClient client) {
    CustomResourceDefinition crd =
        client.apiextensions().v1().customResourceDefinitions().load(crdFile().toFile()).item();
    return client.resource(crd).create();
  }

  /** A Gremlin that records what it is asked and answers with a settable stage. */
  static final class FakeGremlin implements GremlinApi {
    final List<JsonNode> created = new CopyOnWriteArrayList<>();
    final List<String> apis = new CopyOnWriteArrayList<>();
    final List<String> halted = new CopyOnWriteArrayList<>();
    volatile String stage = "Running";
    volatile String lifecycle = "Active";

    @Override
    public String create(String api, JsonNode body) {
      created.add(body);
      apis.add(api);
      return "attack-" + created.size();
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

  /** Polls until the condition holds, or fails with what was last seen. */
  static <T> T await(String what, Duration timeout, Supplier<T> get, Predicate<T> done) {
    Instant deadline = Instant.now().plus(timeout);
    T last = null;
    while (Instant.now().isBefore(deadline)) {
      last = get.get();
      if (last != null && done.test(last)) {
        return last;
      }
      try {
        Thread.sleep(200);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        break;
      }
    }
    throw new AssertionError("timed out waiting for " + what + "; last saw " + last);
  }

  static Deployment deployment(String namespace, String name) {
    return new DeploymentBuilder()
        .withNewMetadata().withNamespace(namespace).withName(name).endMetadata()
        .withNewSpec()
          .withReplicas(0)
          .withNewSelector().addToMatchLabels("app", name).endSelector()
          .withNewTemplate()
            .withNewMetadata().addToLabels("app", name).endMetadata()
            .withNewSpec().addNewContainer().withName("app").withImage("registry.k8s.io/pause:3.10").endContainer().endSpec()
          .endTemplate()
        .endSpec()
        .build();
  }

  /** A GremlinExperiment with the given experiment JSON and annotations. */
  static GremlinExperiment experiment(String namespace, String name, String experimentJson, Map<String, String> annotations) {
    GremlinExperiment gx = new GremlinExperiment();
    ObjectMeta meta = new ObjectMeta();
    meta.setNamespace(namespace);
    meta.setName(name);
    meta.setAnnotations(annotations);
    gx.setMetadata(meta);
    ExperimentSpec spec = new ExperimentSpec();
    spec.experiment = Json.MAPPER.readTree(experimentJson);
    gx.setSpec(spec);
    return gx;
  }

  /** A CPU attack on the objects given as {namespace, kind, name} triples. */
  static String cpuAttack(String... nsKindName) {
    StringBuilder objects = new StringBuilder();
    for (int i = 0; i < nsKindName.length; i += 3) {
      if (i > 0) {
        objects.append(',');
      }
      objects.append("{\"namespace\":\"").append(nsKindName[i]).append("\",\"kind\":\"").append(nsKindName[i + 1])
          .append("\",\"name\":\"").append(nsKindName[i + 2]).append("\"}");
    }
    return "{\"impactDefinition\":{\"commandType\":\"CPU\",\"commandArgs\":{\"cliArgs\":[\"cpu\",\"-l\",\"60\"],\"length\":60}},"
        + "\"targetDefinition\":{\"strategy\":{\"k8sObjects\":[" + objects + "],\"percentage\":50}}}";
  }

  private Support() {}
}
