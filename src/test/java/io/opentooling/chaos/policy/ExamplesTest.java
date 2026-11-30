package io.opentooling.chaos.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.opentooling.chaos.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** Every example in examples/ is admitted by a policy like the chart's CI values. */
class ExamplesTest {

  @Test
  void examplesAreAdmitted() throws Exception {
    Policy policy = new Policy(new PolicyConfig("ci-cluster", List.of("chaos-platform"),
        List.of("openshift-*", "kube-*", "default", "gremlin"), Duration.ofMinutes(30), List.of("CPU", "Latency"), 100));
    List<Path> files;
    try (Stream<Path> s = Files.list(Path.of("examples"))) {
      files = s.filter(p -> p.toString().endsWith(".json")).sorted().toList();
    }
    assertFalse(files.isEmpty(), "no examples found");
    for (Path f : files) {
      JsonNode obj = Json.MAPPER.readTree(Files.readString(f));
      JsonNode spec = obj.path("spec");
      Decision d = policy.evaluate(
          new Policy.Request(obj.path("metadata").path("namespace").asString(), spec.path("api").asString(null),
              spec.get("experiment"), Durations.parse(spec.path("maxDuration").asString(null))),
          ns -> ns.equals("team-a-stage"));
      assertEquals(obj.path("metadata").path("namespace").asString().equals("chaos-platform"), d.privileged(), f.toString());
    }
  }
}
