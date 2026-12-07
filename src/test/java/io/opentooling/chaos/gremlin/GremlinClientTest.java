package io.opentooling.chaos.gremlin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.opentooling.chaos.Json;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class GremlinClientTest {

  /** A one-shot fake Gremlin: answers every request with {@code status} and {@code reply}. */
  static final class Fake implements AutoCloseable {
    final HttpServer server;
    String method, path, query, auth, body;

    Fake(int status, String reply) throws IOException {
      server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      server.createContext("/", ex -> {
        method = ex.getRequestMethod();
        path = ex.getRequestURI().getRawPath();
        query = ex.getRequestURI().getRawQuery();
        auth = ex.getRequestHeaders().getFirst("Authorization");
        body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        byte[] out = reply.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, out.length == 0 ? -1 : out.length);
        ex.getResponseBody().write(out);
        ex.close();
      });
      server.start();
    }

    GremlinClient client() {
      return new GremlinClient("http://127.0.0.1:" + server.getAddress().getPort() + "/v1/", "secret-key", "team-1");
    }

    @Override
    public void close() {
      server.stop(0);
    }
  }

  @Test
  void createsKubernetesAttack() throws Exception {
    try (Fake f = new Fake(201, "1f2e3d4c-aaaa-bbbb-cccc-1234567890ab")) {
      String id = f.client().create("Kubernetes", Json.MAPPER.readTree("{\"a\":1}"));
      assertEquals("1f2e3d4c-aaaa-bbbb-cccc-1234567890ab", id);
      assertEquals("POST", f.method);
      assertEquals("/v1/kubernetes/attacks/new", f.path);
      assertEquals("teamId=team-1", f.query);
      assertEquals("Key secret-key", f.auth);
      assertEquals("{\"a\":1}", f.body);
    }
  }

  @Test
  void readsAttackIdsInEveryShape() throws Exception {
    assertEquals("abc-123", GremlinClient.attackId("\"abc-123\""));
    assertEquals("g-1", GremlinClient.attackId("{\"guid\":\"g-1\"}"));
    assertEquals("a-1", GremlinClient.attackId("{\"attackId\":\"a-1\"}"));
    assertNull(GremlinClient.attackId("{\"something\":\"else\"}"));
    assertNull(GremlinClient.attackId("not an id because spaces"));
    assertNull(GremlinClient.attackId(""));

    try (Fake f = new Fake(201, "{\"something\":\"else\"}")) {
      assertThrows(GremlinApiException.class, () -> f.client().create("Attacks", Json.MAPPER.readTree("{}")));
      assertEquals("/v1/attacks", f.path);
    }
  }

  @Test
  void theAttacksApiCanAnswerWithSeveralAttacks() throws Exception {
    assertEquals(java.util.List.of("g-1", "g-2"), GremlinClient.attackIds("[{\"guid\":\"g-1\"},{\"guid\":\"g-2\"}]"));
    assertEquals(java.util.List.of("g-1"), GremlinClient.attackIds("[\"g-1\"]"));
    try (Fake f = new Fake(201, "[{\"guid\":\"g-1\",\"serviceId\":\"s\"},{\"guid\":\"g-2\"}]")) {
      assertEquals("g-1,g-2", f.client().create("Attacks", Json.MAPPER.readTree("{}")));
      f.client().halt("Attacks", "g-1,g-2", "x");
      assertEquals("DELETE", f.method);
      assertEquals("/v1/attacks/g-2", f.path, "every attack is halted (the last one seen here)");
    }
    GremlinApi.Attack running = new GremlinApi.Attack("Running", "Active");
    GremlinApi.Attack done = new GremlinApi.Attack("Successful", "Complete");
    GremlinApi.Attack failed = new GremlinApi.Attack("Failed", "Complete");
    assertEquals(running, GremlinClient.combine(java.util.List.of(done, running)));
    assertEquals(failed, GremlinClient.combine(java.util.List.of(done, failed)));
    assertEquals(done, GremlinClient.combine(java.util.List.of(done, done)));
  }

  @Test
  void kubernetesTargetsOfTheAttacksApiAreReadAndHaltedAsKubernetesAttacks() throws Exception {
    // What the attacks API answers for Kubernetes targets (the Gremlin web app's format).
    String created = "[{\"type\":\"Kubernetes\",\"k8sAttackId\":\"k-1\"}]";
    assertEquals(java.util.List.of("kubernetes:k-1"), GremlinClient.attackIds(created));
    assertEquals(java.util.List.of("kubernetes:k-2"), GremlinClient.attackIds("{\"type\":\"kubernetes\",\"k8sattackid\":\"k-2\"}"));
    try (Fake f = new Fake(201, created)) {
      assertEquals("kubernetes:k-1", f.client().create("Attacks", Json.MAPPER.readTree("{}")));
      assertEquals("/v1/attacks", f.path);
    }
    try (Fake f = new Fake(200, "{\"stage\":\"Running\",\"stageLifecycle\":\"Active\"}")) {
      assertEquals(new GremlinApi.Attack("Running", "Active"), f.client().get("Attacks", "kubernetes:k-1"));
      assertEquals("GET", f.method);
      assertEquals("/v1/kubernetes/attacks/k-1", f.path);
      f.client().halt("Attacks", "kubernetes:k-1", "x");
      assertEquals("POST", f.method);
      assertEquals("/v1/kubernetes/attacks/k-1/halt", f.path);
    }
  }

  @Test
  void readsTheStageOfKubernetesAttacksInEveryShape() throws Exception {
    java.util.function.Function<String, Outcome> outcome = json -> {
      try {
        return Outcome.classify(GremlinClient.parseAttack(Json.MAPPER.readTree(json)));
      } catch (Exception e) {
        throw new AssertionError(e);
      }
    };
    assertEquals(Outcome.SUCCEEDED, outcome.apply("{\"stage\":\"Successful\",\"stageLifecycle\":\"Complete\"}"));
    assertEquals(Outcome.SUCCEEDED, outcome.apply("{\"uid\":\"k-1\",\"state\":\"Successful\"}"));
    assertEquals(Outcome.SUCCEEDED, outcome.apply("{\"uid\":\"k-1\",\"STATUS\":\"Complete\"}"));
    // The stage on each target: running while any runs, then the worst.
    assertEquals(Outcome.RUNNING, outcome.apply(
        "{\"uid\":\"k-1\",\"targets\":[{\"stage\":\"Successful\"},{\"stage\":\"Running\"}]}"));
    assertEquals(Outcome.SUCCEEDED, outcome.apply(
        "{\"uid\":\"k-1\",\"executions\":[{\"stage\":\"Successful\",\"stageLifecycle\":\"Complete\"}]}"));
    assertEquals(Outcome.FAILED, outcome.apply(
        "{\"uid\":\"k-1\",\"targets\":[{\"stage\":\"Successful\"},{\"stage\":\"Failed\"}]}"));
    assertEquals(Outcome.HALTED, outcome.apply("{\"attack\":{\"stage\":\"UserHalted\"}}"));
    assertEquals(Outcome.RUNNING, outcome.apply("{\"uid\":\"k-1\"}"), "no stage: keep watching");
  }

  @Test
  void aLaunchedKubernetesAttackEndsWhenItsTargetsDo() throws Exception {
    String running = "{\"guid\":\"k-1\",\"stage\":\"LAUNCHED\",\"impactDefinition\":{\"commandType\":\"CPU\"},"
        + "\"executions\":[{\"stage\":\"Running\",\"stageLifecycle\":\"Active\"}]}";
    String done = "{\"guid\":\"k-1\",\"stage\":\"LAUNCHED\",\"impactDefinition\":{\"commandType\":\"CPU\"},"
        + "\"executions\":[{\"stage\":\"Successful\",\"stageLifecycle\":\"Complete\"},{\"stage\":\"Successful\"}]}";
    assertEquals(Outcome.RUNNING, Outcome.classify(GremlinClient.parseAttack(Json.MAPPER.readTree(running))));
    assertEquals(Outcome.SUCCEEDED, Outcome.classify(GremlinClient.parseAttack(Json.MAPPER.readTree(done))));
    // A finished top-level stage is taken as it is.
    assertEquals(Outcome.HALTED, Outcome.classify(GremlinClient.parseAttack(Json.MAPPER.readTree(
        "{\"stage\":\"UserHalted\",\"executions\":[{\"stage\":\"Successful\"}]}"))));
  }

  @Test
  void classifiesErrors() throws Exception {
    try (Fake f = new Fake(403, "missing EXPERIMENTS_RUN")) {
      GremlinApiException e = assertThrows(GremlinApiException.class,
          () -> f.client().create("Kubernetes", Json.MAPPER.readTree("{}")));
      assertTrue(e.permanent());
      assertTrue(e.getMessage().contains("missing EXPERIMENTS_RUN"));
    }
    try (Fake f = new Fake(429, "slow down")) {
      GremlinApiException e = assertThrows(GremlinApiException.class,
          () -> f.client().create("Kubernetes", Json.MAPPER.readTree("{}")));
      assertFalse(e.permanent());
    }
    try (Fake f = new Fake(201, "x")) {
      assertThrows(GremlinApiException.class, () -> f.client().create("Nope", Json.MAPPER.readTree("{}")));
    }
  }

  @Test
  void getsAndHalts() throws Exception {
    try (Fake f = new Fake(200, "{\"stage\":\"Running\",\"stageLifecycle\":\"Active\",\"other\":1}")) {
      GremlinApi.Attack a = f.client().get("Kubernetes", "g/1");
      assertEquals(new GremlinApi.Attack("Running", "Active"), a);
      assertEquals("/v1/kubernetes/attacks/g%2F1", f.path);

      f.client().halt("Kubernetes", "g1", "deleted");
      assertEquals("POST", f.method);
      assertEquals("/v1/kubernetes/attacks/g1/halt", f.path);
      assertEquals("{\"reason\":\"deleted\"}", f.body);

      f.client().halt("LegacyAttacks", "g1", "x");
      assertEquals("DELETE", f.method);
      assertEquals("/v1/attacks/g1", f.path);
    }
    try (Fake f = new Fake(404, "gone")) {
      f.client().halt("Kubernetes", "g1", "x"); // an unknown attack is already halted
    }
  }

  @Test
  void classifiesStages() {
    String[][] cases = {
      {"Running", "Active", "RUNNING"},
      {"Pending", "NotStarted", "RUNNING"},
      {"Successful", "Complete", "SUCCEEDED"},
      {"UserHalted", "Complete", "HALTED"},
      {"HaltDistributed", "Complete", "HALTED"},
      {"Failed", "Complete", "FAILED"},
      {"InitializationFailed", "Error", "FAILED"},
      {"Successful", null, "SUCCEEDED"},
      {"UserHalted", null, "HALTED"},
      {"TargetNotFound", null, "FAILED"},
      {"SomethingNew", null, "RUNNING"},
    };
    for (String[] c : cases) {
      assertEquals(Outcome.valueOf(c[2]), Outcome.classify(new GremlinApi.Attack(c[0], c[1])), c[0] + "/" + c[1]);
    }
  }
}
