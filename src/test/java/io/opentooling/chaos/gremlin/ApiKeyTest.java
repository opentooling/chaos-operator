package io.opentooling.chaos.gremlin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.opentooling.chaos.Json;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

class ApiKeyTest {

  static final String KEY = "f02868098b13e4f68da82b0c5e5c950ea750fce53c62d982cdab0c61099e5f98";

  @Test
  void aCleanKeyIsUsedAsIs() {
    ApiKey k = ApiKey.of(KEY);
    assertEquals(KEY, k.value());
    assertTrue(k.warnings().isEmpty(), k.warnings().toString());
    assertEquals("64 characters, f028…5f98", k.fingerprint());
    assertFalse(k.toString().contains(KEY), "the key itself is never printed");
  }

  @Test
  void commonSecretMistakesAreCleanedUp() {
    for (String raw : List.of(KEY + "\n", "  " + KEY + " \r\n", "\"" + KEY + "\"", "Key " + KEY, "key " + KEY,
        "Authorization: Key " + KEY, "'Key " + KEY + "'\n")) {
      ApiKey k = ApiKey.of(raw);
      assertEquals(KEY, k.value(), raw);
      assertFalse(k.warnings().isEmpty(), "a cleanup is reported: " + raw);
    }
  }

  @Test
  void aDoublyEncodedKeyIsReported() {
    String twice = Base64.getEncoder().encodeToString(KEY.getBytes(StandardCharsets.UTF_8));
    ApiKey k = ApiKey.of(twice);
    assertEquals(twice, k.value(), "not guessed at: sent as configured");
    assertTrue(k.warnings().get(0).contains("base64-encoded"), k.warnings().toString());
    assertTrue(ApiKey.of(KEY).warnings().isEmpty(), "a hex key is not mistaken for base64");
  }

  @Test
  void unusableValuesAreRefused() {
    assertThrows(IllegalArgumentException.class, () -> ApiKey.of(""));
    assertThrows(IllegalArgumentException.class, () -> ApiKey.of("  \n"));
    IllegalArgumentException inner = assertThrows(IllegalArgumentException.class, () -> ApiKey.of("abc def"));
    assertFalse(inner.getMessage().contains("abc def"));
    IllegalArgumentException bearer = assertThrows(IllegalArgumentException.class, () -> ApiKey.of("Bearer ZTcz"));
    assertTrue(bearer.getMessage().contains("Bearer"));
  }

  /** A fake Gremlin that accepts only KEY, as Gremlin does: 401 "invalid api key" otherwise. */
  static HttpServer gremlin(List<String> seenAuth) throws Exception {
    HttpServer s = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    s.createContext("/", ex -> {
      String auth = ex.getRequestHeaders().getFirst("Authorization");
      seenAuth.add(auth);
      byte[] body;
      int status;
      if (!("Key " + KEY).equals(auth)) {
        status = 401;
        body = "{\"message\":\"invalid api key\"}".getBytes(StandardCharsets.UTF_8);
      } else if (ex.getRequestURI().getPath().endsWith("/00000000-0000-0000-0000-000000000000")) {
        status = 404;
        body = "attack not found".getBytes(StandardCharsets.UTF_8);
      } else {
        status = 201;
        body = "attack-1".getBytes(StandardCharsets.UTF_8);
      }
      ex.sendResponseHeaders(status, body.length);
      ex.getResponseBody().write(body);
      ex.close();
    });
    s.start();
    return s;
  }

  @Test
  void aKeyWithANewlineInTheSecretNowWorks() throws Exception {
    List<String> seen = new CopyOnWriteArrayList<>();
    HttpServer s = gremlin(seen);
    try {
      GremlinClient c = new GremlinClient("http://127.0.0.1:" + s.getAddress().getPort() + "/v1", KEY + "\n", "team-1");
      assertEquals("attack-1", c.create("Kubernetes", Json.MAPPER.readTree("{}")));
      assertEquals("Key " + KEY, seen.get(0));
      assertEquals(GremlinClient.KeyStatus.ACCEPTED, c.verifyKey().status());
    } finally {
      s.stop(0);
    }
  }

  @Test
  void aRejectedKeyIsExplainedAndRetriedNotFailed() throws Exception {
    HttpServer s = gremlin(new CopyOnWriteArrayList<>());
    try {
      String twice = Base64.getEncoder().encodeToString(KEY.getBytes(StandardCharsets.UTF_8));
      GremlinClient c = new GremlinClient("http://127.0.0.1:" + s.getAddress().getPort() + "/v1", twice, "team-1");
      GremlinApiException e = assertThrows(GremlinApiException.class, () -> c.create("Kubernetes", Json.MAPPER.readTree("{}")));
      assertEquals(401, e.status());
      assertFalse(e.permanent(), "experiments wait for a fixed key instead of failing");
      assertTrue(e.getMessage().contains("invalid api key"), e.getMessage());
      assertTrue(e.getMessage().contains("88 characters"), e.getMessage());
      assertTrue(e.getMessage().contains("team-1"), e.getMessage());
      assertFalse(e.getMessage().contains(twice), "the key itself is never in a status message");

      GremlinClient.KeyCheck check = c.verifyKey();
      assertEquals(GremlinClient.KeyStatus.REJECTED, check.status());
      assertTrue(check.message().contains("base64"), check.message());
    } finally {
      s.stop(0);
    }
  }
}
