package io.opentooling.chaos.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.opentooling.chaos.Json;
import io.opentooling.chaos.gremlin.GremlinApiException;
import io.opentooling.chaos.gremlin.GremlinClient;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Gremlin API calls through a TLS-inspecting proxy (see {@link SslBumpProxy}): they fail until
 * the proxy's CA is trusted, then work, with and without proxy credentials.
 *
 * <p>Proxy Basic authentication on CONNECT needs jdk.http.auth.tunneling.disabledSchemes cleared;
 * the build sets it for the tests, and the chart for the operator when credentials are given.
 */
class GremlinThroughProxyTest {

  static final String GREMLIN = "https://gremlin.test/v1";

  HttpServer backend;
  final List<String> backendPaths = new CopyOnWriteArrayList<>();
  Path dir;

  @BeforeEach
  void backend() throws Exception {
    backend = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    backend.createContext("/", ex -> {
      backendPaths.add(ex.getRequestMethod() + " " + ex.getRequestURI() + " host=" + ex.getRequestHeaders().getFirst("Host"));
      ex.getRequestBody().readAllBytes();
      byte[] body = "attack-from-behind-the-proxy".getBytes(StandardCharsets.UTF_8);
      ex.sendResponseHeaders(201, body.length);
      ex.getResponseBody().write(body);
      ex.close();
    });
    backend.start();
    dir = Files.createTempDirectory("trusted-ca");
  }

  @AfterEach
  void stop() {
    backend.stop(0);
  }

  Path resource(String name) throws Exception {
    Path p = dir.resolve(name);
    try (var in = getClass().getResourceAsStream("/tls/" + name)) {
      Files.copy(in, p, StandardCopyOption.REPLACE_EXISTING);
    }
    return p;
  }

  GremlinClient client(SslBumpProxy proxy, String user, String password, List<String> caFiles) {
    OutboundHttp http = new OutboundHttp(new OutboundHttp.Settings(
        "http://127.0.0.1:" + proxy.port(), "localhost,127.0.0.1,.svc", user, password, caFiles));
    return new GremlinClient(GREMLIN, "key", "team-1", http);
  }

  @Test
  void untrustedProxyCaFailsWithAPointerToTheFix() throws Exception {
    try (SslBumpProxy proxy = new SslBumpProxy(backend.getAddress().getPort(), null, null)) {
      GremlinApiException e = assertThrows(GremlinApiException.class,
          () -> client(proxy, null, null, List.of()).create("Kubernetes", Json.MAPPER.readTree("{}")));
      assertTrue(e.getMessage().contains("trustedCA"), e.getMessage());
      assertFalse(e.permanent(), "a TLS failure is retried, not a permanent rejection");
      assertEquals(List.of("gremlin.test:443"), proxy.connects, "the call went to the proxy");
      assertTrue(backendPaths.isEmpty());
    }
  }

  @Test
  void trustedProxyCaWorksAndOtherCasStillDoNot() throws Exception {
    try (SslBumpProxy proxy = new SslBumpProxy(backend.getAddress().getPort(), null, null)) {
      String id = client(proxy, null, null, List.of(resource("bump-ca.pem").toString()))
          .create("Kubernetes", Json.MAPPER.readTree("{\"a\":1}"));
      assertEquals("attack-from-behind-the-proxy", id);
      assertEquals(List.of("POST /v1/kubernetes/attacks/new?teamId=team-1 host=gremlin.test"), backendPaths);

      assertThrows(GremlinApiException.class,
          () -> client(proxy, null, null, List.of(resource("other-ca.pem").toString()))
              .create("Kubernetes", Json.MAPPER.readTree("{}")),
          "trusting an unrelated CA must not be enough");
    }
  }

  @Test
  void proxyCredentials() throws Exception {
    try (SslBumpProxy proxy = new SslBumpProxy(backend.getAddress().getPort(), "chaos", "s3cret:with/odd@chars")) {
      List<String> ca = List.of(resource("bump-ca.pem").toString());
      GremlinApiException refused = assertThrows(GremlinApiException.class,
          () -> client(proxy, null, null, ca).create("Kubernetes", Json.MAPPER.readTree("{}")),
          "no credentials: 407");
      assertEquals(407, refused.status());
      assertFalse(refused.permanent(), "a proxy configuration problem is retried, not a failed experiment");
      assertTrue(refused.getMessage().contains("proxy.existingSecret"), refused.getMessage());
      assertTrue(proxy.connects.isEmpty());
      GremlinApiException wrong = assertThrows(GremlinApiException.class,
          () -> client(proxy, "chaos", "wrong", ca).create("Kubernetes", Json.MAPPER.readTree("{}")));
      assertEquals(407, wrong.status(), wrong.getMessage());

      assertEquals("attack-from-behind-the-proxy",
          client(proxy, "chaos", "s3cret:with/odd@chars", ca).create("Kubernetes", Json.MAPPER.readTree("{}")));

      // The same credentials given in the proxy URL, URL-encoded.
      OutboundHttp inUrl = new OutboundHttp(new OutboundHttp.Settings(
          "http://chaos:s3cret%3Awith%2Fodd%40chars@127.0.0.1:" + proxy.port(), null, null, null, ca));
      assertEquals("attack-from-behind-the-proxy",
          new GremlinClient(GREMLIN, "key", "team-1", inUrl).create("Kubernetes", Json.MAPPER.readTree("{}")));
    }
  }

  @Test
  void aChangedCaFileIsPickedUpWithoutARestart() throws Exception {
    try (SslBumpProxy proxy = new SslBumpProxy(backend.getAddress().getPort(), null, null)) {
      Path bundle = dir.resolve("ca-bundle.crt");
      Files.copy(resource("other-ca.pem"), bundle, StandardCopyOption.REPLACE_EXISTING);
      GremlinClient client = client(proxy, null, null, List.of(bundle.toString()));
      assertThrows(GremlinApiException.class, () -> client.create("Kubernetes", Json.MAPPER.readTree("{}")));

      // The injected bundle is updated with the proxy's CA.
      Files.writeString(bundle, Files.readString(resource("other-ca.pem")) + Files.readString(resource("bump-ca.pem")));
      Files.setLastModifiedTime(bundle, FileTime.from(Instant.now().plusSeconds(5)));
      assertEquals("attack-from-behind-the-proxy", client.create("Kubernetes", Json.MAPPER.readTree("{}")));
    }
  }
}
