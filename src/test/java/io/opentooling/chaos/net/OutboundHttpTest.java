package io.opentooling.chaos.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.Proxy;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

class OutboundHttpTest {

  @Test
  void noProxyMatching() {
    NoProxy np = new NoProxy(" .svc, cluster.local ,localhost:8080, 10.0.0.0/8,172.30.0.1, api.internal.example ");
    assertTrue(np.matches("kubernetes.default.svc"));
    assertTrue(np.matches("svc"));
    assertTrue(np.matches("chaos-operator-webhook.chaos-operator.svc.cluster.local"));
    assertTrue(np.matches("LOCALHOST"));
    assertTrue(np.matches("10.217.4.1"));
    assertTrue(np.matches("172.30.0.1"));
    assertTrue(np.matches("api.internal.example."));
    assertFalse(np.matches("172.30.0.2"));
    assertFalse(np.matches("11.0.0.1"));
    assertFalse(np.matches("api.gremlin.com"));
    assertFalse(np.matches("notsvc"), "a suffix matches whole labels only");
    assertFalse(np.matches("example"));
    assertTrue(new NoProxy("*").matches("api.gremlin.com"));
    assertFalse(new NoProxy("").matches("api.gremlin.com"));
    assertFalse(new NoProxy(null).matches("api.gremlin.com"));
    assertTrue(new NoProxy("0.0.0.0/0").matches("8.8.8.8"));
  }

  @Test
  void proxySelection() {
    OutboundHttp http = new OutboundHttp(new OutboundHttp.Settings("http://squid.example:3128", ".svc,10.0.0.0/8", null, null, null));
    Proxy p = http.proxySelector().select(URI.create("https://api.gremlin.com/v1")).get(0);
    assertEquals(Proxy.Type.HTTP, p.type());
    java.net.InetSocketAddress a = (java.net.InetSocketAddress) p.address();
    assertEquals("squid.example", a.getHostString());
    assertEquals(3128, a.getPort());
    assertTrue(a.isUnresolved(), "resolved when connecting, so a proxy whose address changes keeps working");
    assertEquals(Proxy.NO_PROXY, http.proxySelector().select(URI.create("https://kubernetes.default.svc")).get(0));
    assertEquals(Proxy.NO_PROXY, http.proxySelector().select(URI.create("https://10.0.0.1:443")).get(0));

    OutboundHttp direct = new OutboundHttp(OutboundHttp.Settings.direct());
    assertEquals(Proxy.NO_PROXY, direct.proxySelector().select(URI.create("https://api.gremlin.com/v1")).get(0));
    assertEquals("directly", direct.describe());
  }

  @Test
  void proxyUrlsAreCheckedAndCredentialsNeverLogged() {
    assertThrows(IllegalArgumentException.class, () -> OutboundHttp.parseProxy("squid.example:3128"));
    assertThrows(IllegalArgumentException.class, () -> OutboundHttp.parseProxy("https://squid.example:3128"));
    IllegalArgumentException noPort = assertThrows(IllegalArgumentException.class,
        () -> OutboundHttp.parseProxy("http://user:pw@squid.example"));
    assertFalse(noPort.getMessage().contains("pw"), noPort.getMessage());
    assertEquals("http://***@squid:3128", OutboundHttp.redact("http://user:pw@squid:3128"));

    OutboundHttp withCreds = new OutboundHttp(new OutboundHttp.Settings("http://u:secret@squid.example:3128", null, null, null, null));
    assertFalse(withCreds.describe().contains("secret"));
    assertTrue(withCreds.describe().startsWith("via proxy squid.example:3128 (with credentials)"), withCreds.describe());
  }

  @Test
  void trustBundleAddsToTheJvmDefaults() throws Exception {
    Path ca = Files.createTempFile("ca", ".pem");
    try (var in = getClass().getResourceAsStream("/tls/bump-ca.pem")) {
      Files.write(ca, in.readAllBytes());
    }
    assertEquals(1, TrustBundle.load(List.of(ca)).extraCertificates());

    Path empty = Files.createTempFile("empty", ".pem");
    assertThrows(java.security.GeneralSecurityException.class, () -> TrustBundle.load(List.of(empty)));

    // A bundle that can't be read doesn't stop the client being built (it logs, and the JVM's CAs
    // still apply).
    new OutboundHttp(new OutboundHttp.Settings(null, null, null, null, List.of("/nonexistent/ca.pem"))).get();
  }
}
