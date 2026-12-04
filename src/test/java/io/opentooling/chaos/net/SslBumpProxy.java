package io.opentooling.chaos.net;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/**
 * What Squid does with SSL bump, in-process, for tests: accepts CONNECT (optionally demanding
 * Basic proxy credentials), answers the client's TLS handshake itself with a certificate for the
 * target signed by its own CA (tls/bump-ca.pem), and relays the decrypted HTTP to a plain-HTTP
 * backend. A client that does not trust the proxy CA fails the handshake, as with the real thing.
 */
final class SslBumpProxy implements AutoCloseable {

  final List<String> connects = new CopyOnWriteArrayList<>();
  final List<String> handshakeFailures = new CopyOnWriteArrayList<>();

  private final ServerSocket server;
  private final SSLContext bump;
  private final int backendPort;
  private final String requiredAuth;
  private final Thread acceptor;

  /** @param user and password: credentials to demand, or null for none */
  SslBumpProxy(int backendPort, String user, String password) throws Exception {
    this.backendPort = backendPort;
    this.requiredAuth = user == null ? null
        : "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    KeyStore ks = KeyStore.getInstance("PKCS12");
    try (InputStream in = SslBumpProxy.class.getResourceAsStream("/tls/bumped-gremlin.p12")) {
      ks.load(in, "changeit".toCharArray());
    }
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(ks, "changeit".toCharArray());
    bump = SSLContext.getInstance("TLS");
    bump.init(kmf.getKeyManagers(), null, null);
    server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    acceptor = Thread.ofPlatform().daemon().name("ssl-bump-proxy").start(this::accept);
  }

  int port() {
    return server.getLocalPort();
  }

  private void accept() {
    while (!server.isClosed()) {
      try {
        Socket s = server.accept();
        Thread.ofPlatform().daemon().start(() -> handle(s));
      } catch (IOException e) {
        return;
      }
    }
  }

  private void handle(Socket client) {
    try (client) {
      InputStream in = client.getInputStream();
      OutputStream out = client.getOutputStream();
      String requestLine = line(in);
      Map<String, String> headers = new LinkedHashMap<>();
      for (String h = line(in); h != null && !h.isEmpty(); h = line(in)) {
        int c = h.indexOf(':');
        if (c > 0) {
          headers.put(h.substring(0, c).strip().toLowerCase(Locale.ROOT), h.substring(c + 1).strip());
        }
      }
      if (requestLine == null || !requestLine.startsWith("CONNECT ")) {
        out.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        return;
      }
      if (requiredAuth != null && !requiredAuth.equals(headers.get("proxy-authorization"))) {
        out.write(("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"squid\"\r\n"
            + "Content-Length: 0\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
        return;
      }
      String target = requestLine.split(" ")[1];
      connects.add(target);
      out.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
      out.flush();

      SSLSocket tls = (SSLSocket) bump.getSocketFactory().createSocket(client, null, client.getPort(), false);
      tls.setUseClientMode(false);
      try {
        tls.startHandshake();
      } catch (IOException e) {
        handshakeFailures.add(target + ": " + e.getMessage());
        return;
      }
      try (Socket backend = new Socket(InetAddress.getLoopbackAddress(), backendPort)) {
        Thread up = Thread.ofPlatform().daemon().start(() -> pump(tls, backend));
        pump(backend, tls);
        up.join(5000);
      }
    } catch (Exception e) {
      // connection over
    }
  }

  private static void pump(Socket from, Socket to) {
    try {
      from.getInputStream().transferTo(to.getOutputStream());
      to.shutdownOutput();
    } catch (IOException | UnsupportedOperationException e) {
      try {
        to.close();
      } catch (IOException ignored) {
        // closing
      }
    }
  }

  /** Reads one CRLF-terminated header line byte by byte, so nothing after it is consumed. */
  private static String line(InputStream in) throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    int c;
    while ((c = in.read()) != -1) {
      if (c == '\n') {
        String s = b.toString(StandardCharsets.US_ASCII);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
      }
      b.write(c);
    }
    return b.size() == 0 ? null : b.toString(StandardCharsets.US_ASCII);
  }

  @Override
  public void close() throws IOException {
    server.close();
    acceptor.interrupt();
  }
}
