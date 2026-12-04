package io.opentooling.chaos.net;

import java.io.IOException;
import java.net.Authenticator;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The HTTP client for calls leaving the cluster (the Gremlin API): through an HTTP proxy unless
 * NO_PROXY says otherwise, with proxy credentials if given, trusting the JVM's CAs plus any extra
 * CA files. When an extra CA file changes (a rotated proxy CA, an updated injected bundle), the
 * next call builds a new client with it.
 */
public final class OutboundHttp implements Supplier<HttpClient> {

  private static final Logger LOG = LoggerFactory.getLogger(OutboundHttp.class);

  /**
   * @param httpsProxy proxy URL for HTTPS calls, e.g. {@code http://squid.example:3128} (user
   *     and password may be in the URL); empty or null for none
   * @param noProxy hosts to reach directly, in NO_PROXY form
   * @param username proxy user, overriding any in the URL
   * @param password proxy password, overriding any in the URL
   * @param trustedCaFiles PEM files with CAs to trust in addition to the JVM's
   */
  public record Settings(String httpsProxy, String noProxy, String username, String password, List<String> trustedCaFiles) {
    public Settings {
      trustedCaFiles = trustedCaFiles == null ? List.of() : trustedCaFiles.stream().filter(s -> s != null && !s.isBlank()).toList();
    }

    public static Settings direct() {
      return new Settings(null, null, null, null, List.of());
    }
  }

  private final Proxy proxy;
  private final NoProxy noProxy;
  private final PasswordAuthentication credentials;
  private final List<Path> caFiles;

  private HttpClient client;
  private List<String> caStamp;

  public OutboundHttp(Settings s) {
    this.noProxy = new NoProxy(s.noProxy());
    this.caFiles = s.trustedCaFiles().stream().map(Path::of).toList();
    String user = s.username();
    String pass = s.password();
    if (s.httpsProxy() == null || s.httpsProxy().isBlank()) {
      this.proxy = null;
    } else {
      URI u = parseProxy(s.httpsProxy());
      this.proxy = new Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved(u.getHost(), u.getPort()));
      if (u.getRawUserInfo() != null && (user == null || user.isEmpty())) {
        String[] up = u.getRawUserInfo().split(":", 2);
        user = URLDecoder.decode(up[0], StandardCharsets.UTF_8);
        pass = up.length > 1 ? URLDecoder.decode(up[1], StandardCharsets.UTF_8) : "";
      }
    }
    this.credentials = proxy != null && user != null && !user.isEmpty()
        ? new PasswordAuthentication(user, (pass == null ? "" : pass).toCharArray())
        : null;
  }

  /** Parses and checks a proxy URL: http, with a host and a port. */
  static URI parseProxy(String url) {
    URI u;
    try {
      u = URI.create(url.strip());
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("proxy URL " + redact(url) + " is not a URL: " + e.getMessage());
    }
    if (u.getScheme() == null || u.getHost() == null) {
      throw new IllegalArgumentException("proxy URL must look like http://proxy.example:3128, got " + redact(url));
    }
    if (!u.getScheme().equalsIgnoreCase("http")) {
      throw new IllegalArgumentException("only http:// proxy URLs are supported (the connection to the proxy is"
          + " plain HTTP; TLS to the target goes through it), got " + redact(url));
    }
    if (u.getPort() < 0) {
      throw new IllegalArgumentException("proxy URL needs a port, e.g. http://" + u.getHost() + ":3128");
    }
    return u;
  }

  /** The URL without credentials, for logs and messages. */
  static String redact(String url) {
    return url == null ? null : url.replaceAll("//[^@/]*@", "//***@");
  }

  /** Where a call to {@code uri} goes: direct, or through the proxy. */
  public ProxySelector proxySelector() {
    return new ProxySelector() {
      @Override
      public List<Proxy> select(URI uri) {
        return List.of(proxy == null || noProxy.matches(uri.getHost()) ? Proxy.NO_PROXY : proxy);
      }

      @Override
      public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {}
    };
  }

  public String describe() {
    String via = "directly";
    if (proxy != null) {
      InetSocketAddress a = (InetSocketAddress) proxy.address();
      via = "via proxy " + a.getHostString() + ":" + a.getPort()
          + (credentials != null ? " (with credentials)" : "")
          + (noProxy.isEmpty() ? "" : ", except NO_PROXY hosts");
    }
    return via + (caFiles.isEmpty() ? "" : ", trusting the CAs in " + caFiles + " as well as the JVM's");
  }

  /** The client, rebuilt if an extra CA file has changed since the last call. */
  @Override
  public synchronized HttpClient get() {
    List<String> stamp = stamp();
    if (client == null || !Objects.equals(stamp, caStamp)) {
      client = build();
      caStamp = stamp;
    }
    return client;
  }

  private HttpClient build() {
    HttpClient.Builder b = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(10))
        .proxy(proxySelector());
    if (credentials != null) {
      PasswordAuthentication creds = credentials;
      b.authenticator(new Authenticator() {
        @Override
        protected PasswordAuthentication getPasswordAuthentication() {
          return getRequestorType() == RequestorType.PROXY ? creds : null;
        }
      });
    }
    if (!caFiles.isEmpty()) {
      try {
        TrustBundle.Loaded t = TrustBundle.load(caFiles);
        b.sslContext(t.context());
        LOG.info("trusting {} extra CA certificate(s) from {}", t.extraCertificates(), caFiles);
      } catch (IOException | GeneralSecurityException e) {
        // Calls through a TLS-inspecting proxy will fail until the files can be read.
        LOG.error("cannot load extra CAs from {}: {}; using the JVM's CAs only", caFiles, e.getMessage());
      }
    }
    return b.build();
  }

  private List<String> stamp() {
    List<String> s = new ArrayList<>();
    for (Path p : caFiles) {
      try {
        s.add(p + "@" + Files.getLastModifiedTime(p).toMillis() + ":" + Files.size(p));
      } catch (IOException e) {
        s.add(p + "@missing");
      }
    }
    return s;
  }
}
