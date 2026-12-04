package io.opentooling.chaos.net;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * An SSL context that trusts the JVM's default CAs plus the certificates in some PEM files, such
 * as the CA a TLS-inspecting ("SSL bump") proxy signs its certificates with. Adding to the
 * defaults rather than replacing them keeps public endpoints working.
 */
public final class TrustBundle {

  /** The context, and how many certificates came from the extra files. */
  public record Loaded(SSLContext context, int extraCertificates) {}

  public static Loaded load(List<Path> pemFiles) throws IOException, GeneralSecurityException {
    TrustManagerFactory defaults = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    defaults.init((KeyStore) null);
    KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
    store.load(null, null);
    int n = 0;
    for (TrustManager tm : defaults.getTrustManagers()) {
      if (tm instanceof X509TrustManager x) {
        for (X509Certificate c : x.getAcceptedIssuers()) {
          store.setCertificateEntry("default-" + n++, c);
        }
      }
    }
    int extra = 0;
    CertificateFactory x509 = CertificateFactory.getInstance("X.509");
    for (Path file : pemFiles) {
      int before = extra;
      try (InputStream in = Files.newInputStream(file)) {
        for (Certificate c : x509.generateCertificates(in)) {
          store.setCertificateEntry("extra-" + extra++, c);
        }
      } catch (java.security.cert.CertificateException e) {
        throw new GeneralSecurityException("reading certificates from " + file + ": " + e.getMessage(), e);
      }
      if (extra == before) {
        throw new GeneralSecurityException(file + " holds no PEM certificates");
      }
    }
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(store);
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(null, tmf.getTrustManagers(), null);
    return new Loaded(ctx, extra);
  }

  private TrustBundle() {}
}
