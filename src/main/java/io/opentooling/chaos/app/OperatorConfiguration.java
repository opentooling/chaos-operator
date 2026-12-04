package io.opentooling.chaos.app;

import io.fabric8.kubernetes.client.Config;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.KubernetesClientBuilder;
import io.opentooling.chaos.admission.Admission;
import io.opentooling.chaos.gremlin.GremlinClient;
import io.opentooling.chaos.kube.ExperimentController;
import io.opentooling.chaos.kube.KubernetesExperimentStore;
import io.opentooling.chaos.kube.SubjectAccessReviewChecker;
import io.opentooling.chaos.net.OutboundHttp;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyConfig;
import io.opentooling.chaos.reconcile.Reconciler;
import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.SmartLifecycle;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Wires the operator together. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(OperatorProperties.class)
public class OperatorConfiguration {

  private static final Logger LOG = LoggerFactory.getLogger(OperatorConfiguration.class);

  @Bean
  Policy policy(OperatorProperties p) {
    PolicyConfig config = new PolicyConfig(p.clusterId(), p.privilegedNamespaces(), p.protectedNamespaces(),
        p.maxDuration(), p.allowedImpacts(), p.maxPercentage());
    config.validate();
    if (p.apiKey() == null || p.apiKey().isBlank()) {
      throw new IllegalStateException("GREMLIN_API_KEY (chaos.api-key) is not set");
    }
    if (p.operatorUser() == null || p.operatorUser().isBlank()) {
      throw new IllegalStateException("chaos.operator-user is not set");
    }
    LOG.info("cluster {}, privileged {}, protected {}, max duration {}",
        config.clusterId(), config.privilegedNamespaces(), config.protectedNamespaces(), config.maxDuration());
    return new Policy(config);
  }

  /**
   * The Kubernetes client. fabric8 would otherwise send API calls through HTTPS_PROXY (an
   * OpenShift cluster-wide proxy sets it in every pod), and a TLS-inspecting proxy would break
   * them: the in-cluster API server is reached directly unless chaos.kubernetes-api-via-proxy.
   */
  @Bean(destroyMethod = "close")
  KubernetesClient kubernetesClient(OperatorProperties p) {
    Config config = Config.autoConfigure(null);
    if (!p.kubernetesApiViaProxy()) {
      config.setHttpProxy(null);
      config.setHttpsProxy(null);
    }
    return new KubernetesClientBuilder().withConfig(config).build();
  }

  @Bean
  OutboundHttp outboundHttp(OperatorProperties p) {
    OutboundHttp http = new OutboundHttp(new OutboundHttp.Settings(
        p.httpsProxy(), p.noProxy(), p.proxyUsername(), p.proxyPassword(), p.trustedCaFiles()));
    LOG.info("Gremlin API calls go {}", http.describe());
    return http;
  }

  @Bean
  GremlinClient gremlinClient(OperatorProperties p, OutboundHttp http) {
    GremlinClient client = new GremlinClient(p.apiUrl(), p.apiKey(), p.teamId(), http);
    client.keyWarnings().forEach(w -> LOG.warn("Gremlin API key: {}", w));
    return client;
  }

  /**
   * Checks the API key against Gremlin once at startup and logs the answer, so a bad key shows up
   * straight away rather than on the first experiment. In the background: readiness does not wait
   * for Gremlin, and the operator keeps running either way.
   */
  @Bean
  org.springframework.boot.ApplicationRunner verifyGremlinKey(GremlinClient gremlin) {
    return args -> Thread.ofVirtual().name("verify-gremlin-key").start(() -> {
      GremlinClient.KeyCheck check = gremlin.verifyKey();
      switch (check.status()) {
        case ACCEPTED -> LOG.info(check.message());
        case UNKNOWN -> LOG.warn(check.message());
        default -> LOG.error(check.message());
      }
    });
  }

  @Bean
  Admission admission(Policy policy, KubernetesClient client, OperatorProperties p) {
    return new Admission(policy,
        (user, uid, groups, extra) -> new SubjectAccessReviewChecker(client, user, uid, groups, extra),
        p.operatorUser());
  }

  @Bean
  Reconciler reconciler(KubernetesClient client, GremlinClient gremlin, Policy policy, OperatorProperties p) {
    return new Reconciler(new KubernetesExperimentStore(client), gremlin, policy, p.pollInterval(), Clock.systemUTC());
  }

  /** Starts the controller once the webhook server is up, and stops it first on shutdown. */
  @Bean
  SmartLifecycle experimentController(KubernetesClient client, Reconciler reconciler, OperatorProperties p) {
    ExperimentController controller =
        new ExperimentController(client, reconciler, p.leaderElection(), p.leaseNamespace(), p.identity());
    return new SmartLifecycle() {
      private volatile boolean running;

      @Override
      public void start() {
        controller.start();
        running = true;
      }

      @Override
      public void stop() {
        controller.stop();
        running = false;
      }

      @Override
      public boolean isRunning() {
        return running;
      }
    };
  }
}
