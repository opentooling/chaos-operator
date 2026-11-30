package io.opentooling.chaos.app;

import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.KubernetesClientBuilder;
import io.opentooling.chaos.admission.Admission;
import io.opentooling.chaos.gremlin.GremlinClient;
import io.opentooling.chaos.kube.ExperimentController;
import io.opentooling.chaos.kube.KubernetesExperimentStore;
import io.opentooling.chaos.kube.SubjectAccessReviewChecker;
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

  @Bean(destroyMethod = "close")
  KubernetesClient kubernetesClient() {
    return new KubernetesClientBuilder().build();
  }

  @Bean
  GremlinClient gremlinClient(OperatorProperties p) {
    return new GremlinClient(p.apiUrl(), p.apiKey(), p.teamId());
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
