package io.opentooling.chaos.kube;

import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.extended.leaderelection.LeaderCallbacks;
import io.fabric8.kubernetes.client.extended.leaderelection.LeaderElectionConfig;
import io.fabric8.kubernetes.client.extended.leaderelection.resourcelock.LeaseLock;
import io.fabric8.kubernetes.client.informers.ResourceEventHandler;
import io.fabric8.kubernetes.client.informers.SharedIndexInformer;
import io.fabric8.kubernetes.client.informers.cache.Cache;
import io.opentooling.chaos.model.GremlinExperiment;
import io.opentooling.chaos.reconcile.Reconciler;
import io.opentooling.chaos.reconcile.WorkQueue;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Watches GremlinExperiments and hands them to the {@link Reconciler}, one at a time, on the
 * replica that holds the leader lease. The other replicas only serve the admission webhook.
 */
public final class ExperimentController {

  private static final Logger LOG = LoggerFactory.getLogger(ExperimentController.class);

  private final KubernetesClient client;
  private final Reconciler reconciler;
  private final WorkQueue queue = new WorkQueue(Clock.systemUTC());
  private final String leaseNamespace;
  private final String identity;
  private final boolean leaderElection;

  private volatile SharedIndexInformer<GremlinExperiment> informer;
  private volatile Thread worker;
  private volatile CompletableFuture<?> election;
  private volatile boolean stopping;

  public ExperimentController(KubernetesClient client, Reconciler reconciler, boolean leaderElection,
      String leaseNamespace, String identity) {
    this.client = client;
    this.reconciler = reconciler;
    this.leaderElection = leaderElection;
    this.leaseNamespace = leaseNamespace;
    this.identity = identity;
  }

  public void start() {
    if (!leaderElection) {
      run();
      return;
    }
    LeaderElectionConfig config = new LeaderElectionConfig(
        new LeaseLock(leaseNamespace, "chaos-operator", identity),
        Duration.ofSeconds(15), Duration.ofSeconds(10), Duration.ofSeconds(2),
        new LeaderCallbacks(
            this::run,
            () -> {
              if (stopping) {
                return; // released on shutdown
              }
              // Another replica may be running attacks now; start again as a follower.
              LOG.error("lost the leader lease; exiting so the pod restarts as a follower");
              System.exit(1);
            },
            leader -> LOG.info("leader is {}", leader)),
        true,
        "chaos-operator");
    election = client.leaderElector().withConfig(config).build().start();
    LOG.info("waiting for the leader lease {}/chaos-operator as {}", leaseNamespace, identity);
  }

  /** Starts watching and reconciling. */
  private void run() {
    LOG.info("leading: watching GremlinExperiments");
    informer = client.resources(GremlinExperiment.class).inAnyNamespace().inform(new ResourceEventHandler<GremlinExperiment>() {
      @Override
      public void onAdd(GremlinExperiment gx) {
        queue.add(Cache.metaNamespaceKeyFunc(gx));
      }

      @Override
      public void onUpdate(GremlinExperiment before, GremlinExperiment after) {
        // Spec changes and deletion only. The operator's own status writes would otherwise wake
        // it with a stale cache, and it polls Gremlin on a timer anyway.
        boolean specChanged = !Objects.equals(before.getMetadata().getGeneration(), after.getMetadata().getGeneration());
        boolean deleting = before.getMetadata().getDeletionTimestamp() == null
            && after.getMetadata().getDeletionTimestamp() != null;
        if (specChanged || deleting) {
          queue.add(Cache.metaNamespaceKeyFunc(after));
        }
      }

      @Override
      public void onDelete(GremlinExperiment gx, boolean deletedFinalStateUnknown) {
        // Nothing left to do: the finalizer halted the attack before the object went.
      }
    }, Duration.ofMinutes(10).toMillis());

    worker = Thread.ofPlatform().name("reconciler").daemon().start(this::work);
  }

  private void work() {
    while (!Thread.currentThread().isInterrupted()) {
      String key;
      try {
        key = queue.take();
      } catch (InterruptedException e) {
        return;
      }
      GremlinExperiment gx = informer.getStore().getByKey(key);
      if (gx == null) {
        continue;
      }
      try {
        Reconciler.Result r = reconciler.reconcile(KubernetesExperimentStore.view(gx));
        queue.forget(key);
        if (r.requeueAfter() != null) {
          queue.addAfter(key, r.requeueAfter());
        }
      } catch (Exception e) {
        LOG.warn("{}: reconcile failed, retrying: {}", key, e.toString());
        LOG.debug("{}: reconcile failure", key, e);
        queue.retry(key);
      }
    }
  }

  public void stop() {
    stopping = true;
    if (worker != null) {
      worker.interrupt();
    }
    if (informer != null) {
      informer.stop();
    }
    if (election != null) {
      election.cancel(true);
    }
  }
}
