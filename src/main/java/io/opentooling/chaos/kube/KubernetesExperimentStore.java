package io.opentooling.chaos.kube;

import io.fabric8.kubernetes.api.model.Event;
import io.fabric8.kubernetes.api.model.EventBuilder;
import io.fabric8.kubernetes.api.model.GenericKubernetesResource;
import io.fabric8.kubernetes.api.model.ObjectMeta;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.KubernetesClientException;
import io.fabric8.kubernetes.client.dsl.base.ResourceDefinitionContext;
import io.opentooling.chaos.Json;
import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.model.ExperimentStatus;
import io.opentooling.chaos.model.GremlinExperiment;
import io.opentooling.chaos.policy.AccessChecker;
import io.opentooling.chaos.policy.Kinds;
import io.opentooling.chaos.policy.Target;
import io.opentooling.chaos.reconcile.Experiment;
import io.opentooling.chaos.reconcile.ExperimentStore;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.type.TypeReference;

/** The reconciler's view of the cluster, through fabric8. */
public final class KubernetesExperimentStore implements ExperimentStore {

  private static final Logger LOG = LoggerFactory.getLogger(KubernetesExperimentStore.class);

  private final KubernetesClient client;

  public KubernetesExperimentStore(KubernetesClient client) {
    this.client = client;
  }

  /** The reconciler's view of a GremlinExperiment. */
  public static Experiment view(GremlinExperiment gx) {
    ObjectMeta m = gx.getMetadata();
    return new Experiment(
        m.getNamespace(),
        m.getName(),
        m.getGeneration() == null ? 0 : m.getGeneration(),
        m.getDeletionTimestamp() != null,
        m.getFinalizers(),
        m.getAnnotations(),
        gx.getSpec(),
        gx.getStatus() == null ? null : gx.getStatus().copy());
  }

  @Override
  public Optional<Experiment> getFresh(String namespace, String name) {
    GremlinExperiment gx = client.resources(GremlinExperiment.class).inNamespace(namespace).withName(name).get();
    return Optional.ofNullable(gx).map(KubernetesExperimentStore::view);
  }

  @Override
  public void patchStatus(Experiment experiment, ExperimentStatus status) {
    GremlinExperiment gx = new GremlinExperiment();
    gx.setMetadata(new ObjectMeta());
    gx.getMetadata().setNamespace(experiment.namespace());
    gx.getMetadata().setName(experiment.name());
    // No resourceVersion: a merge patch of the status, without optimistic locking. The operator
    // is the only writer of the status.
    gx.setStatus(status);
    client.resource(gx).patchStatus();
  }

  @Override
  public void addFinalizer(Experiment experiment) {
    client.resources(GremlinExperiment.class).inNamespace(experiment.namespace()).withName(experiment.name())
        .edit(gx -> {
          List<String> f = gx.getMetadata().getFinalizers() == null
              ? new ArrayList<>() : new ArrayList<>(gx.getMetadata().getFinalizers());
          if (!f.contains(Annotations.FINALIZER)) {
            f.add(Annotations.FINALIZER);
          }
          gx.getMetadata().setFinalizers(f);
          return gx;
        });
  }

  @Override
  public void removeFinalizer(Experiment experiment) {
    try {
      client.resources(GremlinExperiment.class).inNamespace(experiment.namespace()).withName(experiment.name())
          .edit(gx -> {
            List<String> f = gx.getMetadata().getFinalizers() == null
                ? new ArrayList<>() : new ArrayList<>(gx.getMetadata().getFinalizers());
            f.remove(Annotations.FINALIZER);
            gx.getMetadata().setFinalizers(f);
            return gx;
          });
    } catch (KubernetesClientException e) {
      if (e.getCode() != 404) {
        throw e;
      }
    }
  }

  @Override
  public Optional<String> uidOf(Target target) {
    Kinds.Kind kind = Kinds.ALL.get(target.kind());
    ResourceDefinitionContext ctx = new ResourceDefinitionContext.Builder()
        .withGroup(kind.group())
        .withVersion(kind.version())
        .withKind(kind.kind())
        .withPlural(kind.plural())
        .withNamespaced(true)
        .build();
    // get() answers null for a missing object, and for a kind this cluster does not serve
    // (a Rollout without Argo Rollouts installed), which is also a 404.
    GenericKubernetesResource r = client.genericKubernetesResources(ctx)
        .inNamespace(target.namespace()).withName(target.name()).get();
    return r == null ? Optional.empty() : Optional.ofNullable(r.getMetadata().getUid());
  }

  @Override
  public AccessChecker accessFor(Map<String, String> annotations) {
    String user = annotations.get(Annotations.REQUESTED_BY);
    if (user == null || user.isEmpty()) {
      return null;
    }
    List<String> groups = List.of();
    String g = annotations.get(Annotations.REQUESTER_GROUPS);
    if (g != null && !g.isEmpty()) {
      try {
        groups = Json.MAPPER.readValue(g, new TypeReference<List<String>>() {});
      } catch (RuntimeException e) {
        groups = Arrays.asList(g.split(","));
      }
    }
    return new SubjectAccessReviewChecker(client, user, null, groups, null);
  }

  @Override
  public void event(Experiment experiment, String type, String reason, String message) {
    String now = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
    Event ev = new EventBuilder()
        .withNewMetadata()
          .withGenerateName(experiment.name() + "-")
          .withNamespace(experiment.namespace())
        .endMetadata()
        .withNewInvolvedObject()
          .withApiVersion("chaos.opentooling.io/v1alpha1")
          .withKind("GremlinExperiment")
          .withNamespace(experiment.namespace())
          .withName(experiment.name())
        .endInvolvedObject()
        .withType(type)
        .withReason(reason)
        .withMessage(message.length() > 1000 ? message.substring(0, 1000) : message)
        .withFirstTimestamp(now)
        .withLastTimestamp(now)
        .withCount(1)
        .withNewSource().withComponent("chaos-operator").endSource()
        .build();
    try {
      client.v1().events().inNamespace(experiment.namespace()).resource(ev).create();
    } catch (KubernetesClientException e) {
      LOG.warn("{}: recording event {}: {}", experiment.key(), reason, e.getMessage());
    }
  }
}
