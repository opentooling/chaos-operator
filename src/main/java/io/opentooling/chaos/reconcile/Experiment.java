package io.opentooling.chaos.reconcile;

import io.opentooling.chaos.model.ExperimentSpec;
import io.opentooling.chaos.model.ExperimentStatus;
import java.util.List;
import java.util.Map;

/**
 * What the reconciler needs to know about a GremlinExperiment, independent of the Kubernetes
 * client, so the reconciler can be tested on its own.
 */
public record Experiment(
    String namespace,
    String name,
    long generation,
    boolean deleting,
    List<String> finalizers,
    Map<String, String> annotations,
    ExperimentSpec spec,
    ExperimentStatus status) {

  public Experiment {
    finalizers = finalizers == null ? List.of() : List.copyOf(finalizers);
    annotations = annotations == null ? Map.of() : Map.copyOf(annotations);
    spec = spec == null ? new ExperimentSpec() : spec;
    status = status == null ? new ExperimentStatus() : status;
  }

  public String key() {
    return namespace + "/" + name;
  }

  public Experiment withStatus(ExperimentStatus newStatus) {
    return new Experiment(namespace, name, generation, deleting, finalizers, annotations, spec, newStatus);
  }
}
