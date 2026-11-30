package io.opentooling.chaos.reconcile;

import io.opentooling.chaos.model.ExperimentStatus;
import io.opentooling.chaos.policy.AccessChecker;
import io.opentooling.chaos.policy.Target;
import java.util.Map;
import java.util.Optional;

/** The cluster, as the reconciler sees it. The Kubernetes implementation is in the kube package. */
public interface ExperimentStore {

  /** Reads an experiment straight from the API server, bypassing any cache. */
  Optional<Experiment> getFresh(String namespace, String name);

  /** Writes the status subresource (a merge patch, no optimistic locking). */
  void patchStatus(Experiment experiment, ExperimentStatus status);

  void addFinalizer(Experiment experiment);

  void removeFinalizer(Experiment experiment);

  /**
   * The UID of the object a target names, or empty if it does not exist (or its kind is not
   * served by this cluster). Throws on any other failure to look.
   */
  Optional<String> uidOf(Target target);

  /**
   * The access check for the requester the admission webhook recorded in these annotations, or
   * null if none is recorded.
   */
  AccessChecker accessFor(Map<String, String> annotations);

  /** Records a Kubernetes event on the experiment. {@code type} is Normal or Warning. */
  void event(Experiment experiment, String type, String reason, String message);
}
