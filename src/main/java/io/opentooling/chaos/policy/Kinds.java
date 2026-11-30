package io.opentooling.chaos.policy;

import java.util.Map;

/**
 * Every Kubernetes object kind Gremlin can target (its K8sTarget.kind enum), with the Kubernetes
 * resource the operator looks up to prove the object exists in the namespace named. All of them
 * are namespaced, and Gremlin resolves the containers it attacks from the object within that
 * namespace.
 */
public final class Kinds {

  /** A Kubernetes resource. {@code group} is empty for the core group. */
  public record Kind(String group, String version, String kind, String plural) {
    public String apiVersion() {
      return group.isEmpty() ? version : group + "/" + version;
    }
  }

  public static final Map<String, Kind> ALL =
      Map.ofEntries(
          Map.entry("DEPLOYMENT", new Kind("apps", "v1", "Deployment", "deployments")),
          Map.entry("REPLICASET", new Kind("apps", "v1", "ReplicaSet", "replicasets")),
          Map.entry("POD", new Kind("", "v1", "Pod", "pods")),
          Map.entry("DAEMONSET", new Kind("apps", "v1", "DaemonSet", "daemonsets")),
          Map.entry("STATEFULSET", new Kind("apps", "v1", "StatefulSet", "statefulsets")),
          Map.entry("SERVICE", new Kind("", "v1", "Service", "services")),
          Map.entry("INGRESS", new Kind("networking.k8s.io", "v1", "Ingress", "ingresses")),
          Map.entry("DEPLOYMENTCONFIG", new Kind("apps.openshift.io", "v1", "DeploymentConfig", "deploymentconfigs")),
          Map.entry("REPLICATIONCONTROLLER", new Kind("", "v1", "ReplicationController", "replicationcontrollers")),
          Map.entry("ROLLOUT", new Kind("argoproj.io", "v1alpha1", "Rollout", "rollouts")),
          Map.entry("HORIZONTALPODAUTOSCALER", new Kind("autoscaling", "v2", "HorizontalPodAutoscaler", "horizontalpodautoscalers")),
          Map.entry("PODDISRUPTIONBUDGET", new Kind("policy", "v1", "PodDisruptionBudget", "poddisruptionbudgets")));

  private Kinds() {}
}
