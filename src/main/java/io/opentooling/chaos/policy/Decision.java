package io.opentooling.chaos.policy;

import java.time.Duration;
import java.util.List;

/**
 * An admitted experiment.
 *
 * @param privileged admitted under the privileged-namespace rules
 * @param targets the Kubernetes objects a Kubernetes-API experiment names, in order
 * @param namespaces the distinct target namespaces, sorted
 * @param maxDuration when the operator halts the attack; zero means never
 */
public record Decision(boolean privileged, List<Target> targets, List<String> namespaces, Duration maxDuration) {
  public Decision withTargets(List<Target> newTargets) {
    return new Decision(privileged, newTargets, namespaces, maxDuration);
  }
}
