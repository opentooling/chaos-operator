package io.opentooling.chaos.policy;

import java.time.Duration;
import java.util.List;

/**
 * The operator-wide policy, set by the platform team.
 *
 * @param clusterId this cluster's ID in Gremlin. Tenant experiments may only target it, and it is
 *     filled in where an experiment leaves it out.
 * @param privilegedNamespaces namespaces whose experiments may do anything: any API, any
 *     namespace, no limits. Only the platform team should be able to create objects in them.
 * @param protectedNamespaces glob patterns no tenant experiment may target, whatever access the
 *     requester has, e.g. {@code openshift-*}.
 * @param maxDuration the longest a tenant attack may run before the operator halts it, and the
 *     default for every experiment that sets none. Zero means no limit.
 * @param allowedImpacts impact types (impactDefinition commandType/type, case-insensitive) a
 *     tenant may run. Empty allows all.
 * @param maxPercentage cap on targetDefinition.strategy.percentage for tenants. Zero means no cap.
 */
public record PolicyConfig(
    String clusterId,
    List<String> privilegedNamespaces,
    List<String> protectedNamespaces,
    Duration maxDuration,
    List<String> allowedImpacts,
    int maxPercentage) {

  public PolicyConfig {
    privilegedNamespaces = privilegedNamespaces == null ? List.of() : List.copyOf(privilegedNamespaces);
    protectedNamespaces = protectedNamespaces == null ? List.of() : List.copyOf(protectedNamespaces);
    allowedImpacts = allowedImpacts == null ? List.of() : List.copyOf(allowedImpacts);
    maxDuration = maxDuration == null ? Duration.ZERO : maxDuration;
  }

  /** Reports configuration mistakes. */
  public void validate() {
    if (clusterId == null || clusterId.isBlank()) {
      throw new IllegalArgumentException("the Gremlin cluster ID is required (chaos.cluster-id)");
    }
    for (String p : protectedNamespaces) {
      if (p.isBlank()) {
        throw new IllegalArgumentException("protected namespace patterns may not be empty");
      }
    }
    if (maxDuration.isNegative() || maxPercentage < 0 || maxPercentage > 100) {
      throw new IllegalArgumentException("max duration must be >= 0 and max percentage 0-100");
    }
  }

  public boolean isPrivileged(String namespace) {
    return privilegedNamespaces.contains(namespace);
  }

  public boolean isProtected(String namespace) {
    for (String p : protectedNamespaces) {
      if (Glob.matches(p, namespace)) {
        return true;
      }
    }
    return false;
  }
}
