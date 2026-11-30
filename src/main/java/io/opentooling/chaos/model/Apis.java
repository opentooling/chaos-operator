package io.opentooling.chaos.model;

import java.util.Set;

/** The Gremlin APIs an experiment can be sent to. */
public final class Apis {
  /** {@code POST /kubernetes/attacks/new}: targets named Kubernetes objects. The only one tenants may use. */
  public static final String KUBERNETES = "Kubernetes";
  /** {@code POST /attacks}: services, hosts and containers. Privileged namespaces only. */
  public static final String ATTACKS = "Attacks";
  /** {@code POST /attacks/new}: hosts and containers. Privileged namespaces only. */
  public static final String LEGACY_ATTACKS = "LegacyAttacks";

  public static final Set<String> ALL = Set.of(KUBERNETES, ATTACKS, LEGACY_ATTACKS);

  private Apis() {}
}
