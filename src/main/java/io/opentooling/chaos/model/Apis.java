package io.opentooling.chaos.model;

import java.util.Set;

/** The Gremlin APIs an experiment can be sent to. */
public final class Apis {
  /** {@code POST /kubernetes/attacks/new}: targets named Kubernetes objects. */
  public static final String KUBERNETES = "Kubernetes";
  /**
   * {@code POST /attacks}: the format the Gremlin web app generates (attackConfiguration). Tenants
   * may use it for named Kubernetes objects; hosts, containers and services are for privileged
   * namespaces only.
   */
  public static final String ATTACKS = "Attacks";
  /** {@code POST /attacks/new}: hosts and containers. Privileged namespaces only. */
  public static final String LEGACY_ATTACKS = "LegacyAttacks";

  public static final Set<String> ALL = Set.of(KUBERNETES, ATTACKS, LEGACY_ATTACKS);

  /**
   * The API an experiment is for, from its JSON, when spec.api is not set: attackConfiguration is
   * the attacks API's format (what the Gremlin web app generates); anything else is taken to be
   * the Kubernetes attack API's (impactDefinition and targetDefinition).
   */
  public static String detect(tools.jackson.databind.JsonNode experiment) {
    return experiment != null && experiment.has("attackConfiguration") ? ATTACKS : KUBERNETES;
  }

  private Apis() {}
}
