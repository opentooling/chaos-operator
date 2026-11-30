package io.opentooling.chaos.model;

/** Names the operator writes on experiments. */
public final class Annotations {
  /**
   * Who created the experiment. The admission webhook overwrites it on create and restores it on
   * update, so tenants cannot set or change it.
   */
  public static final String REQUESTED_BY = "chaos.opentooling.io/requested-by";
  /** The creator's groups, as a JSON list. Same protection as {@link #REQUESTED_BY}. */
  public static final String REQUESTER_GROUPS = "chaos.opentooling.io/requester-groups";
  /** Makes sure an attack is halted in Gremlin before its experiment goes away. */
  public static final String FINALIZER = "chaos.opentooling.io/halt-attack";

  private Annotations() {}
}
