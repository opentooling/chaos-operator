package io.opentooling.chaos.model;

import java.util.Set;

/** Where an experiment is in its life. Stored as a string in the status. */
public final class Phase {
  /** Accepted, not sent to Gremlin yet. */
  public static final String PENDING = "Pending";
  /** Being sent to Gremlin. */
  public static final String LAUNCHING = "Launching";
  /** Gremlin accepted it; impact may be active. */
  public static final String RUNNING = "Running";
  /** Gremlin reports it finished successfully. */
  public static final String SUCCEEDED = "Succeeded";
  /** Gremlin reports a failure, or it could not be sent. */
  public static final String FAILED = "Failed";
  /** Halted: spec.halt, maxDuration reached, or deleted. */
  public static final String HALTED = "Halted";
  /** The tenancy policy refused it; never sent. */
  public static final String REJECTED = "Rejected";

  private static final Set<String> TERMINAL = Set.of(SUCCEEDED, FAILED, HALTED, REJECTED);

  public static boolean terminal(String phase) {
    return phase != null && TERMINAL.contains(phase);
  }

  private Phase() {}
}
