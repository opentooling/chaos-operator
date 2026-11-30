package io.opentooling.chaos.policy;

import java.util.List;

/**
 * A policy refusal. Any other exception from {@link Policy#evaluate} is a failure to decide (the
 * API server could not be asked, say) and is worth retrying.
 */
public class PolicyDenied extends Exception {
  private final List<String> reasons;

  public PolicyDenied(List<String> reasons) {
    super(String.join("; ", reasons));
    this.reasons = List.copyOf(reasons);
  }

  public PolicyDenied(String reason) {
    this(List.of(reason));
  }

  public List<String> reasons() {
    return reasons;
  }
}
