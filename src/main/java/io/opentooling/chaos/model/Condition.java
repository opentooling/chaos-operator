package io.opentooling.chaos.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** A standard Kubernetes status condition. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class Condition {
  @JsonProperty("type")
  public String type;

  @JsonProperty("status")
  public String status;

  @JsonProperty("reason")
  public String reason;

  @JsonProperty("message")
  public String message;

  @JsonProperty("observedGeneration")
  public Long observedGeneration;

  @JsonProperty("lastTransitionTime")
  public String lastTransitionTime;

  public Condition copy() {
    Condition c = new Condition();
    c.type = type;
    c.status = status;
    c.reason = reason;
    c.message = message;
    c.observedGeneration = observedGeneration;
    c.lastTransitionTime = lastTransitionTime;
    return c;
  }
}
