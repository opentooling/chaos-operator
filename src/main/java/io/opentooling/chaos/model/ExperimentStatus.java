package io.opentooling.chaos.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.ArrayList;
import java.util.List;

/** What the operator observed. Timestamps are RFC 3339 strings, as Kubernetes writes them. */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
public class ExperimentStatus {

  @JsonProperty("phase")
  public String phase;

  /** The Gremlin attack GUID. */
  @JsonProperty("attackID")
  public String attackId;

  /** The attack stage as Gremlin reports it. */
  @JsonProperty("stage")
  public String stage;

  @JsonProperty("privileged")
  public Boolean privileged;

  @JsonProperty("targets")
  public List<TargetRef> targets;

  @JsonProperty("startedAt")
  public String startedAt;

  /** When the operator halts the attack if it is still running (maxDuration). */
  @JsonProperty("haltAt")
  public String haltAt;

  @JsonProperty("finishedAt")
  public String finishedAt;

  @JsonProperty("message")
  public String message;

  @JsonProperty("observedGeneration")
  public Long observedGeneration;

  @JsonProperty("conditions")
  public List<Condition> conditions;

  public ExperimentStatus copy() {
    ExperimentStatus c = new ExperimentStatus();
    c.phase = phase;
    c.attackId = attackId;
    c.stage = stage;
    c.privileged = privileged;
    c.targets = targets == null ? null : new ArrayList<>(targets);
    c.startedAt = startedAt;
    c.haltAt = haltAt;
    c.finishedAt = finishedAt;
    c.message = message;
    c.observedGeneration = observedGeneration;
    c.conditions = conditions == null ? null : new ArrayList<>(conditions.stream().map(Condition::copy).toList());
    return c;
  }
}
