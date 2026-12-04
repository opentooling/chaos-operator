package io.opentooling.chaos.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import tools.jackson.databind.JsonNode;

/** What the team asks for. */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
public class ExperimentSpec {

  /**
   * Gremlin API the experiment is sent to. When unset, worked out from the experiment JSON (see
   * {@link Apis#detect}).
   */
  @JsonProperty("api")
  public String api;

  /** The Gremlin request body, passed on unchanged apart from cluster ID and object UIDs. */
  @JsonProperty("experiment")
  public JsonNode experiment;

  /** Halt the attack after this long, as a Go-style duration ("10m", "1h30m"). */
  @JsonProperty("maxDuration")
  public String maxDuration;

  /** Stop the attack, or stop it starting. The one field that may change after creation. */
  @JsonProperty("halt")
  public Boolean halt;

  public String effectiveApi() {
    return api == null || api.isEmpty() ? Apis.detect(experiment) : api;
  }

  public boolean halted() {
    return Boolean.TRUE.equals(halt);
  }
}
