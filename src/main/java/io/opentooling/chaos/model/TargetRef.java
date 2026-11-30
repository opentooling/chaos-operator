package io.opentooling.chaos.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/** A Kubernetes object an experiment targets, as resolved by the operator. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record TargetRef(
    @JsonProperty("namespace") String namespace,
    @JsonProperty("kind") String kind,
    @JsonProperty("name") String name,
    @JsonProperty("uid") String uid) {}
