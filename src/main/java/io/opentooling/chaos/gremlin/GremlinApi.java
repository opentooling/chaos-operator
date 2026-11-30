package io.opentooling.chaos.gremlin;

import tools.jackson.databind.JsonNode;

/** The parts of the Gremlin API the operator uses. */
public interface GremlinApi {

  /** Sends an attack and returns its GUID. */
  String create(String api, JsonNode body) throws GremlinApiException;

  /** Reads an attack's stage. */
  Attack get(String api, String id) throws GremlinApiException;

  /** Stops an attack. Halting one Gremlin no longer knows is not an error. */
  void halt(String api, String id, String reason) throws GremlinApiException;

  /** What the operator reads back about an attack. */
  record Attack(String stage, String stageLifecycle) {}
}
