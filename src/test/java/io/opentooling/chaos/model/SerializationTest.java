package io.opentooling.chaos.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentooling.chaos.Json;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * Serialises the model classes the way the operator does when it writes a status. Bean
 * serialisation loads Jackson annotation classes that tree serialisation never touches, so this
 * catches a jackson-annotations jar too old for jackson-databind (NoClassDefFoundError:
 * JsonApplyView) before it reaches a cluster.
 */
class SerializationTest {

  @Test
  void statusRoundTrips() {
    ExperimentStatus s = new ExperimentStatus();
    s.phase = Phase.RUNNING;
    s.attackId = "attack-1";
    s.targets = List.of(new TargetRef("team-a", "DEPLOYMENT", "checkout", "uid-1"));
    Condition c = new Condition();
    c.type = "Ready";
    c.status = "False";
    c.reason = "Running";
    c.message = "";
    c.lastTransitionTime = "2026-12-01T09:00:00Z";
    s.conditions = List.of(c);

    String json = Json.MAPPER.writeValueAsString(s);
    JsonNode n = Json.MAPPER.readTree(json);
    assertEquals("attack-1", n.get("attackID").asString(), "the status field is attackID, as in the CRD");
    assertFalse(n.has("stage"), "unset fields are left out, so a merge patch does not clear them");
    assertEquals("uid-1", n.get("targets").get(0).get("uid").asString());

    ExperimentStatus back = Json.MAPPER.readValue(json, ExperimentStatus.class);
    assertEquals("attack-1", back.attackId);
    assertEquals("Ready", back.conditions.get(0).type);
  }

  @Test
  void specRoundTrips() {
    ExperimentSpec spec = Json.MAPPER.readValue(
        "{\"api\":\"Kubernetes\",\"maxDuration\":\"5m\",\"halt\":true,\"experiment\":{\"a\":[1,2.5]}}", ExperimentSpec.class);
    assertTrue(spec.halted());
    JsonNode n = Json.MAPPER.readTree(Json.MAPPER.writeValueAsString(spec));
    assertEquals("{\"a\":[1,2.5]}", n.get("experiment").toString());
  }
}
