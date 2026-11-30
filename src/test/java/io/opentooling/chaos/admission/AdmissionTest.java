package io.opentooling.chaos.admission;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentooling.chaos.Json;
import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyConfig;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

class AdmissionTest {

  static final String OPERATOR = "system:serviceaccount:chaos-operator:chaos-operator";

  /** alice may create experiments in team-a-stage; nobody else anywhere. */
  static Admission admission() {
    Policy policy = new Policy(new PolicyConfig("prod-eu", List.of("chaos-platform"), List.of(), Duration.ZERO, List.of(), 0));
    return new Admission(policy, (user, uid, groups, extra) -> ns -> user.equals("alice") && ns.equals("team-a-stage"), OPERATOR);
  }

  static ObjectNode experiment(String ns, String targetNs) {
    return (ObjectNode) Json.MAPPER.readTree("""
        {"apiVersion":"chaos.opentooling.io/v1alpha1","kind":"GremlinExperiment",
         "metadata":{"name":"cpu","namespace":"%s"},
         "spec":{"experiment":{"impactDefinition":{"commandType":"CPU"},
           "targetDefinition":{"strategy":{"k8sObjects":[{"namespace":"%s","kind":"POD","name":"web-0"}]}}}}}
        """.formatted(ns, targetNs));
  }

  static JsonNode request(String op, String user, JsonNode object, JsonNode old) {
    ObjectNode r = Json.MAPPER.createObjectNode();
    r.put("uid", "req-1").put("operation", op).put("namespace", object.path("metadata").path("namespace").asString());
    ObjectNode ui = r.putObject("userInfo");
    ui.put("username", user);
    ui.putArray("groups").add("team-a").add("system:authenticated");
    r.set("object", object);
    if (old != null) {
      r.set("oldObject", old);
    }
    return r;
  }

  static Map<String, JsonNode> patches(Admission.Result r) {
    Map<String, JsonNode> out = new HashMap<>();
    if (r.patch() != null) {
      for (JsonNode op : r.patch()) {
        out.put(op.get("op").asString() + " " + op.get("path").asString(), op.get("value"));
      }
    }
    return out;
  }

  static ObjectNode recorded(ObjectNode e) {
    ObjectNode meta = (ObjectNode) e.get("metadata");
    meta.putObject("annotations").put(Annotations.REQUESTED_BY, "bob").put(Annotations.REQUESTER_GROUPS, "[\"team-a\"]");
    meta.putArray("finalizers").add(Annotations.FINALIZER);
    return e;
  }

  @Test
  void createRecordsTheRequester() {
    Admission.Result r = admission().admit(request("CREATE", "bob", experiment("team-a", "team-a"), null));
    assertTrue(r.allowed(), r.message());
    JsonNode ann = patches(r).get("add /metadata/annotations");
    assertEquals("bob", ann.get(Annotations.REQUESTED_BY).asString());
    assertEquals("[\"team-a\",\"system:authenticated\"]", ann.get(Annotations.REQUESTER_GROUPS).asString());

    // A forged requester is overwritten; unrelated annotations are left alone.
    ObjectNode forged = experiment("team-a", "team-a");
    ((ObjectNode) forged.get("metadata")).putObject("annotations").put(Annotations.REQUESTED_BY, "alice").put("other", "kept");
    Map<String, JsonNode> p = patches(admission().admit(request("CREATE", "bob", forged, null)));
    assertEquals("bob", p.get("add /metadata/annotations/chaos.opentooling.io~1requested-by").asString());
    assertFalse(p.containsKey("add /metadata/annotations/other"));
  }

  @Test
  void createChecksAccessToOtherNamespaces() {
    assertTrue(admission().admit(request("CREATE", "alice", experiment("team-a", "team-a-stage"), null)).allowed());
    Admission.Result bob = admission().admit(request("CREATE", "bob", experiment("team-a", "team-a-stage"), null));
    assertFalse(bob.allowed());
    assertEquals(403, bob.code());
    assertTrue(bob.message().contains("cannot target namespace team-a-stage"), bob.message());

    ObjectNode attacks = experiment("team-a", "x");
    ((ObjectNode) attacks.get("spec")).put("api", "Attacks");
    assertFalse(admission().admit(request("CREATE", "bob", attacks, null)).allowed());

    assertTrue(admission().admit(request("CREATE", "platform-sre", experiment("chaos-platform", "anything"), null)).allowed());

    ObjectNode badDuration = experiment("team-a", "team-a");
    ((ObjectNode) badDuration.get("spec")).put("maxDuration", "ten minutes");
    assertFalse(admission().admit(request("CREATE", "bob", badDuration, null)).allowed());
  }

  @Test
  void updates() {
    ObjectNode old = recorded(experiment("team-a", "team-a"));

    ObjectNode halt = recorded(experiment("team-a", "team-a"));
    ((ObjectNode) halt.get("spec")).put("halt", true);
    Admission.Result r = admission().admit(request("UPDATE", "bob", halt, old));
    assertTrue(r.allowed());
    assertNull(r.patch(), "setting spec.halt needs no patch");

    assertFalse(admission().admit(request("UPDATE", "bob", recorded(experiment("team-a", "team-b")), old)).allowed(),
        "changing spec.experiment must be refused");

    ObjectNode tampered = recorded(experiment("team-a", "team-a"));
    ObjectNode ann = (ObjectNode) tampered.get("metadata").get("annotations");
    ann.put(Annotations.REQUESTED_BY, "alice");
    ann.remove(Annotations.REQUESTER_GROUPS);
    Map<String, JsonNode> p = patches(admission().admit(request("UPDATE", "bob", tampered, old)));
    assertEquals("bob", p.get("add /metadata/annotations/chaos.opentooling.io~1requested-by").asString());
    assertEquals("[\"team-a\"]", p.get("add /metadata/annotations/chaos.opentooling.io~1requester-groups").asString());

    ObjectNode unfinalized = recorded(experiment("team-a", "team-a"));
    ((ObjectNode) unfinalized.get("metadata")).putArray("finalizers");
    assertFalse(admission().admit(request("UPDATE", "bob", unfinalized, old)).allowed(), "tenants may not remove the finalizer");
    assertTrue(admission().admit(request("UPDATE", OPERATOR, unfinalized, old)).allowed());
  }

  @Test
  void reviewWrapsTheResponse() {
    ObjectNode review = Json.MAPPER.createObjectNode();
    review.put("apiVersion", "admission.k8s.io/v1").put("kind", "AdmissionReview");
    review.set("request", request("CREATE", "bob", experiment("team-a", "team-a"), null));
    JsonNode out = admission().review(review);
    JsonNode resp = out.get("response");
    assertEquals("admission.k8s.io/v1", out.get("apiVersion").asString());
    assertEquals("req-1", resp.get("uid").asString());
    assertTrue(resp.get("allowed").asBoolean());
    assertEquals("JSONPatch", resp.get("patchType").asString());
    JsonNode patch = Json.MAPPER.readTree(new String(Base64.getDecoder().decode(resp.get("patch").asString()), StandardCharsets.UTF_8));
    assertEquals("/metadata/annotations", patch.get(0).get("path").asString());

    review.set("request", request("CREATE", "bob", experiment("team-a", "team-b"), null));
    resp = admission().review(review).get("response");
    assertFalse(resp.get("allowed").asBoolean());
    assertEquals(403, resp.get("status").get("code").asInt());
    assertFalse(resp.has("patch"));
  }
}
