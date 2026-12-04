package io.opentooling.chaos.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

class PolicyTest {

  /** Allows exactly the namespaces listed, and records what it was asked. */
  static final class FakeAccess implements AccessChecker {
    final List<String> allowed;
    final List<String> asked = new ArrayList<>();
    Exception failure;

    FakeAccess(String... allowed) {
      this.allowed = List.of(allowed);
    }

    @Override
    public boolean canTarget(String namespace) throws Exception {
      asked.add(namespace);
      if (failure != null) {
        throw failure;
      }
      return allowed.contains(namespace);
    }
  }

  static PolicyConfig config(List<String> allowedImpacts) {
    return new PolicyConfig("prod-eu", List.of("chaos-platform"), List.of("openshift-*", "kube-*", "gremlin"),
        Duration.ofMinutes(15), allowedImpacts, 50);
  }

  static Policy policy() {
    return new Policy(config(List.of()));
  }

  static final String CPU = "{\"commandType\":\"CPU\",\"commandArgs\":{\"cliArgs\":[\"cpu\",\"-l\",\"60\"],\"length\":60}}";

  static JsonNode exp(String objects) {
    return Policy.parse("{\"impactDefinition\":" + CPU + ",\"targetDefinition\":{\"strategy\":{\"k8sObjects\":["
        + objects + "],\"percentage\":50}}}");
  }

  static String obj(String ns, String kind, String name) {
    return "{\"namespace\":\"" + ns + "\",\"kind\":\"" + kind + "\",\"name\":\"" + name + "\"}";
  }

  static Policy.Request req(String ns, JsonNode experiment) {
    return new Policy.Request(ns, null, experiment, Duration.ZERO);
  }

  static void denied(Policy p, Policy.Request r, AccessChecker a, String want) {
    PolicyDenied d = assertThrows(PolicyDenied.class, () -> p.evaluate(r, a));
    assertTrue(d.getMessage().contains(want), "denial \"" + d.getMessage() + "\" does not mention \"" + want + "\"");
  }

  @Test
  void ownNamespaceNeedsNoAccessCheck() throws Exception {
    FakeAccess access = new FakeAccess();
    Decision d = policy().evaluate(req("team-a", exp(obj("team-a", "DEPLOYMENT", "checkout"))), access);
    assertTrue(access.asked.isEmpty(), "asked about " + access.asked);
    assertFalse(d.privileged());
    assertEquals(List.of("team-a"), d.namespaces());
    assertEquals(1, d.targets().size());
    assertEquals(Duration.ofMinutes(15), d.maxDuration());
  }

  @Test
  void otherNamespaceNeedsAccess() throws Exception {
    JsonNode e = exp(obj("team-a", "DEPLOYMENT", "checkout") + "," + obj("team-a-stage", "statefulset", "db"));
    Decision d = policy().evaluate(req("team-a", e), new FakeAccess("team-a-stage"));
    assertEquals(List.of("team-a", "team-a-stage"), d.namespaces());
    assertEquals("STATEFULSET", d.targets().get(1).kind());

    denied(policy(), req("team-a", e), new FakeAccess(), "you cannot target namespace team-a-stage");
    denied(policy(), req("team-a", e), null, "no access check is available");
  }

  @Test
  void accessCheckFailureIsNotADenial() {
    FakeAccess broken = new FakeAccess();
    broken.failure = new RuntimeException("apiserver down");
    Exception e = assertThrows(Exception.class,
        () -> policy().evaluate(req("team-a", exp(obj("team-b", "POD", "web-0"))), broken));
    assertFalse(e instanceof PolicyDenied, "a failed access check must be retryable, got " + e);
  }

  @Test
  void protectedNamespacesAreNeverTenantTargets() {
    denied(policy(), req("team-a", exp(obj("openshift-ingress", "DEPLOYMENT", "router-default"))),
        new FakeAccess("openshift-ingress"), "namespace openshift-ingress is protected");
  }

  @Test
  void tenantsMayOnlyUseTheKubernetesApi() {
    JsonNode raw = Policy.parse("{\"command\":{\"type\":\"cpu\"},\"target\":{\"type\":\"Random\"}}");
    denied(policy(), new Policy.Request("team-a", "LegacyAttacks", raw, Duration.ZERO), null, "only allowed in privileged namespaces");
    denied(policy(), new Policy.Request("team-a", "Attacks", raw, Duration.ZERO), null, "spec.experiment.target is not allowed");
    denied(policy(), new Policy.Request("team-a", "Nope", exp(obj("team-a", "POD", "x")), Duration.ZERO), null,
        "unknown api \"Nope\"");
  }

  @Test
  void unknownFieldsFailClosed() {
    String pod = obj("team-a", "POD", "x");
    Map<String, String> cases = Map.of(
        "{\"impactDefinition\":" + CPU + ",\"targetDefinition\":{\"strategy\":{\"k8sObjects\":[" + pod + "]}},\"target\":{\"type\":\"Random\"}}",
        "spec.experiment.target is not allowed",
        "{\"impactDefinition\":" + CPU + ",\"targetDefinition\":{\"strategy\":{\"k8sObjects\":[" + pod + "]},\"labelSelection\":{\"allNamespaces\":true}}}",
        "targetDefinition.labelSelection is not allowed",
        "{\"impactDefinition\":" + CPU + ",\"targetDefinition\":{\"strategy\":{\"k8sObjects\":[" + pod + "],\"k8sObjectsInternal\":[{\"namespace\":\"team-b\"}]}}}",
        "strategy.k8sObjectsInternal is not allowed",
        "{\"impactDefinition\":" + CPU + ",\"targetDefinition\":{\"strategy\":{\"k8sObjects\":[{\"namespace\":\"team-a\",\"kind\":\"POD\",\"name\":\"x\",\"labels\":{\"a\":\"b\"}}]}}}",
        "k8sObjects[0].labels is not allowed");
    cases.forEach((body, want) -> denied(policy(), req("team-a", Policy.parse(body)), null, want));
  }

  @Test
  void malformedTargets() {
    Map<String, String> cases = Map.of(
        "", "must name at least one object",
        obj("team-a", "DEPLOYMENT", ".*"), "no patterns",
        "{\"kind\":\"POD\",\"name\":\"x\"}", "namespace must be a namespace name",
        obj("team-a", "NODE", "worker-1"), "kind \"NODE\" is not a kind",
        "{\"clusterId\":\"prod-us\",\"namespace\":\"team-a\",\"kind\":\"POD\",\"name\":\"x\"}", "targets cluster \"prod-us\"",
        "{\"namespace\":\"team-a\",\"kind\":\"POD\",\"name\":7}", "k8sObjects[0].name must be a string");
    cases.forEach((objects, want) -> denied(policy(), req("team-a", exp(objects)), new FakeAccess(), want));

    denied(policy(), req("team-a", Policy.parse("[1,2]")), null, "must be a JSON object");
    denied(policy(), req("team-a", Policy.parse("{\"targetDefinition\":{\"strategy\":{\"k8sObjects\":\"x\"}}}")), null,
        "k8sObjects must be a list");
  }

  @Test
  void limits() throws Exception {
    Policy p = policy();
    denied(p, new Policy.Request("team-a", null, exp(obj("team-a", "POD", "x")), Duration.ofHours(1)), null,
        "longer than the 15m0s allowed");

    Decision d = p.evaluate(new Policy.Request("team-a", null, exp(obj("team-a", "POD", "x")), Duration.ofMinutes(1)), null);
    assertEquals(Duration.ofMinutes(1), d.maxDuration());

    String all = exp(obj("team-a", "POD", "x")).toString().replace("\"percentage\":50", "\"percentage\":100");
    denied(p, req("team-a", Policy.parse(all)), null, "percentage may be at most 50");
    String text = exp(obj("team-a", "POD", "x")).toString().replace("\"percentage\":50", "\"percentage\":\"all\"");
    denied(p, req("team-a", Policy.parse(text)), null, "percentage must be a whole number");

    denied(new Policy(config(List.of("latency", "packet_loss"))), req("team-a", exp(obj("team-a", "POD", "x"))), null,
        "impact \"CPU\" is not allowed");
    new Policy(config(List.of("cpu"))).evaluate(req("team-a", exp(obj("team-a", "POD", "x"))), null);
  }

  @Test
  void privilegedNamespaceIsUnrestricted() throws Exception {
    Decision d = policy().evaluate(new Policy.Request("chaos-platform", "Attacks",
        Policy.parse("{\"command\":{\"type\":\"shutdown\"},\"target\":{\"type\":\"Random\"}}"), Duration.ofHours(3)), null);
    assertTrue(d.privileged());
    assertEquals(Duration.ofHours(3), d.maxDuration());

    d = policy().evaluate(req("chaos-platform",
        exp(obj("openshift-ingress", "DEPLOYMENT", "router-default") + "," + obj("team-b", "POD", "x"))), null);
    assertEquals(List.of("openshift-ingress", "team-b"), d.namespaces());
    assertEquals(Duration.ofMinutes(15), d.maxDuration());
  }

  @Test
  void normaliseFillsClusterAndUidsAndKeepsEverythingElse() {
    JsonNode in = Policy.parse("{\"impactDefinition\":{\"commandType\":\"CPU\",\"commandArgs\":{\"length\":60,\"ratio\":0.25}},"
        + "\"targetDefinition\":{\"strategy\":{\"k8sObjects\":[{\"namespace\":\"team-a\",\"kind\":\"deployment\",\"name\":\"checkout\"},"
        + "{\"clusterId\":\"other\",\"namespace\":\"team-a\",\"kind\":\"POD\",\"name\":\"x\"}],\"percentage\":50}}}");
    JsonNode out = Policy.normalise(in, "prod-eu",
        List.of(new Target("team-a", "DEPLOYMENT", "checkout", "u-1"), new Target("team-a", "POD", "x", "u-2")));
    JsonNode o = out.path("targetDefinition").path("strategy").path("k8sObjects");
    assertEquals("prod-eu", o.get(0).get("clusterId").stringValue());
    assertEquals("u-1", o.get(0).get("uid").stringValue());
    assertEquals("DEPLOYMENT", o.get(0).get("kind").stringValue());
    assertEquals("other", o.get(1).get("clusterId").stringValue(), "an explicit cluster ID must be kept");
    assertEquals("0.25", out.path("impactDefinition").path("commandArgs").get("ratio").toString());
    assertEquals("60", out.path("impactDefinition").path("commandArgs").get("length").toString());
    assertFalse(in.path("targetDefinition").path("strategy").path("k8sObjects").get(0).has("uid"),
        "the input must not be modified");

    assertThrows(IllegalArgumentException.class,
        () -> Policy.normalise(in, "prod-eu", List.of(new Target("team-a", "POD", "x", "u-1"))));
  }

  @Test
  void configValidation() {
    assertThrows(IllegalArgumentException.class,
        () -> new PolicyConfig("", List.of(), List.of(), Duration.ZERO, List.of(), 0).validate());
    assertThrows(IllegalArgumentException.class,
        () -> new PolicyConfig("x", List.of(), List.of(), Duration.ZERO, List.of(), 101).validate());
    config(List.of()).validate();
  }

  @Test
  void globsAndDurations() {
    assertTrue(Glob.matches("openshift-*", "openshift-ingress"));
    assertFalse(Glob.matches("openshift-*", "my-openshift-thing"));
    assertTrue(Glob.matches("team-?", "team-a"));
    assertFalse(Glob.matches("a.b", "axb"), "dots are literal");
    assertEquals(Duration.ofMinutes(90), Durations.parse("1h30m"));
    assertEquals(Duration.ofMillis(1500), Durations.parse("1.5s"));
    assertEquals(Duration.ZERO, Durations.parse(null));
    assertThrows(IllegalArgumentException.class, () -> Durations.parse("10 minutes"));
    assertEquals("15m0s", Durations.format(Duration.ofMinutes(15)));
    assertEquals("1h0m0s", Durations.format(Duration.ofHours(1)));
  }
}
