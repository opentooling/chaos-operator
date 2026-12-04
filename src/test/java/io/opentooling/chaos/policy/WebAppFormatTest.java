package io.opentooling.chaos.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentooling.chaos.model.Apis;
import io.opentooling.chaos.model.ExperimentSpec;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * The attacks API's format, as the Gremlin web app's experiment builder generates it
 * (attackConfiguration), in a tenant namespace.
 */
class WebAppFormatTest {

  static Policy policy(List<String> impacts, int maxPercent) {
    return new Policy(new PolicyConfig("prod-eu", List.of("chaos-platform"), List.of("openshift-*", "kube-*"),
        Duration.ofMinutes(15), impacts, maxPercent));
  }

  /** What the web app generates, for the given names entries and strategy fields. */
  static String generated(String strategyExtra, String names) {
    return """
        {
          "attackConfiguration": {
            "command": {
              "infraCommandType": "cpu",
              "infraCommandArgs": {"type": "cpu", "length": 60, "cores": 1, "percent": 100,
                "cliArgs": ["cpu", "-l", "60", "-c", "1", "-p", "100"]}
            },
            "sampling": {"type": "Even", "percent": 100},
            "targets": [
              {
                "targetingStrategy": {
                  "type": "Kubernetes",
                  "isAll": false,
                  "containerSelection": {"selectionType": "ANY", "containerNames": []},
                  %s
                  "names": [%s]
                }
              }
            ]
          },
          "includeNewTargets": true
        }
        """.formatted(strategyExtra, names);
  }

  static String name(String ns, String kind, String n) {
    return "{\"clusterId\": \"prod-eu\", \"kind\": \"" + kind + "\", \"name\": \"" + n + "\", \"namespace\": \"" + ns
        + "\", \"owningTeamId\": \"team-uuid\"}";
  }

  static Policy.Request req(String ns, String json) {
    return new Policy.Request(ns, null, Policy.parse(json), Duration.ZERO);
  }

  static void denied(Policy p, Policy.Request r, AccessChecker a, String want) {
    PolicyDenied d = assertThrows(PolicyDenied.class, () -> p.evaluate(r, a));
    assertTrue(d.getMessage().contains(want), "denial \"" + d.getMessage() + "\" does not mention \"" + want + "\"");
  }

  @Test
  void theFormatIsRecognisedWithoutSpecApi() {
    JsonNode body = Policy.parse(generated("", name("team-a", "DEPLOYMENT", "checkout")));
    assertEquals(Apis.ATTACKS, Apis.detect(body));
    ExperimentSpec spec = new ExperimentSpec();
    spec.experiment = body;
    assertEquals(Apis.ATTACKS, spec.effectiveApi());
    spec.experiment = Policy.parse("{\"impactDefinition\":{},\"targetDefinition\":{}}");
    assertEquals(Apis.KUBERNETES, spec.effectiveApi());
  }

  @Test
  void whatTheWebAppGeneratesIsAdmittedInTheTeamsNamespaces() throws Exception {
    Decision d = policy(List.of(), 0).evaluate(req("team-a", generated("",
        name("team-a", "DEPLOYMENT", "checkout") + "," + name("team-a-stage", "statefulset", "db"))),
        ns -> ns.equals("team-a-stage"));
    assertFalse(d.privileged());
    assertEquals(List.of("team-a", "team-a-stage"), d.namespaces());
    assertEquals("STATEFULSET", d.targets().get(1).kind());
    assertEquals(Duration.ofMinutes(15), d.maxDuration());
  }

  @Test
  void otherNamespacesStillNeedAccess() {
    denied(policy(List.of(), 0), req("team-a", generated("", name("team-b", "DEPLOYMENT", "checkout"))),
        ns -> false, "you cannot target namespace team-b");
    denied(policy(List.of(), 0), req("team-a", generated("", name("openshift-ingress", "DEPLOYMENT", "router-default"))),
        ns -> true, "namespace openshift-ingress is protected");
    denied(policy(List.of(), 0), req("team-a", generated("", name("team-a", "DEPLOYMENT", "checkout")
        .replace("\"prod-eu\"", "\"prod-us\""))), null, "targets cluster \"prod-us\"");
  }

  @Test
  void targetingThatCouldReachFurtherIsRefused() {
    Policy p = policy(List.of(), 0);
    denied(p, req("team-a", generated("", name("team-a", "DEPLOYMENT", "checkout")).replace("\"isAll\": false", "\"isAll\": true")),
        null, "isAll targets every Kubernetes object in the cluster");
    denied(p, req("team-a", generated("", name("team-a", "DEPLOYMENT", "checkout")).replace("\"type\": \"Kubernetes\"", "\"type\": \"Host\"")),
        null, "only Kubernetes targets");
    denied(p, req("team-a", generated("\"labels\": {\"app\": \"x\"},", name("team-a", "DEPLOYMENT", "checkout"))),
        null, "targetingStrategy.labels is not allowed");
    denied(p, req("team-a", generated("", "")), null, "names must name at least one object");
    denied(p, req("team-a", generated("", name("team-a", "DEPLOYMENT", "check*"))), null, "no patterns");
    denied(p, req("team-a", generated("", name("team-a", "NODE", "worker-1"))), null, "kind \"NODE\" is not a kind");
    denied(p, req("team-a", generated("", name("team-a", "DEPLOYMENT", "checkout")).replace("\"includeNewTargets\": true",
        "\"includeNewTargets\": true, \"annotations\": {}")), null, "spec.experiment.annotations is not allowed");
  }

  @Test
  void limitsApplyToThisFormatToo() throws Exception {
    denied(policy(List.of(), 50), req("team-a", generated("", name("team-a", "DEPLOYMENT", "checkout"))), null,
        "attackConfiguration.sampling.percent may be at most 50");
    denied(policy(List.of("latency"), 0), req("team-a", generated("", name("team-a", "DEPLOYMENT", "checkout"))), null,
        "impact \"cpu\" is not allowed");
    policy(List.of("CPU"), 100).evaluate(req("team-a", generated("", name("team-a", "DEPLOYMENT", "checkout"))), null);
  }

  @Test
  void theClusterIdIsFilledInWhereMissing() {
    JsonNode body = Policy.parse(generated("", name("team-a", "DEPLOYMENT", "checkout").replace("\"clusterId\": \"prod-eu\", ", "")));
    JsonNode out = Policy.normalise(Apis.ATTACKS, body, "prod-eu", null);
    JsonNode n = out.path("attackConfiguration").path("targets").get(0).path("targetingStrategy").path("names").get(0);
    assertEquals("prod-eu", n.get("clusterId").asString());
    assertEquals("team-uuid", n.get("owningTeamId").asString());
    assertFalse(n.has("uid"), "the attacks format has no uid field; none is added");
    assertFalse(body.path("attackConfiguration").path("targets").get(0).path("targetingStrategy").path("names").get(0)
        .has("clusterId"), "the input is not modified");
  }
}
