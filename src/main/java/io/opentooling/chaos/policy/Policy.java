package io.opentooling.chaos.policy;

import io.opentooling.chaos.Json;
import io.opentooling.chaos.model.Apis;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Decides whether a namespace may run a Gremlin experiment, and against what.
 *
 * <p>This is the tenancy boundary of the operator, so it fails closed: in a tenant namespace any
 * part of the experiment JSON it does not understand is refused, because an unknown targeting
 * field could select containers outside the namespaces the team may use.
 */
public final class Policy {

  /**
   * An experiment to evaluate.
   *
   * @param namespace the experiment's own namespace
   * @param api Kubernetes, Attacks or LegacyAttacks; null means Kubernetes
   * @param experiment the Gremlin request body
   * @param maxDuration as requested; zero if unset
   */
  public record Request(String namespace, String api, JsonNode experiment, Duration maxDuration) {}

  private static final Pattern DNS1123 = Pattern.compile("^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$");

  // Fields a tenant experiment may use, by level. Anything else is refused.
  private static final List<String> TOP_LEVEL =
      List.of("impactDefinition", "targetDefinition", "includeNewTargets", "continueOnEmptyTargets");
  private static final List<String> TARGET_DEFINITION = List.of("strategy");
  private static final List<String> STRATEGY = List.of("k8sObjects", "containerSelection", "count", "percentage");
  private static final List<String> K8S_OBJECT = List.of("clusterId", "uid", "namespace", "name", "kind");

  private final PolicyConfig config;

  public Policy(PolicyConfig config) {
    this.config = config;
  }

  public PolicyConfig config() {
    return config;
  }

  /** Applies the policy. Throws {@link PolicyDenied} to refuse; anything else is a failure to decide. */
  public Decision evaluate(Request req, AccessChecker access) throws Exception {
    String api = req.api() == null || req.api().isEmpty() ? Apis.KUBERNETES : req.api();
    if (!Apis.ALL.contains(api)) {
      throw new PolicyDenied("unknown api \"" + api + "\"");
    }
    JsonNode body = req.experiment();
    if (body == null || !body.isObject()) {
      throw new PolicyDenied("spec.experiment must be a JSON object");
    }
    Duration requested = req.maxDuration() == null ? Duration.ZERO : req.maxDuration();

    if (config.isPrivileged(req.namespace())) {
      Duration max = requested.isZero() ? config.maxDuration() : requested;
      List<Target> targets = List.of();
      if (api.equals(Apis.KUBERNETES)) {
        // Best effort, for the status only: privileged experiments are not restricted.
        targets = k8sObjects(body, false, new ArrayList<>());
      }
      return new Decision(true, targets, namespacesOf(targets), max);
    }

    List<String> reasons = new ArrayList<>();
    if (!api.equals(Apis.KUBERNETES)) {
      throw new PolicyDenied(
          "api " + api + " can target hosts and containers outside your namespaces and is only allowed in"
              + " privileged namespaces; use api Kubernetes");
    }

    unknownFields("spec.experiment", body, TOP_LEVEL, reasons);

    JsonNode impact = body.get("impactDefinition");
    if (impact == null || !impact.isObject()) {
      reasons.add("spec.experiment.impactDefinition must be an object");
    } else if (!config.allowedImpacts().isEmpty()) {
      String type = impactType(impact);
      if (type == null) {
        reasons.add("spec.experiment.impactDefinition has no commandType or type, so it cannot be checked"
            + " against the allowed impacts " + config.allowedImpacts());
      } else if (config.allowedImpacts().stream().noneMatch(type::equalsIgnoreCase)) {
        reasons.add("impact \"" + type + "\" is not allowed in tenant namespaces; allowed: " + config.allowedImpacts());
      }
    }

    JsonNode targetDef = body.get("targetDefinition");
    if (targetDef == null || !targetDef.isObject()) {
      reasons.add("spec.experiment.targetDefinition must be an object");
      throw new PolicyDenied(reasons);
    }
    unknownFields("spec.experiment.targetDefinition", targetDef, TARGET_DEFINITION, reasons);
    JsonNode strategy = targetDef.get("strategy");
    if (strategy == null || !strategy.isObject()) {
      reasons.add("spec.experiment.targetDefinition.strategy must be an object");
      throw new PolicyDenied(reasons);
    }
    unknownFields("spec.experiment.targetDefinition.strategy", strategy, STRATEGY, reasons);
    for (String k : List.of("count", "percentage")) {
      JsonNode v = strategy.get(k);
      if (v == null) {
        continue;
      }
      if (!v.isIntegralNumber() || !v.canConvertToLong() || v.longValue() < 0) {
        reasons.add("targetDefinition.strategy." + k + " must be a whole number");
        continue;
      }
      if (k.equals("percentage") && config.maxPercentage() > 0 && v.longValue() > config.maxPercentage()) {
        reasons.add("targetDefinition.strategy.percentage may be at most " + config.maxPercentage()
            + " in tenant namespaces");
      }
    }

    List<String> objectErrors = new ArrayList<>();
    List<Target> targets = k8sObjects(body, true, objectErrors);
    reasons.addAll(objectErrors);
    if (targets.isEmpty() && objectErrors.isEmpty()) {
      reasons.add("spec.experiment.targetDefinition.strategy.k8sObjects must name at least one object");
    }
    for (int i = 0; i < targets.size(); i++) {
      JsonNode raw = strategy.get("k8sObjects").get(i);
      JsonNode id = raw.get("clusterId");
      if (id != null && id.isString() && !id.stringValue().isEmpty() && !id.stringValue().equals(config.clusterId())) {
        reasons.add("k8sObjects[" + i + "] targets cluster \"" + id.stringValue()
            + "\"; experiments here may only target this cluster (\"" + config.clusterId() + "\")");
      }
      if (config.isProtected(targets.get(i).namespace())) {
        reasons.add("k8sObjects[" + i + "]: namespace " + targets.get(i).namespace()
            + " is protected and cannot be targeted from a tenant namespace");
      }
    }

    Duration max = requested;
    if (max.isZero()) {
      max = config.maxDuration();
    } else if (!config.maxDuration().isZero() && max.compareTo(config.maxDuration()) > 0) {
      reasons.add("spec.maxDuration " + Durations.format(requested) + " is longer than the "
          + Durations.format(config.maxDuration()) + " allowed in tenant namespaces");
    }

    if (!reasons.isEmpty()) {
      throw new PolicyDenied(reasons);
    }

    List<String> namespaces = namespacesOf(targets);
    for (String ns : namespaces) {
      if (ns.equals(req.namespace())) {
        continue;
      }
      if (access == null) {
        reasons.add("namespace " + ns + " is not this experiment's namespace, and no access check is available");
        continue;
      }
      boolean allowed;
      try {
        allowed = access.canTarget(ns);
      } catch (Exception e) {
        throw new Exception("checking access to namespace " + ns + ": " + e.getMessage(), e);
      }
      if (!allowed) {
        reasons.add("you cannot target namespace " + ns + ": you may not create GremlinExperiments there");
      }
    }
    if (!reasons.isEmpty()) {
      throw new PolicyDenied(reasons);
    }
    return new Decision(false, targets, namespaces, max);
  }

  /**
   * Reads targetDefinition.strategy.k8sObjects. With strict set, every entry must be a
   * well-formed reference to a kind in {@link Kinds}, using only the known fields, and any error
   * means no targets are returned.
   */
  private static List<Target> k8sObjects(JsonNode body, boolean strict, List<String> errors) {
    JsonNode list = body.path("targetDefinition").path("strategy").get("k8sObjects");
    if (list == null || !list.isArray()) {
      if (strict && list != null) {
        errors.add("spec.experiment.targetDefinition.strategy.k8sObjects must be a list");
      }
      return List.of();
    }
    List<Target> targets = new ArrayList<>();
    int before = errors.size();
    for (int i = 0; i < list.size(); i++) {
      JsonNode obj = list.get(i);
      if (!obj.isObject()) {
        errors.add("k8sObjects[" + i + "] must be an object");
        continue;
      }
      String where = "k8sObjects[" + i + "]";
      Target t = new Target(str(obj, "namespace"), str(obj, "kind").toUpperCase(java.util.Locale.ROOT),
          str(obj, "name"), str(obj, "uid"));
      if (strict) {
        int mine = errors.size();
        unknownFields(where, obj, K8S_OBJECT, errors);
        for (String k : K8S_OBJECT) {
          JsonNode v = obj.get(k);
          if (v != null && !v.isString()) {
            errors.add(where + "." + k + " must be a string");
          }
        }
        if (!DNS1123.matcher(t.namespace()).matches()) {
          errors.add(where + ".namespace must be a namespace name, got \"" + t.namespace() + "\"");
        }
        if (!DNS1123.matcher(t.name()).matches()) {
          errors.add(where + ".name must be an object name (no patterns), got \"" + t.name() + "\"");
        }
        if (!Kinds.ALL.containsKey(t.kind())) {
          errors.add(where + ".kind \"" + str(obj, "kind") + "\" is not a kind Gremlin can target");
        }
        if (errors.size() > mine) {
          continue;
        }
      }
      targets.add(t);
    }
    if (strict && errors.size() > before) {
      return List.of();
    }
    return targets;
  }

  private static String str(JsonNode obj, String key) {
    JsonNode v = obj.get(key);
    return v != null && v.isString() ? v.stringValue() : "";
  }

  private static String impactType(JsonNode impact) {
    for (String k : List.of("commandType", "type", "infraCommandType")) {
      JsonNode v = impact.get(k);
      if (v != null && v.isString() && !v.stringValue().isEmpty()) {
        return v.stringValue();
      }
    }
    return null;
  }

  private static void unknownFields(String where, JsonNode obj, List<String> allowed, List<String> errors) {
    TreeSet<String> unknown = new TreeSet<>();
    for (String k : obj.propertyNames()) {
      if (!allowed.contains(k)) {
        unknown.add(k);
      }
    }
    for (String k : unknown) {
      errors.add(where + "." + k + " is not allowed in tenant namespaces (allowed: " + String.join(", ", allowed) + ")");
    }
  }

  private static List<String> namespacesOf(List<Target> targets) {
    TreeSet<String> ns = new TreeSet<>();
    for (Target t : targets) {
      if (!t.namespace().isEmpty()) {
        ns.add(t.namespace());
      }
    }
    return List.copyOf(ns);
  }

  /**
   * Returns the experiment body with this cluster's ID filled into every k8sObjects entry that has
   * none, and, when {@code resolved} is given, each entry's uid and kind set from the live object
   * ({@code resolved.get(i)} belongs to {@code k8sObjects[i]}). Other content is unchanged.
   */
  public static JsonNode normalise(JsonNode experiment, String clusterId, List<Target> resolved) {
    JsonNode body = experiment.deepCopy();
    JsonNode list = body.path("targetDefinition").path("strategy").get("k8sObjects");
    int size = list != null && list.isArray() ? list.size() : 0;
    if (resolved != null && resolved.size() != size) {
      throw new IllegalArgumentException("resolved " + resolved.size() + " targets for " + size + " k8sObjects");
    }
    for (int i = 0; i < size; i++) {
      if (!(((ArrayNode) list).get(i) instanceof ObjectNode obj)) {
        continue;
      }
      JsonNode id = obj.get("clusterId");
      if (id == null || !id.isString() || id.stringValue().isEmpty()) {
        obj.put("clusterId", clusterId);
      }
      if (resolved != null) {
        obj.put("uid", resolved.get(i).uid());
        obj.put("kind", resolved.get(i).kind());
      }
    }
    return body;
  }

  /** For tests and tools: parse JSON with the operator's mapper. */
  static JsonNode parse(String json) {
    return Json.MAPPER.readTree(json);
  }
}
