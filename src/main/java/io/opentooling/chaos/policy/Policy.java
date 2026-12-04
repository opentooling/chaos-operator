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
  // The attacks API (attackConfiguration), as the Gremlin web app generates it.
  private static final List<String> ATTACKS_TOP_LEVEL = List.of("attackConfiguration", "includeNewTargets");
  private static final List<String> ATTACK_CONFIGURATION = List.of("command", "sampling", "targets");
  private static final List<String> SAMPLING = List.of("type", "percent", "count");
  private static final List<String> ATTACK_TARGET = List.of("targetingStrategy");
  private static final List<String> KUBERNETES_STRATEGY = List.of("type", "isAll", "containerSelection", "names");
  private static final List<String> ATTACK_NAME = List.of("clusterId", "kind", "name", "namespace", "owningTeamId");

  private final PolicyConfig config;

  public Policy(PolicyConfig config) {
    this.config = config;
  }

  public PolicyConfig config() {
    return config;
  }

  /** Applies the policy. Throws {@link PolicyDenied} to refuse; anything else is a failure to decide. */
  public Decision evaluate(Request req, AccessChecker access) throws Exception {
    JsonNode body = req.experiment();
    if (body == null || !body.isObject()) {
      throw new PolicyDenied("spec.experiment must be a JSON object");
    }
    String api = req.api() == null || req.api().isEmpty() ? Apis.detect(body) : req.api();
    if (!Apis.ALL.contains(api)) {
      throw new PolicyDenied("unknown api \"" + api + "\"");
    }
    Duration requested = req.maxDuration() == null ? Duration.ZERO : req.maxDuration();

    if (config.isPrivileged(req.namespace())) {
      Duration max = requested.isZero() ? config.maxDuration() : requested;
      // Best effort, for the status only: privileged experiments are not restricted.
      List<Target> targets = objectRefs(api, body, false, new ArrayList<>()).stream().map(ObjectRef::target).toList();
      return new Decision(true, targets, namespacesOf(targets), max);
    }

    List<String> reasons = new ArrayList<>();
    List<ObjectRef> refs;
    switch (api) {
      case Apis.KUBERNETES -> refs = checkKubernetesFormat(body, reasons);
      case Apis.ATTACKS -> refs = checkAttacksFormat(body, reasons);
      default -> throw new PolicyDenied("api " + api + " can target hosts and containers outside your namespaces and is"
          + " only allowed in privileged namespaces");
    }
    if (refs == null) {
      throw new PolicyDenied(reasons);
    }

    for (ObjectRef r : refs) {
      if (r.clusterId() != null && !r.clusterId().isEmpty() && !r.clusterId().equals(config.clusterId())) {
        reasons.add(r.where() + " targets cluster \"" + r.clusterId()
            + "\"; experiments here may only target this cluster (\"" + config.clusterId() + "\")");
      }
      if (config.isProtected(r.target().namespace())) {
        reasons.add(r.where() + ": namespace " + r.target().namespace()
            + " is protected and cannot be targeted from a tenant namespace");
      }
    }
    List<Target> targets = refs.stream().map(ObjectRef::target).toList();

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

  /** A Kubernetes object named in the experiment, where it was named, and the cluster it names. */
  private record ObjectRef(String where, Target target, String clusterId) {}

  /**
   * The Kubernetes attack API's format (POST /kubernetes/attacks/new): impactDefinition, and
   * targetDefinition.strategy.k8sObjects. Returns the objects, or null if the layout is too broken
   * to go on (reasons say why).
   */
  private List<ObjectRef> checkKubernetesFormat(JsonNode body, List<String> reasons) {
    unknownFields("spec.experiment", body, TOP_LEVEL, reasons);
    JsonNode impact = body.get("impactDefinition");
    if (impact == null || !impact.isObject()) {
      reasons.add("spec.experiment.impactDefinition must be an object");
    } else {
      checkImpact("spec.experiment.impactDefinition", impact, reasons);
    }
    JsonNode targetDef = body.get("targetDefinition");
    if (targetDef == null || !targetDef.isObject()) {
      reasons.add("spec.experiment.targetDefinition must be an object");
      return null;
    }
    unknownFields("spec.experiment.targetDefinition", targetDef, TARGET_DEFINITION, reasons);
    JsonNode strategy = targetDef.get("strategy");
    if (strategy == null || !strategy.isObject()) {
      reasons.add("spec.experiment.targetDefinition.strategy must be an object");
      return null;
    }
    unknownFields("spec.experiment.targetDefinition.strategy", strategy, STRATEGY, reasons);
    checkWholeNumbers("targetDefinition.strategy", strategy, List.of("count", "percentage"), "percentage", reasons);

    int before = reasons.size();
    List<ObjectRef> refs = objectRefs(Apis.KUBERNETES, body, true, reasons);
    if (refs.isEmpty() && reasons.size() == before) {
      reasons.add("spec.experiment.targetDefinition.strategy.k8sObjects must name at least one object");
    }
    return refs;
  }

  /**
   * The attacks API's format (POST /attacks), as the Gremlin web app's experiment builder generates
   * it: attackConfiguration with command, sampling and targets. Tenants may use it when every
   * target is a list of named Kubernetes objects; anything that could reach further (all objects,
   * hosts, containers, services, selectors, unknown fields) is refused.
   */
  private List<ObjectRef> checkAttacksFormat(JsonNode body, List<String> reasons) {
    unknownFields("spec.experiment", body, ATTACKS_TOP_LEVEL, reasons);
    JsonNode config = body.get("attackConfiguration");
    if (config == null || !config.isObject()) {
      reasons.add("spec.experiment.attackConfiguration must be an object");
      return null;
    }
    String where = "spec.experiment.attackConfiguration";
    unknownFields(where, config, ATTACK_CONFIGURATION, reasons);
    JsonNode command = config.get("command");
    if (command == null || !command.isObject()) {
      reasons.add(where + ".command must be an object");
    } else {
      checkImpact(where + ".command", command, reasons);
    }
    JsonNode sampling = config.get("sampling");
    if (sampling != null) {
      if (!sampling.isObject()) {
        reasons.add(where + ".sampling must be an object");
      } else {
        unknownFields(where + ".sampling", sampling, SAMPLING, reasons);
        JsonNode type = sampling.get("type");
        if (type != null && !type.isString()) {
          reasons.add(where + ".sampling.type must be a string");
        }
        checkWholeNumbers("attackConfiguration.sampling", sampling, List.of("count", "percent"), "percent", reasons);
      }
    }
    JsonNode targets = config.get("targets");
    if (targets == null || !targets.isArray() || targets.isEmpty()) {
      reasons.add(where + ".targets must be a list of at least one target");
      return null;
    }
    for (int i = 0; i < targets.size(); i++) {
      String t = where + ".targets[" + i + "]";
      JsonNode target = targets.get(i);
      if (!target.isObject()) {
        reasons.add(t + " must be an object");
        continue;
      }
      unknownFields(t, target, ATTACK_TARGET, reasons);
      JsonNode strategy = target.get("targetingStrategy");
      if (strategy == null || !strategy.isObject()) {
        reasons.add(t + ".targetingStrategy must be an object");
        continue;
      }
      String ts = t + ".targetingStrategy";
      JsonNode type = strategy.get("type");
      if (type == null || !type.isString() || !type.stringValue().equals("Kubernetes")) {
        reasons.add(ts + ".type is " + (type == null ? "missing" : type) + "; only Kubernetes targets (named objects)"
            + " are allowed in tenant namespaces. Host, container and service targets can reach outside your"
            + " namespaces");
        continue;
      }
      unknownFields(ts, strategy, KUBERNETES_STRATEGY, reasons);
      JsonNode isAll = strategy.get("isAll");
      if (isAll != null && !(isAll.isBoolean() && !isAll.booleanValue())) {
        reasons.add(ts + ".isAll targets every Kubernetes object in the cluster; name the objects instead");
      }
      JsonNode names = strategy.get("names");
      if (names == null || !names.isArray() || names.isEmpty()) {
        reasons.add(ts + ".names must name at least one object");
      }
    }
    int before = reasons.size();
    List<ObjectRef> refs = objectRefs(Apis.ATTACKS, body, true, reasons);
    return reasons.size() > before ? List.of() : refs;
  }

  private void checkImpact(String where, JsonNode impact, List<String> reasons) {
    if (config.allowedImpacts().isEmpty()) {
      return;
    }
    String type = impactType(impact);
    if (type == null) {
      reasons.add(where + " has no commandType, infraCommandType or type, so it cannot be checked against the"
          + " allowed impacts " + config.allowedImpacts());
    } else if (config.allowedImpacts().stream().noneMatch(type::equalsIgnoreCase)) {
      reasons.add("impact \"" + type + "\" is not allowed in tenant namespaces; allowed: " + config.allowedImpacts());
    }
  }

  private void checkWholeNumbers(String where, JsonNode obj, List<String> keys, String percentKey, List<String> reasons) {
    for (String k : keys) {
      JsonNode v = obj.get(k);
      if (v == null) {
        continue;
      }
      if (!v.isIntegralNumber() || !v.canConvertToLong() || v.longValue() < 0) {
        reasons.add(where + "." + k + " must be a whole number");
        continue;
      }
      if (k.equals(percentKey) && config.maxPercentage() > 0 && v.longValue() > config.maxPercentage()) {
        reasons.add(where + "." + k + " may be at most " + config.maxPercentage() + " in tenant namespaces");
      }
    }
  }

  /**
   * The Kubernetes objects an experiment names, in either format. With strict set, every entry
   * must be a well-formed reference to a kind in {@link Kinds}, using only the known fields; errors
   * are added to {@code errors}.
   */
  private static List<ObjectRef> objectRefs(String api, JsonNode body, boolean strict, List<String> errors) {
    List<ObjectRef> out = new ArrayList<>();
    if (Apis.KUBERNETES.equals(api)) {
      JsonNode list = body.path("targetDefinition").path("strategy").get("k8sObjects");
      if (list != null && !list.isArray()) {
        if (strict) {
          errors.add("spec.experiment.targetDefinition.strategy.k8sObjects must be a list");
        }
        return out;
      }
      parseObjects(list, "k8sObjects", K8S_OBJECT, strict, errors, out);
    } else if (Apis.ATTACKS.equals(api)) {
      JsonNode targets = body.path("attackConfiguration").get("targets");
      if (targets != null && targets.isArray()) {
        for (int i = 0; i < targets.size(); i++) {
          JsonNode strategy = targets.get(i).path("targetingStrategy");
          if (!"Kubernetes".equals(strategy.path("type").asString(""))) {
            continue;
          }
          parseObjects(strategy.get("names"), "attackConfiguration.targets[" + i + "].targetingStrategy.names",
              ATTACK_NAME, strict, errors, out);
        }
      }
    }
    return out;
  }

  private static void parseObjects(JsonNode list, String path, List<String> fields, boolean strict, List<String> errors,
      List<ObjectRef> out) {
    if (list == null || !list.isArray()) {
      return;
    }
    for (int i = 0; i < list.size(); i++) {
      JsonNode obj = list.get(i);
      String where = path + "[" + i + "]";
      if (!obj.isObject()) {
        if (strict) {
          errors.add(where + " must be an object");
        }
        continue;
      }
      Target t = new Target(str(obj, "namespace"), str(obj, "kind").toUpperCase(java.util.Locale.ROOT),
          str(obj, "name"), str(obj, "uid"));
      if (strict) {
        int mine = errors.size();
        unknownFields(where, obj, fields, errors);
        for (String k : fields) {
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
      out.add(new ObjectRef(where, t, str(obj, "clusterId")));
    }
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
   * Returns the Kubernetes-API experiment body with this cluster's ID filled into every k8sObjects
   * entry that has none, and, when {@code resolved} is given, each entry's uid and kind set from
   * the live object ({@code resolved.get(i)} belongs to {@code k8sObjects[i]}). Other content is
   * unchanged.
   */
  public static JsonNode normalise(JsonNode experiment, String clusterId, List<Target> resolved) {
    return normalise(Apis.KUBERNETES, experiment, clusterId, resolved);
  }

  /**
   * As {@link #normalise(JsonNode, String, List)}, for either format. In the attacks format the
   * cluster ID is filled into each targetingStrategy.names entry; that format has no uid field, so
   * resolved objects are checked to exist but not pinned.
   */
  public static JsonNode normalise(String api, JsonNode experiment, String clusterId, List<Target> resolved) {
    JsonNode body = experiment.deepCopy();
    List<ObjectNode> entries = new ArrayList<>();
    if (Apis.ATTACKS.equals(api)) {
      JsonNode targets = body.path("attackConfiguration").get("targets");
      if (targets != null && targets.isArray()) {
        for (JsonNode t : targets) {
          JsonNode strategy = t.path("targetingStrategy");
          JsonNode names = strategy.get("names");
          if ("Kubernetes".equals(strategy.path("type").asString("")) && names != null && names.isArray()) {
            for (JsonNode n : names) {
              if (n instanceof ObjectNode o) {
                entries.add(o);
              }
            }
          }
        }
      }
      for (ObjectNode o : entries) {
        fillClusterId(o, clusterId);
      }
      return body;
    }
    JsonNode list = body.path("targetDefinition").path("strategy").get("k8sObjects");
    int size = list != null && list.isArray() ? list.size() : 0;
    if (resolved != null && resolved.size() != size) {
      throw new IllegalArgumentException("resolved " + resolved.size() + " targets for " + size + " k8sObjects");
    }
    for (int i = 0; i < size; i++) {
      if (!(((ArrayNode) list).get(i) instanceof ObjectNode obj)) {
        continue;
      }
      fillClusterId(obj, clusterId);
      if (resolved != null) {
        obj.put("uid", resolved.get(i).uid());
        obj.put("kind", resolved.get(i).kind());
      }
    }
    return body;
  }

  private static void fillClusterId(ObjectNode obj, String clusterId) {
    JsonNode id = obj.get("clusterId");
    if (id == null || !id.isString() || id.stringValue().isEmpty()) {
      obj.put("clusterId", clusterId);
    }
  }

  /** For tests and tools: parse JSON with the operator's mapper. */
  static JsonNode parse(String json) {
    return Json.MAPPER.readTree(json);
  }
}
