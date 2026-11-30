package io.opentooling.chaos.admission;

import io.opentooling.chaos.Json;
import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.model.ExperimentSpec;
import io.opentooling.chaos.policy.AccessChecker;
import io.opentooling.chaos.policy.Decision;
import io.opentooling.chaos.policy.Durations;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyDenied;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The admission webhook for GremlinExperiments, where the tenancy policy sees who is asking. It
 * records the requester on the experiment, refuses experiments the policy does not allow, and
 * keeps the experiment, that record and the finalizer from being changed.
 *
 * <p>It works on the AdmissionReview JSON only, so it is independent of the HTTP framework.
 */
public final class Admission {

  private static final Logger LOG = LoggerFactory.getLogger(Admission.class);

  /** Builds the access check for the user making the request. */
  @FunctionalInterface
  public interface AccessFactory {
    AccessChecker forUser(String user, String uid, List<String> groups, Map<String, List<String>> extra);
  }

  /** The outcome for one request. {@code patch} is a JSON Patch, or null for none. */
  public record Result(boolean allowed, int code, String message, ArrayNode patch) {
    static Result allow() {
      return new Result(true, 200, null, null);
    }

    static Result deny(String message) {
      return new Result(false, 403, message, null);
    }

    static Result error(int code, String message) {
      return new Result(false, code, message, null);
    }
  }

  private final Policy policy;
  private final AccessFactory access;
  private final String operatorUser;

  /**
   * @param operatorUser the operator's own username (system:serviceaccount:ns:name), the only
   *     user allowed to remove the finalizer that halts an attack on deletion
   */
  public Admission(Policy policy, AccessFactory access, String operatorUser) {
    this.policy = policy;
    this.access = access;
    this.operatorUser = operatorUser;
  }

  /** Answers an AdmissionReview with an AdmissionReview carrying the response. */
  public JsonNode review(JsonNode review) {
    JsonNode request = review.path("request");
    Result r;
    try {
      r = admit(request);
    } catch (RuntimeException e) {
      LOG.error("admission failed", e);
      r = Result.error(500, e.getMessage());
    }
    ObjectNode out = Json.MAPPER.createObjectNode();
    out.put("apiVersion", review.path("apiVersion").asString("admission.k8s.io/v1"));
    out.put("kind", "AdmissionReview");
    ObjectNode resp = out.putObject("response");
    resp.put("uid", request.path("uid").asString(""));
    resp.put("allowed", r.allowed());
    if (!r.allowed()) {
      ObjectNode status = resp.putObject("status");
      status.put("code", r.code());
      status.put("message", r.message());
    }
    if (r.allowed() && r.patch() != null && !r.patch().isEmpty()) {
      resp.put("patchType", "JSONPatch");
      resp.put("patch", Base64.getEncoder().encodeToString(
          Json.MAPPER.writeValueAsString(r.patch()).getBytes(StandardCharsets.UTF_8)));
    }
    return out;
  }

  /** Decides one AdmissionRequest. */
  public Result admit(JsonNode request) {
    String operation = request.path("operation").asString("");
    JsonNode object = request.path("object");
    String namespace = object.path("metadata").path("namespace").asString("");
    if (namespace.isEmpty()) {
      namespace = request.path("namespace").asString("");
    }
    return switch (operation) {
      case "CREATE" -> create(request, object, namespace);
      case "UPDATE" -> update(request, object);
      default -> Result.allow();
    };
  }

  private Result create(JsonNode request, JsonNode object, String namespace) {
    JsonNode userInfo = request.path("userInfo");
    String user = userInfo.path("username").asString("");
    ExperimentSpec spec = spec(object);
    Duration maxDuration;
    try {
      maxDuration = Durations.parse(spec.maxDuration);
    } catch (IllegalArgumentException e) {
      return Result.deny("spec.maxDuration: " + e.getMessage());
    }
    List<String> groups = strings(userInfo.path("groups"));
    Map<String, List<String>> extra = new LinkedHashMap<>();
    for (Map.Entry<String, JsonNode> e : userInfo.path("extra").properties()) {
      extra.put(e.getKey(), strings(e.getValue()));
    }
    AccessChecker checker = access.forUser(user, userInfo.path("uid").asString(""), groups, extra);

    Decision decision;
    try {
      decision = policy.evaluate(
          new Policy.Request(namespace, spec.effectiveApi(), spec.experiment, maxDuration), checker);
    } catch (PolicyDenied d) {
      LOG.info("experiment {}/{} by {} refused: {}", namespace, name(object), user, d.getMessage());
      return Result.deny(d.getMessage());
    } catch (Exception e) {
      return Result.error(500, e.getMessage());
    }
    LOG.info("experiment {}/{} by {} admitted, privileged={} namespaces={}",
        namespace, name(object), user, decision.privileged(), decision.namespaces());

    // Record who asked, overwriting anything the request carried, so the operator can check
    // their access again when it launches the attack.
    Map<String, String> want = new LinkedHashMap<>();
    want.put(Annotations.REQUESTED_BY, user);
    want.put(Annotations.REQUESTER_GROUPS, Json.MAPPER.writeValueAsString(groups));
    return setAnnotations(object.path("metadata").get("annotations"), want);
  }

  private Result update(JsonNode request, JsonNode object) {
    JsonNode old = request.path("oldObject");
    String user = request.path("userInfo").path("username").asString("");

    // Without the finalizer, deleting an experiment would leave its attack running past
    // maxDuration, so only the operator removes it (once the attack is halted).
    if (strings(old.path("metadata").path("finalizers")).contains(Annotations.FINALIZER)
        && !strings(object.path("metadata").path("finalizers")).contains(Annotations.FINALIZER)
        && !user.equals(operatorUser)) {
      return Result.deny("only the operator removes the " + Annotations.FINALIZER
          + " finalizer; delete the experiment and it halts the attack first");
    }

    // Status, finalizer and deletion updates don't touch the spec, so only spec changes are
    // refused. spec.halt is the one field that may change.
    ExperimentSpec before = spec(old);
    ExperimentSpec after = spec(object);
    if (!before.effectiveApi().equals(after.effectiveApi()) || !Objects.equals(before.maxDuration, after.maxDuration)) {
      return Result.deny("spec.api and spec.maxDuration cannot be changed; create a new experiment");
    }
    if (!Objects.equals(before.experiment, after.experiment)) {
      return Result.deny("spec.experiment cannot be changed; create a new experiment");
    }

    // Put back the requester recorded at creation, whatever the update says.
    JsonNode oldAnnotations = old.path("metadata").path("annotations");
    Map<String, String> want = new LinkedHashMap<>();
    for (String k : List.of(Annotations.REQUESTED_BY, Annotations.REQUESTER_GROUPS)) {
      JsonNode v = oldAnnotations.get(k);
      want.put(k, v != null && v.isString() ? v.stringValue() : null);
    }
    return setAnnotations(object.path("metadata").get("annotations"), want);
  }

  /**
   * A JSON patch that makes the annotations in {@code want} hold (null: absent), given the
   * object's current annotations, and touches nothing else.
   */
  static Result setAnnotations(JsonNode current, Map<String, String> want) {
    ArrayNode ops = Json.MAPPER.createArrayNode();
    if (current == null || !current.isObject()) {
      ObjectNode add = Json.MAPPER.createObjectNode();
      want.forEach((k, v) -> {
        if (v != null) {
          add.put(k, v);
        }
      });
      if (add.isEmpty()) {
        return Result.allow();
      }
      ops.addObject().put("op", "add").put("path", "/metadata/annotations").set("value", add);
      return new Result(true, 200, null, ops);
    }
    for (Map.Entry<String, String> e : new java.util.TreeMap<>(want).entrySet()) {
      JsonNode got = current.get(e.getKey());
      String path = "/metadata/annotations/" + escape(e.getKey());
      if (e.getValue() == null && got != null) {
        ops.addObject().put("op", "remove").put("path", path);
      } else if (e.getValue() != null && (got == null || !got.isString() || !got.stringValue().equals(e.getValue()))) {
        ops.addObject().put("op", "add").put("path", path).put("value", e.getValue());
      }
    }
    return ops.isEmpty() ? Result.allow() : new Result(true, 200, null, ops);
  }

  private static ExperimentSpec spec(JsonNode object) {
    JsonNode s = object.path("spec");
    return s.isObject() ? Json.MAPPER.treeToValue(s, ExperimentSpec.class) : new ExperimentSpec();
  }

  private static String name(JsonNode object) {
    return object.path("metadata").path("name").asString("");
  }

  private static List<String> strings(JsonNode array) {
    List<String> out = new ArrayList<>();
    if (array != null && array.isArray()) {
      for (JsonNode n : array) {
        if (n.isString()) {
          out.add(n.stringValue());
        }
      }
    }
    return out;
  }

  /** Encodes a key for a JSON pointer (RFC 6901). */
  static String escape(String key) {
    return key.replace("~", "~0").replace("/", "~1");
  }
}
