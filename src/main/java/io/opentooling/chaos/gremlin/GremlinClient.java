package io.opentooling.chaos.gremlin;

import io.opentooling.chaos.Json;
import io.opentooling.chaos.model.Apis;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import io.opentooling.chaos.net.OutboundHttp;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** A small client for Gremlin's attack endpoints, for one team. */
public class GremlinClient implements GremlinApi {
  private static final Logger LOG = LoggerFactory.getLogger(GremlinClient.class);

  /**
   * Every request to Gremlin and its answer, at DEBUG (chart value gremlin.logTraffic). The API
   * key is never logged.
   */
  private static final Logger TRAFFIC = LoggerFactory.getLogger("io.opentooling.chaos.gremlin.traffic");

  /** The last answer logged for each attack being watched. */
  private final java.util.Map<String, String> lastAnswer = new java.util.concurrent.ConcurrentHashMap<>();

  /** Gremlin's public API. */
  public static final String DEFAULT_BASE_URL = "https://api.gremlin.com/v1";

  private final String baseUrl;
  private final ApiKey apiKey;
  private final String teamId;
  private final Supplier<HttpClient> http;

  /** A client that connects directly, with the JVM's CAs. */
  public GremlinClient(String baseUrl, String apiKey, String teamId) {
    this(baseUrl, apiKey, teamId, new OutboundHttp(OutboundHttp.Settings.direct()));
  }

  /** A client whose connections (proxy, trusted CAs) come from {@code http}. */
  public GremlinClient(String baseUrl, String apiKey, String teamId, Supplier<HttpClient> http) {
    this.baseUrl = (baseUrl == null || baseUrl.isEmpty() ? DEFAULT_BASE_URL : baseUrl).replaceAll("/+$", "");
    this.apiKey = ApiKey.of(apiKey);
    this.teamId = teamId;
    this.http = http;
  }

  private record Paths(String create, String get, String halt, String haltMethod) {}

  private record Routed(Paths paths, String id) {}

  /** Where to read or halt one attack: Kubernetes attacks by their prefix, the rest by the api. */
  private static Routed route(String api, String id) throws GremlinApiException {
    if (id.startsWith(KUBERNETES_ID_PREFIX)) {
      return new Routed(paths(Apis.KUBERNETES), id.substring(KUBERNETES_ID_PREFIX.length()));
    }
    return new Routed(paths(api), id);
  }

  private static Paths paths(String api) throws GremlinApiException {
    String a = api == null || api.isEmpty() ? Apis.KUBERNETES : api;
    return switch (a) {
      case Apis.KUBERNETES ->
          new Paths("/kubernetes/attacks/new", "/kubernetes/attacks/%s", "/kubernetes/attacks/%s/halt", "POST");
      case Apis.ATTACKS -> new Paths("/attacks", "/attacks/%s", "/attacks/%s", "DELETE");
      case Apis.LEGACY_ATTACKS -> new Paths("/attacks/new", "/attacks/%s", "/attacks/%s", "DELETE");
      default -> throw new GremlinApiException(0, "unknown api \"" + api + "\"");
    };
  }

  /**
   * Prefix of an attack ID that Gremlin created as a Kubernetes attack. The attacks API answers
   * Kubernetes targets with {@code {"type":"Kubernetes","k8sAttackId":"…"}}; such an attack is
   * read and halted through the Kubernetes attack API, whatever the experiment's api.
   */
  static final String KUBERNETES_ID_PREFIX = "kubernetes:";

  /**
   * Sends an attack. The attacks API can answer with several attacks (a list); their IDs are
   * returned comma-separated, and {@link #get} and {@link #halt} act on all of them.
   */
  @Override
  public String create(String api, JsonNode body) throws GremlinApiException {
    String resp = call("POST", paths(api).create(), Json.MAPPER.writeValueAsString(body));
    List<String> ids = attackIds(resp);
    if (ids.isEmpty()) {
      throw new GremlinApiException(0, "gremlin accepted the attack but returned no attack ID: \"" + truncate(resp) + "\"");
    }
    return String.join(",", ids);
  }

  /** Reads an attack's stage; for several attacks, the one that matters most (see {@link #combine}). */
  @Override
  public Attack get(String api, String id) throws GremlinApiException {
    List<Attack> attacks = new ArrayList<>();
    for (String one : split(id)) {
      Routed r = route(api, one);
      String resp = call("GET", r.paths().get().formatted(encode(r.id())), null);
      try {
        Attack a = parseAttack(Json.MAPPER.readTree(resp));
        if (a.stage() == null && a.stageLifecycle() == null) {
          LOG.warn("attack {}: no stage found in Gremlin's answer, treating it as still running: {}", one, truncate(resp, 4000));
        } else if (!resp.equals(lastAnswer.put(one, resp))) {
          // Each new answer once, so what the operator decided can be checked against it.
          LOG.info("attack {}: stage {} ({}) -> {}; Gremlin answered: {}", one, a.stage(), a.stageLifecycle(),
              Outcome.classify(a), truncate(resp, 4000));
        }
        if (Outcome.classify(a) != Outcome.RUNNING) {
          lastAnswer.remove(one);
        }
        attacks.add(a);
      } catch (JacksonException e) {
        throw new GremlinApiException(0, "reading attack " + one + ": " + e.getOriginalMessage());
      }
    }
    return combine(attacks);
  }

  /**
   * Reads an attack's stage. Attacks answer with {@code stage} and {@code stageLifecycle};
   * Kubernetes attacks may instead carry a {@code state} or {@code status}, or keep the stage on
   * each target or execution, in which case those are combined. Field names ignore case.
   */
  static Attack parseAttack(JsonNode n) {
    if (n == null || !n.isObject()) {
      return new Attack(null, null);
    }
    String lifecycle = field(n, "stageLifecycle");
    String stage = field(n, "stage");
    for (String k : List.of("state", "status", "attackState")) {
      if (stage == null) {
        stage = field(n, k);
      }
    }
    List<Attack> parts = nestedStages(n);
    if (stage != null || lifecycle != null) {
      Attack top = new Attack(stage, lifecycle);
      // A Kubernetes attack stays "Launched" at the top while Gremlin runs and finishes it on each
      // target; the targets' own stages are what tell whether it has ended.
      return Outcome.classify(top) == Outcome.RUNNING && !parts.isEmpty() ? combine(parts) : top;
    }
    return parts.isEmpty() ? new Attack(null, null) : combine(parts);
  }

  /** The stages found in the objects and lists nested in an attack. */
  private static List<Attack> nestedStages(JsonNode n) {
    List<Attack> parts = new ArrayList<>();
    for (var e : n.properties()) {
      JsonNode v = e.getValue();
      if (v.isArray()) {
        for (JsonNode x : v) {
          Attack a = parseAttack(x);
          if (a.stage() != null || a.stageLifecycle() != null) {
            parts.add(a);
          }
        }
      } else if (v.isObject()) {
        Attack a = parseAttack(v);
        if (a.stage() != null || a.stageLifecycle() != null) {
          parts.add(a);
        }
      }
    }
    return parts;
  }

  /** Several attacks as one: running while any runs; then failed, halted, succeeded, in that order. */
  static Attack combine(List<Attack> attacks) {
    for (Outcome o : List.of(Outcome.RUNNING, Outcome.FAILED, Outcome.HALTED, Outcome.SUCCEEDED)) {
      for (Attack a : attacks) {
        if (Outcome.classify(a) == o) {
          return a;
        }
      }
    }
    return attacks.get(0);
  }

  @Override
  public void halt(String api, String id, String reason) throws GremlinApiException {
    for (String one : split(id)) {
      haltOne(api, one, reason);
    }
  }

  private void haltOne(String api, String prefixedId, String reason) throws GremlinApiException {
    Routed r = route(api, prefixedId);
    Paths p = r.paths();
    String id = r.id();
    String body = p.haltMethod().equals("POST")
        ? Json.MAPPER.writeValueAsString(Json.MAPPER.createObjectNode().put("reason", reason))
        : null;
    try {
      call(p.haltMethod(), p.halt().formatted(encode(id)), body);
    } catch (GremlinApiException e) {
      if (!e.notFound()) {
        throw e;
      }
    }
  }

  /** The outcome of {@link #verifyKey()}. */
  public enum KeyStatus { ACCEPTED, REJECTED, LACKS_PRIVILEGES, UNKNOWN }

  /** What {@link #verifyKey()} found, with a message for the logs. */
  public record KeyCheck(KeyStatus status, String message) {}

  /**
   * Checks the API key against Gremlin without side effects, by reading an attack that cannot
   * exist: 404 (or any answer but 401 and 403) means Gremlin accepted the key.
   */
  public KeyCheck verifyKey() {
    try {
      call("GET", "/kubernetes/attacks/00000000-0000-0000-0000-000000000000", null);
      return new KeyCheck(KeyStatus.ACCEPTED, "Gremlin accepted the API key (" + apiKey.fingerprint() + ")");
    } catch (GremlinApiException e) {
      return switch (e.status()) {
        case 401 -> new KeyCheck(KeyStatus.REJECTED, e.getMessage());
        case 403 -> new KeyCheck(KeyStatus.LACKS_PRIVILEGES, "Gremlin accepted the API key (" + apiKey.fingerprint()
            + ") but refused to show attacks (403): the key's user needs EXPERIMENTS_READ and EXPERIMENTS_RUN in team "
            + teamId);
        case 0, 407, 500, 502, 503, 504 -> new KeyCheck(KeyStatus.UNKNOWN, "could not check the API key: " + e.getMessage());
        default -> new KeyCheck(KeyStatus.ACCEPTED, "Gremlin accepted the API key (" + apiKey.fingerprint() + ")");
      };
    }
  }

  /** Cleanups made to the configured key, for the logs. */
  public java.util.List<String> keyWarnings() {
    return apiKey.warnings();
  }

  private String call(String method, String path, String body) throws GremlinApiException {
    String url = baseUrl + path + (teamId == null || teamId.isEmpty() ? "" : "?teamId=" + encode(teamId));
    HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(url))
        .timeout(Duration.ofSeconds(30))
        .header("Authorization", "Key " + apiKey.value())
        .header("Accept", "application/json, text/plain");
    if (body != null) {
      req.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(body));
    } else {
      req.method(method, HttpRequest.BodyPublishers.noBody());
    }
    HttpResponse<String> res;
    try {
      res = http.get().send(req.build(), HttpResponse.BodyHandlers.ofString());
    } catch (javax.net.ssl.SSLHandshakeException e) {
      throw new GremlinApiException("calling Gremlin: TLS handshake failed (" + e.getMessage() + "). If outbound"
          + " TLS goes through an inspecting proxy (SSL bump), trust its CA: chart value trustedCA", e);
    } catch (IOException e) {
      if (String.valueOf(e.getMessage()).contains("too many authentication attempts")) {
        // The JDK's answer when the proxy keeps refusing the credentials it was given.
        throw new GremlinApiException(407, "the proxy refused the credentials (" + e.getMessage()
            + "); check chart value proxy.existingSecret");
      }
      throw new GremlinApiException("calling Gremlin: " + e.getMessage(), e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new GremlinApiException("interrupted calling Gremlin", e);
    }
    String text = res.body() == null ? "" : res.body();
    if (TRAFFIC.isDebugEnabled()) {
      TRAFFIC.debug("{} {} -> {}\n  sent: {}\n  answered: {}", method, url, res.statusCode(),
          body == null ? "(no body)" : truncate(body, 65536), text.isEmpty() ? "(no body)" : truncate(text, 65536));
    }
    if (res.statusCode() == 401) {
      throw new GremlinApiException(401, "Gremlin rejected the API key (" + truncate(text.strip()) + "). The key sent has "
          + apiKey.fingerprint() + (teamId == null || teamId.isEmpty() ? "" : ", for team " + teamId) + ". Check that"
          + " the Secret holds the plain key (not base64-encoded twice, no \"Key \" prefix) and that the key is active"
          + " and belongs to a user in that team");
    }
    if (res.statusCode() == 407) {
      throw new GremlinApiException(407, "the proxy requires credentials, or refused the ones given"
          + " (chart value proxy.existingSecret)");
    }
    if (res.statusCode() < 200 || res.statusCode() > 299) {
      throw new GremlinApiException(res.statusCode(), truncate(text.strip()));
    }
    return text;
  }

  /**
   * Reads the attack IDs from a create response: a bare string, a JSON string, an object with
   * k8sAttackId (returned with the {@link #KUBERNETES_ID_PREFIX} prefix), guid, attackId,
   * attackGuid or id, or a list of those (the attacks API answers with a list). Field names are
   * matched ignoring case.
   */
  static List<String> attackIds(String resp) {
    String s = resp == null ? "" : resp.strip();
    List<String> ids = new ArrayList<>();
    if (s.isEmpty()) {
      return ids;
    }
    try {
      JsonNode n = Json.MAPPER.readTree(s);
      if (n.isArray()) {
        for (JsonNode e : n) {
          String id = idOf(e);
          if (id != null) {
            ids.add(id);
          }
        }
      } else {
        String id = idOf(n);
        if (id != null) {
          ids.add(id);
        }
      }
      return ids;
    } catch (JacksonException e) {
      // not JSON: a bare ID
    }
    if (s.matches("[^\\s{}\\[\\]\",]+")) {
      ids.add(s);
    }
    return ids;
  }

  /** The single ID, or null. For tests. */
  static String attackId(String resp) {
    List<String> ids = attackIds(resp);
    return ids.size() == 1 ? ids.get(0) : null;
  }

  private static String idOf(JsonNode n) {
    if (n.isString()) {
      String v = n.stringValue().strip();
      return v.isEmpty() ? null : v;
    }
    if (n.isObject()) {
      String k8s = field(n, "k8sAttackId");
      if (k8s != null) {
        return KUBERNETES_ID_PREFIX + k8s;
      }
      for (String k : List.of("guid", "attackId", "attackGuid", "id")) {
        String v = field(n, k);
        if (v != null) {
          return v;
        }
      }
    }
    return null;
  }

  /** A non-empty string field, its name matched ignoring case. */
  private static String field(JsonNode n, String name) {
    for (var e : n.properties()) {
      if (e.getKey().equalsIgnoreCase(name) && e.getValue().isString()) {
        String v = e.getValue().stringValue().strip();
        if (!v.isEmpty()) {
          return v;
        }
      }
    }
    return null;
  }

  private static List<String> split(String ids) {
    return java.util.Arrays.stream(ids.split(",")).map(String::strip).filter(x -> !x.isEmpty()).toList();
  }

  private static String text(JsonNode n, String key) {
    JsonNode v = n.get(key);
    return v != null && v.isString() ? v.stringValue() : null;
  }

  private static String encode(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
  }

  private static String truncate(String s) {
    return truncate(s, 500);
  }

  private static String truncate(String s, int max) {
    return s.length() > max ? s.substring(0, max) + "…" : s;
  }
}
