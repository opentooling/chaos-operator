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
import java.util.List;
import java.util.function.Supplier;
import io.opentooling.chaos.net.OutboundHttp;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

/** A small client for Gremlin's attack endpoints, for one team. */
public class GremlinClient implements GremlinApi {

  /** Gremlin's public API. */
  public static final String DEFAULT_BASE_URL = "https://api.gremlin.com/v1";

  private final String baseUrl;
  private final String apiKey;
  private final String teamId;
  private final Supplier<HttpClient> http;

  /** A client that connects directly, with the JVM's CAs. */
  public GremlinClient(String baseUrl, String apiKey, String teamId) {
    this(baseUrl, apiKey, teamId, new OutboundHttp(OutboundHttp.Settings.direct()));
  }

  /** A client whose connections (proxy, trusted CAs) come from {@code http}. */
  public GremlinClient(String baseUrl, String apiKey, String teamId, Supplier<HttpClient> http) {
    this.baseUrl = (baseUrl == null || baseUrl.isEmpty() ? DEFAULT_BASE_URL : baseUrl).replaceAll("/+$", "");
    this.apiKey = apiKey;
    this.teamId = teamId;
    this.http = http;
  }

  private record Paths(String create, String get, String halt, String haltMethod) {}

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

  @Override
  public String create(String api, JsonNode body) throws GremlinApiException {
    String resp = call("POST", paths(api).create(), Json.MAPPER.writeValueAsString(body));
    String id = attackId(resp);
    if (id == null) {
      throw new GremlinApiException(0, "gremlin accepted the attack but returned no attack ID: \"" + truncate(resp) + "\"");
    }
    return id;
  }

  @Override
  public Attack get(String api, String id) throws GremlinApiException {
    String resp = call("GET", paths(api).get().formatted(encode(id)), null);
    try {
      JsonNode n = Json.MAPPER.readTree(resp);
      return new Attack(text(n, "stage"), text(n, "stageLifecycle"));
    } catch (JacksonException e) {
      throw new GremlinApiException(0, "reading attack " + id + ": " + e.getOriginalMessage());
    }
  }

  @Override
  public void halt(String api, String id, String reason) throws GremlinApiException {
    Paths p = paths(api);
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

  private String call(String method, String path, String body) throws GremlinApiException {
    String url = baseUrl + path + (teamId == null || teamId.isEmpty() ? "" : "?teamId=" + encode(teamId));
    HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(url))
        .timeout(Duration.ofSeconds(30))
        .header("Authorization", "Key " + apiKey)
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
   * Reads the GUID from a create response: a bare string, a JSON string, or an object with guid,
   * attackId, attackGuid or id.
   */
  static String attackId(String resp) {
    String s = resp == null ? "" : resp.strip();
    if (s.isEmpty()) {
      return null;
    }
    try {
      JsonNode n = Json.MAPPER.readTree(s);
      if (n.isString()) {
        return n.stringValue().strip();
      }
      if (n.isObject()) {
        for (String k : List.of("guid", "attackId", "attackGuid", "id")) {
          String v = text(n, k);
          if (v != null && !v.isEmpty()) {
            return v;
          }
        }
        return null;
      }
    } catch (JacksonException e) {
      // not JSON: a bare ID
    }
    return s.matches("[^\\s{}\\[\\]\"]+") ? s : null;
  }

  private static String text(JsonNode n, String key) {
    JsonNode v = n.get(key);
    return v != null && v.isString() ? v.stringValue() : null;
  }

  private static String encode(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
  }

  private static String truncate(String s) {
    return s.length() > 500 ? s.substring(0, 500) + "…" : s;
  }
}
