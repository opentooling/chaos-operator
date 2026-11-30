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
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

/** A small client for Gremlin's attack endpoints, for one team. */
public class GremlinClient implements GremlinApi {

  /** Gremlin's public API. */
  public static final String DEFAULT_BASE_URL = "https://api.gremlin.com/v1";

  private final String baseUrl;
  private final String apiKey;
  private final String teamId;
  private final HttpClient http;

  public GremlinClient(String baseUrl, String apiKey, String teamId) {
    this.baseUrl = (baseUrl == null || baseUrl.isEmpty() ? DEFAULT_BASE_URL : baseUrl).replaceAll("/+$", "");
    this.apiKey = apiKey;
    this.teamId = teamId;
    this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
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
      res = http.send(req.build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new GremlinApiException("calling Gremlin: " + e.getMessage(), e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new GremlinApiException("interrupted calling Gremlin", e);
    }
    if (res.statusCode() < 200 || res.statusCode() > 299) {
      throw new GremlinApiException(res.statusCode(), truncate(res.body().strip()));
    }
    return res.body();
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
