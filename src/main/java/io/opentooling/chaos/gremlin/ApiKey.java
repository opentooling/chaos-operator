package io.opentooling.chaos.gremlin;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * A Gremlin API key, as found in a Secret. Gremlin expects {@code Authorization: Key <key>}; the
 * usual reasons it answers "invalid api key" are in the value, not the header: whitespace or a
 * newline, quotes, a "Key " prefix pasted along with the key, or a key base64-encoded twice (put
 * into a Secret's data already encoded). The first three are removed here; the last is detected
 * and reported, since guessing would hide the mistake.
 *
 * @param value the key to send
 * @param warnings what was cleaned up or looks wrong, for the logs
 */
public record ApiKey(String value, List<String> warnings) {

  public static ApiKey of(String raw) {
    List<String> warnings = new ArrayList<>();
    if (raw == null || raw.isBlank()) {
      throw new IllegalArgumentException("the Gremlin API key is empty");
    }
    String k = raw.strip();
    if (!k.equals(raw)) {
      warnings.add("removed whitespace or a newline around the key");
    }
    if (k.length() >= 2 && (k.startsWith("\"") && k.endsWith("\"") || k.startsWith("'") && k.endsWith("'"))) {
      k = k.substring(1, k.length() - 1).strip();
      warnings.add("removed quotes around the key");
    }
    for (String prefix : List.of("authorization: key ", "authorization:key ", "key ")) {
      if (k.toLowerCase(Locale.ROOT).startsWith(prefix)) {
        k = k.substring(prefix.length()).strip();
        warnings.add("removed a \"Key \" prefix: the Secret should hold the key only");
        break;
      }
    }
    if (k.toLowerCase(Locale.ROOT).startsWith("bearer ")) {
      throw new IllegalArgumentException("the Secret holds a Bearer session token, not an API key; create an API key"
          + " in Gremlin (Account Settings, API Keys)");
    }
    if (k.chars().anyMatch(c -> Character.isWhitespace(c) || Character.isISOControl(c))) {
      throw new IllegalArgumentException("the Gremlin API key contains spaces or control characters inside it ("
          + fingerprint(k) + "); the Secret should hold the key only");
    }
    String decoded = base64Text(k);
    if (decoded != null) {
      warnings.add("the key looks base64-encoded (it decodes to " + decoded.length() + " readable characters); if"
          + " Gremlin rejects it, the Secret was probably encoded twice: put the plain key in stringData, or"
          + " base64-encode it once in data");
    }
    return new ApiKey(k, List.copyOf(warnings));
  }

  /** Enough of the key to compare with what was created in Gremlin, without revealing it. */
  public String fingerprint() {
    return fingerprint(value);
  }

  static String fingerprint(String k) {
    if (k.length() <= 12) {
      return k.length() + " characters";
    }
    return k.length() + " characters, " + k.substring(0, 4) + "…" + k.substring(k.length() - 4);
  }

  /** The decoded text if {@code k} is base64 of printable ASCII, else null. */
  private static String base64Text(String k) {
    if (k.length() < 16 || k.length() % 4 != 0 || !k.matches("[A-Za-z0-9+/]+={0,2}")) {
      return null;
    }
    // Hex keys are valid base64 too; only call it base64 if it decodes to printable text and
    // isn't itself plain hex.
    if (k.matches("[0-9a-fA-F]+")) {
      return null;
    }
    try {
      byte[] bytes = Base64.getDecoder().decode(k);
      String s = new String(bytes, StandardCharsets.UTF_8).strip();
      return !s.isEmpty() && s.chars().allMatch(c -> c >= 0x21 && c < 0x7f) ? s : null;
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  @Override
  public String toString() {
    return "ApiKey[" + fingerprint() + "]";
  }
}
