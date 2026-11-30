package io.opentooling.chaos.policy;

import java.util.regex.Pattern;

/** Namespace globs: {@code *} matches any run of characters, {@code ?} one character. */
final class Glob {
  static boolean matches(String glob, String value) {
    StringBuilder re = new StringBuilder();
    for (char c : glob.toCharArray()) {
      switch (c) {
        case '*' -> re.append(".*");
        case '?' -> re.append('.');
        default -> re.append(Pattern.quote(String.valueOf(c)));
      }
    }
    return Pattern.matches(re.toString(), value);
  }

  private Glob() {}
}
