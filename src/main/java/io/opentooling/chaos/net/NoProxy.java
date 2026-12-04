package io.opentooling.chaos.net;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * A NO_PROXY list, matched the way curl and most tools read it: comma-separated; {@code *} matches
 * everything; a name matches itself and its subdomains (a leading dot is optional); an IPv4
 * address or CIDR block matches literal IPv4 hosts; a {@code :port} suffix is ignored.
 */
public final class NoProxy {

  private final boolean all;
  private final List<String> names = new ArrayList<>();
  private final List<long[]> cidrs = new ArrayList<>(); // {network, mask}

  public NoProxy(String list) {
    boolean any = false;
    if (list != null) {
      for (String raw : list.split(",")) {
        String e = raw.strip().toLowerCase(Locale.ROOT);
        if (e.isEmpty()) {
          continue;
        }
        if (e.equals("*")) {
          any = true;
          continue;
        }
        if (!e.startsWith("[") && e.indexOf(':') == e.lastIndexOf(':') && e.contains(":")) {
          e = e.substring(0, e.indexOf(':')); // host:port
        }
        if (e.startsWith(".")) {
          e = e.substring(1);
        }
        long[] cidr = cidr(e);
        if (cidr != null) {
          cidrs.add(cidr);
        } else {
          names.add(e);
        }
      }
    }
    this.all = any;
  }

  /** Whether the list is empty. */
  public boolean isEmpty() {
    return !all && names.isEmpty() && cidrs.isEmpty();
  }

  /** Whether connections to {@code host} should bypass the proxy. */
  public boolean matches(String host) {
    if (host == null) {
      return false;
    }
    if (all) {
      return true;
    }
    String h = host.toLowerCase(Locale.ROOT);
    if (h.startsWith("[") && h.endsWith("]")) {
      h = h.substring(1, h.length() - 1);
    }
    if (h.endsWith(".")) {
      h = h.substring(0, h.length() - 1);
    }
    for (String n : names) {
      if (h.equals(n) || h.endsWith("." + n)) {
        return true;
      }
    }
    Long ip = ipv4(h);
    if (ip != null) {
      for (long[] c : cidrs) {
        if ((ip & c[1]) == c[0]) {
          return true;
        }
      }
    }
    return false;
  }

  private static long[] cidr(String e) {
    String addr = e;
    int bits = 32;
    int slash = e.indexOf('/');
    if (slash >= 0) {
      addr = e.substring(0, slash);
      try {
        bits = Integer.parseInt(e.substring(slash + 1));
      } catch (NumberFormatException ex) {
        return null;
      }
      if (bits < 0 || bits > 32) {
        return null;
      }
    }
    Long ip = ipv4(addr);
    if (ip == null) {
      return null;
    }
    long mask = bits == 0 ? 0 : (0xFFFFFFFFL << (32 - bits)) & 0xFFFFFFFFL;
    return new long[] {ip & mask, mask};
  }

  private static Long ipv4(String s) {
    String[] parts = s.split("\\.", -1);
    if (parts.length != 4) {
      return null;
    }
    long v = 0;
    for (String p : parts) {
      if (p.isEmpty() || p.length() > 3 || !p.chars().allMatch(Character::isDigit)) {
        return null;
      }
      int n = Integer.parseInt(p);
      if (n > 255) {
        return null;
      }
      v = (v << 8) | n;
    }
    return v;
  }
}
