package io.opentooling.chaos.policy;

/** A Kubernetes object an experiment targets. {@code kind} is Gremlin's upper-case kind name. */
public record Target(String namespace, String kind, String name, String uid) {
  public Target withUid(String newUid) {
    return new Target(namespace, kind, name, newUid);
  }
}
