package io.opentooling.chaos.policy;

/**
 * Answers whether the person who asked for an experiment may target a namespace other than the
 * experiment's own. The operator asks the API server, with a SubjectAccessReview for creating
 * GremlinExperiments in that namespace.
 */
@FunctionalInterface
public interface AccessChecker {
  boolean canTarget(String namespace) throws Exception;
}
