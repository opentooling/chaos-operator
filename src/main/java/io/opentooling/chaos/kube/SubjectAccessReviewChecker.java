package io.opentooling.chaos.kube;

import io.fabric8.kubernetes.api.model.authorization.v1.SubjectAccessReview;
import io.fabric8.kubernetes.api.model.authorization.v1.SubjectAccessReviewBuilder;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.opentooling.chaos.policy.AccessChecker;
import java.util.List;
import java.util.Map;

/**
 * Checks whether a user could create GremlinExperiments in a namespace. That is the rule for
 * targeting a namespace other than the experiment's own: a team may attack exactly the namespaces
 * it could run experiments in.
 */
public final class SubjectAccessReviewChecker implements AccessChecker {

  private final KubernetesClient client;
  private final String user;
  private final String uid;
  private final List<String> groups;
  private final Map<String, List<String>> extra;

  public SubjectAccessReviewChecker(KubernetesClient client, String user, String uid, List<String> groups,
      Map<String, List<String>> extra) {
    this.client = client;
    this.user = user;
    this.uid = uid;
    this.groups = groups == null ? List.of() : groups;
    this.extra = extra == null ? Map.of() : extra;
  }

  @Override
  public boolean canTarget(String namespace) {
    SubjectAccessReview review = new SubjectAccessReviewBuilder()
        .withNewSpec()
          .withUser(user)
          .withUid(uid == null || uid.isEmpty() ? null : uid)
          .withGroups(groups)
          .withExtra(extra.isEmpty() ? null : extra)
          .withNewResourceAttributes()
            .withNamespace(namespace)
            .withVerb("create")
            .withGroup("chaos.opentooling.io")
            .withResource("gremlinexperiments")
          .endResourceAttributes()
        .endSpec()
        .build();
    SubjectAccessReview answer = client.authorization().v1().subjectAccessReview().create(review);
    return answer.getStatus() != null && Boolean.TRUE.equals(answer.getStatus().getAllowed());
  }
}
