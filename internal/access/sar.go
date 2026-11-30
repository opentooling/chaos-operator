// Package access answers "may this person target that namespace?" with the cluster's own RBAC.
package access

import (
	"context"
	"encoding/json"
	"strings"

	authorizationv1 "k8s.io/api/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/opentooling/chaos-operator/api/v1alpha1"
	"github.com/opentooling/chaos-operator/internal/policy"
)

// SubjectAccessReview checks whether a user could create GremlinExperiments in a namespace.
// That is the rule for targeting a namespace other than the experiment's own: a team may
// attack exactly the namespaces it could run experiments in.
type SubjectAccessReview struct {
	Client client.Client
	User   string
	UID    string
	Groups []string
	Extra  map[string]authorizationv1.ExtraValue
}

var _ policy.AccessChecker = (*SubjectAccessReview)(nil)

// CanTarget implements policy.AccessChecker.
func (s *SubjectAccessReview) CanTarget(ctx context.Context, namespace string) (bool, error) {
	sar := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   s.User,
			UID:    s.UID,
			Groups: s.Groups,
			Extra:  s.Extra,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace,
				Verb:      "create",
				Group:     v1alpha1.GroupVersion.Group,
				Resource:  "gremlinexperiments",
			},
		},
	}
	if err := s.Client.Create(ctx, sar); err != nil {
		return false, err
	}
	return sar.Status.Allowed, nil
}

// FromAnnotations rebuilds the requester the admission webhook recorded on an experiment.
// It returns nil when there is none, and the policy then refuses any namespace but the
// experiment's own.
func FromAnnotations(c client.Client, annotations map[string]string) policy.AccessChecker {
	user := annotations[v1alpha1.AnnotationRequestedBy]
	if user == "" {
		return nil
	}
	var groups []string
	if g := annotations[v1alpha1.AnnotationRequesterGroups]; g != "" {
		if err := json.Unmarshal([]byte(g), &groups); err != nil {
			groups = strings.Split(g, ",")
		}
	}
	return &SubjectAccessReview{Client: c, User: user, Groups: groups}
}
