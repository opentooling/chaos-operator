// Package webhook is the admission webhook for GremlinExperiments. It is where the tenancy
// policy sees who is asking: it records the requester on the experiment, refuses experiments
// the policy does not allow, and keeps the experiment and that record from being changed.
package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"gomodules.xyz/jsonpatch/v2"
	admissionv1 "k8s.io/api/admission/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/opentooling/chaos-operator/api/v1alpha1"
	"github.com/opentooling/chaos-operator/internal/access"
	"github.com/opentooling/chaos-operator/internal/policy"
)

// Path is where the webhook is served; the chart's MutatingWebhookConfiguration points here.
const Path = "/mutate-chaos-opentooling-io-v1alpha1-gremlinexperiment"

// Admitter handles admission requests for GremlinExperiments.
type Admitter struct {
	Policy *policy.Config
	// Client creates SubjectAccessReviews.
	Client client.Client
	// OperatorUser is the operator's own username (system:serviceaccount:<ns>:<name>), the
	// only user allowed to remove the finalizer that halts an attack on deletion.
	OperatorUser string
}

var _ admission.Handler = (*Admitter)(nil)

// Handle implements admission.Handler.
func (a *Admitter) Handle(ctx context.Context, req admission.Request) admission.Response {
	log := logf.FromContext(ctx).WithValues("experiment", req.Namespace+"/"+req.Name, "user", req.UserInfo.Username)

	var exp v1alpha1.GremlinExperiment
	if err := json.Unmarshal(req.Object.Raw, &exp); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	if exp.Namespace == "" {
		exp.Namespace = req.Namespace
	}

	switch req.Operation {
	case admissionv1.Create:
		return a.create(ctx, req, &exp, log.Info)
	case admissionv1.Update:
		return a.update(req, &exp)
	}
	return admission.Allowed("")
}

func (a *Admitter) create(ctx context.Context, req admission.Request, exp *v1alpha1.GremlinExperiment, logInfo func(string, ...any)) admission.Response {
	extra := map[string]authorizationv1.ExtraValue{}
	for k, v := range req.UserInfo.Extra {
		extra[k] = authorizationv1.ExtraValue(v)
	}
	checker := &access.SubjectAccessReview{
		Client: a.Client,
		User:   req.UserInfo.Username,
		UID:    req.UserInfo.UID,
		Groups: req.UserInfo.Groups,
		Extra:  extra,
	}
	var maxDuration time.Duration
	if exp.Spec.MaxDuration != nil {
		maxDuration = exp.Spec.MaxDuration.Duration
	}
	decision, err := a.Policy.Evaluate(ctx, policy.Request{
		Namespace:   exp.Namespace,
		API:         string(exp.Spec.EffectiveAPI()),
		Experiment:  exp.Spec.Experiment.Raw,
		MaxDuration: maxDuration,
	}, checker)
	if policy.IsDenied(err) {
		logInfo("experiment refused", "reason", err.Error())
		return admission.Denied(err.Error())
	}
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	logInfo("experiment admitted", "privileged", decision.Privileged, "namespaces", decision.Namespaces)

	// Record who asked, overwriting anything the request carried, so the operator can check
	// their access again when it launches the attack.
	groups, _ := json.Marshal(req.UserInfo.Groups)
	return setAnnotations(exp.Annotations, map[string]*string{
		v1alpha1.AnnotationRequestedBy:     &req.UserInfo.Username,
		v1alpha1.AnnotationRequesterGroups: ptr(string(groups)),
	})
}

func (a *Admitter) update(req admission.Request, exp *v1alpha1.GremlinExperiment) admission.Response {
	var old v1alpha1.GremlinExperiment
	if err := json.Unmarshal(req.OldObject.Raw, &old); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	// Without the finalizer, deleting an experiment would leave its attack running past
	// maxDuration, so only the operator removes it (once the attack is halted).
	if slices.Contains(old.Finalizers, v1alpha1.Finalizer) && !slices.Contains(exp.Finalizers, v1alpha1.Finalizer) &&
		req.UserInfo.Username != a.OperatorUser {
		return admission.Denied("only the operator removes the " + v1alpha1.Finalizer + " finalizer; delete the experiment and it halts the attack first")
	}

	// Status, finalizer and deletion updates don't touch the spec, so only spec changes are
	// refused. spec.halt is the one field that may change.
	if old.Spec.EffectiveAPI() != exp.Spec.EffectiveAPI() ||
		!reflect.DeepEqual(old.Spec.MaxDuration, exp.Spec.MaxDuration) {
		return admission.Denied("spec.api and spec.maxDuration cannot be changed; create a new experiment")
	}
	same, err := sameJSON(old.Spec.Experiment.Raw, exp.Spec.Experiment.Raw)
	if err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	if !same {
		return admission.Denied("spec.experiment cannot be changed; create a new experiment")
	}

	// Put back the requester recorded at creation, whatever the update says.
	want := map[string]*string{}
	for _, k := range []string{v1alpha1.AnnotationRequestedBy, v1alpha1.AnnotationRequesterGroups} {
		if v, ok := old.Annotations[k]; ok {
			want[k] = &v
		} else {
			want[k] = nil
		}
	}
	return setAnnotations(exp.Annotations, want)
}

// setAnnotations returns a JSON patch that makes the annotations in want hold (nil: absent),
// given the object's current annotations, and touches nothing else.
func setAnnotations(current map[string]string, want map[string]*string) admission.Response {
	var ops []jsonpatch.JsonPatchOperation
	if current == nil {
		add := map[string]string{}
		for k, v := range want {
			if v != nil {
				add[k] = *v
			}
		}
		if len(add) == 0 {
			return admission.Allowed("")
		}
		ops = append(ops, jsonpatch.NewOperation("add", "/metadata/annotations", add))
		return admission.Patched("", ops...)
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := want[k]
		got, has := current[k]
		p := "/metadata/annotations/" + escape(k)
		switch {
		case v == nil && has:
			ops = append(ops, jsonpatch.NewOperation("remove", p, nil))
		case v != nil && (!has || got != *v):
			ops = append(ops, jsonpatch.NewOperation("add", p, *v))
		}
	}
	if len(ops) == 0 {
		return admission.Allowed("")
	}
	return admission.Patched("", ops...)
}

// escape encodes a key for a JSON pointer (RFC 6901).
func escape(k string) string {
	return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
}

func ptr(s string) *string { return &s }

func sameJSON(a, b []byte) (bool, error) {
	if len(a) == 0 && len(b) == 0 {
		return true, nil
	}
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		return false, fmt.Errorf("old spec.experiment: %w", err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		return false, fmt.Errorf("spec.experiment: %w", err)
	}
	return reflect.DeepEqual(x, y), nil
}
