package webhook

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/opentooling/chaos-operator/api/v1alpha1"
	"github.com/opentooling/chaos-operator/internal/policy"
)

const operatorUser = "system:serviceaccount:chaos-operator:chaos-operator"

func admitter(t *testing.T) *Admitter {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = v1alpha1.AddToScheme(s)
	// alice may create experiments in team-a-stage; nobody else anywhere.
	c := fake.NewClientBuilder().WithScheme(s).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if sar, ok := obj.(*authorizationv1.SubjectAccessReview); ok {
				sar.Status.Allowed = sar.Spec.User == "alice" && sar.Spec.ResourceAttributes.Namespace == "team-a-stage" &&
					sar.Spec.ResourceAttributes.Verb == "create" && sar.Spec.ResourceAttributes.Resource == "gremlinexperiments"
				return nil
			}
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	return &Admitter{
		Policy:       &policy.Config{ClusterID: "prod-eu", PrivilegedNamespaces: []string{"chaos-platform"}},
		Client:       c,
		OperatorUser: operatorUser,
	}
}

func exp(ns, targetNS string, mutate ...func(*v1alpha1.GremlinExperiment)) *v1alpha1.GremlinExperiment {
	e := &v1alpha1.GremlinExperiment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "chaos.opentooling.io/v1alpha1", Kind: "GremlinExperiment"},
		ObjectMeta: metav1.ObjectMeta{Name: "cpu", Namespace: ns},
		Spec: v1alpha1.GremlinExperimentSpec{Experiment: runtime.RawExtension{Raw: []byte(
			`{"impactDefinition":{"commandType":"CPU"},"targetDefinition":{"strategy":{"k8sObjects":[{"namespace":"` + targetNS + `","kind":"POD","name":"web-0"}]}}}`)}},
	}
	for _, m := range mutate {
		m(e)
	}
	return e
}

func request(t *testing.T, op admissionv1.Operation, user string, obj, old *v1alpha1.GremlinExperiment) admission.Request {
	t.Helper()
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation: op, Namespace: obj.Namespace, Name: obj.Name,
		UserInfo: authenticationv1.UserInfo{Username: user, Groups: []string{"team-a", "system:authenticated"}},
		Object:   runtime.RawExtension{Raw: raw},
	}}
	if old != nil {
		oraw, _ := json.Marshal(old)
		req.OldObject = runtime.RawExtension{Raw: oraw}
	}
	return req
}

func patchesOf(r admission.Response) map[string]any {
	out := map[string]any{}
	for _, p := range r.Patches {
		out[p.Operation+" "+p.Path] = p.Value
	}
	return out
}

func TestCreateRecordsTheRequester(t *testing.T) {
	a := admitter(t)
	r := a.Handle(context.Background(), request(t, admissionv1.Create, "bob", exp("team-a", "team-a"), nil))
	if !r.Allowed {
		t.Fatalf("denied: %v", r.Result)
	}
	p := patchesOf(r)
	ann, ok := p["add /metadata/annotations"].(map[string]string)
	if !ok || ann[v1alpha1.AnnotationRequestedBy] != "bob" || ann[v1alpha1.AnnotationRequesterGroups] != `["team-a","system:authenticated"]` {
		t.Fatalf("patches %v", p)
	}

	// A forged requester is overwritten.
	forged := exp("team-a", "team-a", func(e *v1alpha1.GremlinExperiment) {
		e.Annotations = map[string]string{v1alpha1.AnnotationRequestedBy: "alice", "other": "kept"}
	})
	r = a.Handle(context.Background(), request(t, admissionv1.Create, "bob", forged, nil))
	p = patchesOf(r)
	if !r.Allowed || p["add /metadata/annotations/chaos.opentooling.io~1requested-by"] != "bob" {
		t.Fatalf("forged requester kept: %v", p)
	}
	if _, touched := p["add /metadata/annotations/other"]; touched {
		t.Fatal("unrelated annotations must not be touched")
	}
}

func TestCreateChecksAccessToOtherNamespaces(t *testing.T) {
	a := admitter(t)
	if r := a.Handle(context.Background(), request(t, admissionv1.Create, "alice", exp("team-a", "team-a-stage"), nil)); !r.Allowed {
		t.Fatalf("alice may target team-a-stage: %v", r.Result)
	}
	r := a.Handle(context.Background(), request(t, admissionv1.Create, "bob", exp("team-a", "team-a-stage"), nil))
	if r.Allowed || !strings.Contains(r.Result.Message, "cannot target namespace team-a-stage") {
		t.Fatalf("bob must be refused: %+v", r.Result)
	}
	r = a.Handle(context.Background(), request(t, admissionv1.Create, "bob", exp("team-a", "x", func(e *v1alpha1.GremlinExperiment) {
		e.Spec.API = v1alpha1.APIAttacks
	}), nil))
	if r.Allowed {
		t.Fatal("tenants may not use the Attacks API")
	}
	if r := a.Handle(context.Background(), request(t, admissionv1.Create, "platform-sre", exp("chaos-platform", "anything"), nil)); !r.Allowed {
		t.Fatalf("privileged namespace refused: %v", r.Result)
	}
}

func TestUpdates(t *testing.T) {
	a := admitter(t)
	recorded := func(e *v1alpha1.GremlinExperiment) {
		e.Annotations = map[string]string{v1alpha1.AnnotationRequestedBy: "bob", v1alpha1.AnnotationRequesterGroups: `["team-a"]`}
		e.Finalizers = []string{v1alpha1.Finalizer}
	}
	old := exp("team-a", "team-a", recorded)

	halt := exp("team-a", "team-a", recorded, func(e *v1alpha1.GremlinExperiment) { e.Spec.Halt = true })
	if r := a.Handle(context.Background(), request(t, admissionv1.Update, "bob", halt, old)); !r.Allowed || len(r.Patches) != 0 {
		t.Fatalf("setting spec.halt must be allowed unchanged: %+v", r)
	}

	retarget := exp("team-a", "team-b", recorded)
	if r := a.Handle(context.Background(), request(t, admissionv1.Update, "bob", retarget, old)); r.Allowed {
		t.Fatal("changing spec.experiment must be refused")
	}

	tampered := exp("team-a", "team-a", recorded, func(e *v1alpha1.GremlinExperiment) {
		e.Annotations[v1alpha1.AnnotationRequestedBy] = "alice"
		delete(e.Annotations, v1alpha1.AnnotationRequesterGroups)
	})
	r := a.Handle(context.Background(), request(t, admissionv1.Update, "bob", tampered, old))
	p := patchesOf(r)
	if !r.Allowed || p["add /metadata/annotations/chaos.opentooling.io~1requested-by"] != "bob" ||
		p["add /metadata/annotations/chaos.opentooling.io~1requester-groups"] != `["team-a"]` {
		t.Fatalf("recorded requester must be restored: %v", p)
	}

	unfinalized := exp("team-a", "team-a", recorded, func(e *v1alpha1.GremlinExperiment) { e.Finalizers = nil })
	if r := a.Handle(context.Background(), request(t, admissionv1.Update, "bob", unfinalized, old)); r.Allowed {
		t.Fatal("tenants may not remove the finalizer")
	}
	if r := a.Handle(context.Background(), request(t, admissionv1.Update, operatorUser, unfinalized, old)); !r.Allowed {
		t.Fatalf("the operator removes the finalizer: %v", r.Result)
	}
}
