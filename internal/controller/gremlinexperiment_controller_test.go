package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/opentooling/chaos-operator/api/v1alpha1"
	"github.com/opentooling/chaos-operator/internal/gremlin"
	"github.com/opentooling/chaos-operator/internal/policy"
)

type fakeGremlin struct {
	created   []string // bodies
	halted    []string // ids
	stage     string
	lifecycle string
	createErr error
}

func (f *fakeGremlin) Create(_ context.Context, _ string, body []byte) (string, error) {
	if f.createErr != nil {
		return "", f.createErr
	}
	f.created = append(f.created, string(body))
	return "attack-1", nil
}

func (f *fakeGremlin) Get(context.Context, string, string) (*gremlin.Attack, error) {
	return &gremlin.Attack{Stage: f.stage, StageLifecycle: f.lifecycle}, nil
}

func (f *fakeGremlin) Halt(_ context.Context, _, id, _ string) error {
	f.halted = append(f.halted, id)
	return nil
}

var now = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func scheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func experiment(ns string, objects string, mutate ...func(*v1alpha1.GremlinExperiment)) *v1alpha1.GremlinExperiment {
	e := &v1alpha1.GremlinExperiment{
		ObjectMeta: metav1.ObjectMeta{Name: "cpu", Namespace: ns, Generation: 1},
		Spec: v1alpha1.GremlinExperimentSpec{
			Experiment: runtime.RawExtension{Raw: []byte(`{"impactDefinition":{"commandType":"CPU"},"targetDefinition":{"strategy":{"k8sObjects":[` + objects + `]}}}`)},
		},
	}
	for _, m := range mutate {
		m(e)
	}
	return e
}

func deployment(ns, name, uid string) *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid)}}
}

type env struct {
	r   *Reconciler
	g   *fakeGremlin
	c   client.Client
	key types.NamespacedName
}

func setup(t *testing.T, exp *v1alpha1.GremlinExperiment, funcs interceptor.Funcs, objs ...client.Object) *env {
	t.Helper()
	objs = append(objs, exp)
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).
		WithStatusSubresource(&v1alpha1.GremlinExperiment{}).WithInterceptorFuncs(funcs).Build()
	g := &fakeGremlin{stage: "Running", lifecycle: "Active"}
	return &env{
		r: &Reconciler{
			Client: c, APIReader: c, Recorder: record.NewFakeRecorder(100), Gremlin: g,
			Policy: &policy.Config{
				ClusterID: "prod-eu", PrivilegedNamespaces: []string{"chaos-platform"},
				ProtectedNamespaces: []string{"openshift-*"}, MaxDuration: 10 * time.Minute,
			},
			PollInterval: 15 * time.Second,
			Now:          func() time.Time { return now },
		},
		g: g, c: c, key: client.ObjectKeyFromObject(exp),
	}
}

func (e *env) reconcile(t *testing.T) ctrl.Result {
	t.Helper()
	res, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return res
}

func (e *env) get(t *testing.T) *v1alpha1.GremlinExperiment {
	t.Helper()
	var exp v1alpha1.GremlinExperiment
	if err := e.c.Get(context.Background(), e.key, &exp); err != nil {
		t.Fatal(err)
	}
	return &exp
}

const checkout = `{"namespace":"team-a","kind":"DEPLOYMENT","name":"checkout"}`

func TestLaunchInOwnNamespace(t *testing.T) {
	e := setup(t, experiment("team-a", checkout), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.reconcile(t) // finalizer
	res := e.reconcile(t)

	got := e.get(t)
	if got.Status.Phase != v1alpha1.PhaseRunning || got.Status.AttackID != "attack-1" {
		t.Fatalf("status %+v", got.Status)
	}
	if got.Status.HaltAt == nil || !got.Status.HaltAt.Time.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("haltAt %v", got.Status.HaltAt)
	}
	if len(got.Status.Targets) != 1 || got.Status.Targets[0].UID != "uid-1" {
		t.Fatalf("targets %+v", got.Status.Targets)
	}
	if res.RequeueAfter != 15*time.Second {
		t.Fatalf("requeue %v", res.RequeueAfter)
	}
	body := e.g.created[0]
	if !strings.Contains(body, `"clusterId":"prod-eu"`) || !strings.Contains(body, `"uid":"uid-1"`) {
		t.Fatalf("body not normalised: %s", body)
	}
}

func TestCrossNamespaceNeedsRecordedRequesterWithAccess(t *testing.T) {
	objects := checkout + `,{"namespace":"team-a-stage","kind":"DEPLOYMENT","name":"checkout"}`
	deps := []client.Object{deployment("team-a", "checkout", "uid-1"), deployment("team-a-stage", "checkout", "uid-2")}

	// No requester recorded (webhook bypassed): only the own namespace may be targeted.
	e := setup(t, experiment("team-a", objects), interceptor.Funcs{}, deps...)
	e.reconcile(t)
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseRejected || len(e.g.created) != 0 {
		t.Fatalf("expected rejection, got %+v (created %d)", got.Status, len(e.g.created))
	}

	// Recorded requester whom RBAC allows in team-a-stage.
	var asked []string
	allow := interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if sar, ok := obj.(*authorizationv1.SubjectAccessReview); ok {
			asked = append(asked, sar.Spec.User+"@"+sar.Spec.ResourceAttributes.Namespace)
			sar.Status.Allowed = sar.Spec.User == "alice" && sar.Spec.ResourceAttributes.Namespace == "team-a-stage"
			return nil
		}
		return c.Create(ctx, obj, opts...)
	}}
	withAlice := func(x *v1alpha1.GremlinExperiment) {
		x.Annotations = map[string]string{v1alpha1.AnnotationRequestedBy: "alice", v1alpha1.AnnotationRequesterGroups: `["team-a"]`}
	}
	e = setup(t, experiment("team-a", objects, withAlice), allow, deps...)
	e.reconcile(t)
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseRunning {
		t.Fatalf("expected launch, got %+v", got.Status)
	}
	if strings.Join(asked, ",") != "alice@team-a-stage" {
		t.Fatalf("access checks %v", asked)
	}

	// Bob may not.
	withBob := func(x *v1alpha1.GremlinExperiment) {
		x.Annotations = map[string]string{v1alpha1.AnnotationRequestedBy: "bob"}
	}
	e = setup(t, experiment("team-a", objects, withBob), allow, deps...)
	e.reconcile(t)
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseRejected || !strings.Contains(got.Status.Message, "team-a-stage") {
		t.Fatalf("expected rejection naming team-a-stage, got %+v", got.Status)
	}
}

func TestMissingOrMismatchedTargetIsRejected(t *testing.T) {
	e := setup(t, experiment("team-a", checkout), interceptor.Funcs{})
	e.reconcile(t)
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseRejected || !strings.Contains(got.Status.Message, "does not exist") {
		t.Fatalf("status %+v", got.Status)
	}

	pinned := `{"namespace":"team-a","kind":"DEPLOYMENT","name":"checkout","uid":"someone-elses"}`
	e = setup(t, experiment("team-a", pinned), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.reconcile(t)
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseRejected || !strings.Contains(got.Status.Message, "has uid uid-1") {
		t.Fatalf("status %+v", got.Status)
	}
}

func TestPrivilegedNamespaceSkipsTenantRules(t *testing.T) {
	e := setup(t, experiment("chaos-platform", `{"namespace":"openshift-ingress","kind":"DEPLOYMENT","name":"router-default"}`), interceptor.Funcs{})
	e.reconcile(t)
	e.reconcile(t)
	got := e.get(t)
	if got.Status.Phase != v1alpha1.PhaseRunning || !got.Status.Privileged {
		t.Fatalf("status %+v", got.Status)
	}
}

func TestWatchToCompletion(t *testing.T) {
	e := setup(t, experiment("team-a", checkout), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.reconcile(t)
	e.reconcile(t)

	e.g.stage = "Distributed"
	e.reconcile(t)
	if got := e.get(t); got.Status.Stage != "Distributed" || got.Status.Phase != v1alpha1.PhaseRunning {
		t.Fatalf("status %+v", got.Status)
	}
	e.g.stage, e.g.lifecycle = "Successful", "Complete"
	e.reconcile(t)
	got := e.get(t)
	if got.Status.Phase != v1alpha1.PhaseSucceeded || got.Status.FinishedAt == nil {
		t.Fatalf("status %+v", got.Status)
	}
	e.reconcile(t) // terminal: nothing more happens
	if len(e.g.created) != 1 || len(e.g.halted) != 0 {
		t.Fatalf("created %d halted %d", len(e.g.created), len(e.g.halted))
	}
}

func TestMaxDurationAndSpecHalt(t *testing.T) {
	e := setup(t, experiment("team-a", checkout), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.reconcile(t)
	e.reconcile(t)
	e.r.Now = func() time.Time { return now.Add(11 * time.Minute) }
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseHalted || len(e.g.halted) != 1 {
		t.Fatalf("status %+v halted %v", got.Status, e.g.halted)
	}

	e = setup(t, experiment("team-a", checkout), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.reconcile(t)
	e.reconcile(t)
	exp := e.get(t)
	exp.Spec.Halt = true
	if err := e.c.Update(context.Background(), exp); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseHalted || !strings.Contains(got.Status.Message, "spec.halt") {
		t.Fatalf("status %+v", got.Status)
	}
}

func TestDeletionHaltsTheAttack(t *testing.T) {
	e := setup(t, experiment("team-a", checkout), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.reconcile(t)
	e.reconcile(t)
	if err := e.c.Delete(context.Background(), e.get(t)); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	if len(e.g.halted) != 1 || e.g.halted[0] != "attack-1" {
		t.Fatalf("halted %v", e.g.halted)
	}
	var exp v1alpha1.GremlinExperiment
	if err := e.c.Get(context.Background(), e.key, &exp); !apierrors.IsNotFound(err) {
		t.Fatalf("experiment should be gone once the finalizer is removed: %v", err)
	}
}

func TestUnrecordedAttackIsHalted(t *testing.T) {
	patches := 0
	failSecond := interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, opts ...client.SubResourcePatchOption) error {
		patches++
		if patches == 2 { // the Running write, after Gremlin accepted the attack
			return errors.New("etcd unavailable")
		}
		return c.SubResource(sub).Patch(ctx, obj, p, opts...)
	}}
	e := setup(t, experiment("team-a", checkout), failSecond, deployment("team-a", "checkout", "uid-1"))
	e.reconcile(t)
	if _, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key}); err == nil {
		t.Fatal("expected the status error to be returned")
	}
	if len(e.g.halted) != 1 {
		t.Fatalf("an attack that could not be recorded must be halted; halted %v", e.g.halted)
	}
	// The next pass finds a launch with no attack ID and reports it rather than relaunching.
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseFailed || len(e.g.created) != 1 {
		t.Fatalf("status %+v created %d", got.Status, len(e.g.created))
	}
}

func TestPermanentGremlinErrorFails(t *testing.T) {
	e := setup(t, experiment("team-a", checkout), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.g.createErr = &gremlin.APIError{Status: 400, Body: "bad impact"}
	e.reconcile(t)
	e.reconcile(t)
	if got := e.get(t); got.Status.Phase != v1alpha1.PhaseFailed || !strings.Contains(got.Status.Message, "bad impact") {
		t.Fatalf("status %+v", got.Status)
	}

	e = setup(t, experiment("team-a", checkout), interceptor.Funcs{}, deployment("team-a", "checkout", "uid-1"))
	e.g.createErr = &gremlin.APIError{Status: 503, Body: "maintenance"}
	e.reconcile(t)
	if _, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key}); err == nil {
		t.Fatal("a retryable error must be returned for backoff")
	}
	if got := e.get(t); got.Status.Phase != v1alpha1.PhasePending {
		t.Fatalf("status %+v", got.Status)
	}
}
