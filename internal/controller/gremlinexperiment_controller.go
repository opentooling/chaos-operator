// Package controller runs GremlinExperiments: it checks them against the tenancy policy once
// more, proves their targets exist where they claim to, sends them to Gremlin, watches them,
// and halts them on request, at their maxDuration, or when they are deleted.
package controller

import (
	"context"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/opentooling/chaos-operator/api/v1alpha1"
	"github.com/opentooling/chaos-operator/internal/access"
	"github.com/opentooling/chaos-operator/internal/gremlin"
	"github.com/opentooling/chaos-operator/internal/policy"
)

// GremlinAPI is the part of the Gremlin client the reconciler uses.
type GremlinAPI interface {
	Create(ctx context.Context, api string, body []byte) (string, error)
	Get(ctx context.Context, api, id string) (*gremlin.Attack, error)
	Halt(ctx context.Context, api, id, reason string) error
}

// Reconciler reconciles GremlinExperiments.
type Reconciler struct {
	client.Client
	// APIReader reads straight from the API server: target objects (so the operator does
	// not cache every pod in the cluster) and experiments whose cached state may be stale.
	APIReader    client.Reader
	Recorder     record.EventRecorder
	Policy       *policy.Config
	Gremlin      GremlinAPI
	PollInterval time.Duration
	Now          func() time.Time
}

// Condition type set on every experiment.
const conditionReady = "Ready"

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	var exp v1alpha1.GremlinExperiment
	if err := r.Get(ctx, req.NamespacedName, &exp); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !exp.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalize(ctx, &exp)
	}
	if !controllerutil.ContainsFinalizer(&exp, v1alpha1.Finalizer) {
		controllerutil.AddFinalizer(&exp, v1alpha1.Finalizer)
		if err := r.Update(ctx, &exp); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}

	switch {
	case exp.Status.Phase.Terminal():
		return ctrl.Result{}, nil
	case exp.Status.Phase == v1alpha1.PhaseLaunching && exp.Status.AttackID == "":
		// The cache can lag our own status write; only a fresh read is evidence that an
		// earlier launch was interrupted.
		var fresh v1alpha1.GremlinExperiment
		if err := r.APIReader.Get(ctx, req.NamespacedName, &fresh); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
		if fresh.Status.AttackID != "" || fresh.Status.Phase != v1alpha1.PhaseLaunching {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		log.Info("launch was interrupted; outcome unknown")
		return ctrl.Result{}, r.finish(ctx, &exp, v1alpha1.PhaseFailed, "LaunchInterrupted",
			"the operator stopped while sending this attack to Gremlin, so it may or may not have started; check Gremlin, then create a new experiment")
	case exp.Status.AttackID == "":
		return r.launch(ctx, &exp)
	default:
		return r.watch(ctx, &exp)
	}
}

func (r *Reconciler) launch(ctx context.Context, exp *v1alpha1.GremlinExperiment) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	if exp.Spec.Halt {
		return ctrl.Result{}, r.finish(ctx, exp, v1alpha1.PhaseHalted, "Halted", "halted before it started")
	}
	api := string(exp.Spec.EffectiveAPI())
	var maxDuration time.Duration
	if exp.Spec.MaxDuration != nil {
		maxDuration = exp.Spec.MaxDuration.Duration
	}

	// The webhook already applied the policy; apply it again with what can be known now,
	// in case access was revoked or the webhook was bypassed. Without a recorded requester
	// only the experiment's own namespace may be targeted.
	decision, err := r.Policy.Evaluate(ctx, policy.Request{
		Namespace: exp.Namespace, API: api, Experiment: exp.Spec.Experiment.Raw, MaxDuration: maxDuration,
	}, access.FromAnnotations(r.Client, exp.Annotations))
	if policy.IsDenied(err) {
		return ctrl.Result{}, r.finish(ctx, exp, v1alpha1.PhaseRejected, "PolicyDenied", err.Error())
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	body := exp.Spec.Experiment.Raw
	if api == policy.APIKubernetes {
		var resolved []policy.Target
		if !decision.Privileged {
			resolved, err = r.resolve(ctx, decision.Targets)
			if policy.IsDenied(err) {
				return ctrl.Result{}, r.finish(ctx, exp, v1alpha1.PhaseRejected, "TargetNotFound", err.Error())
			}
			if err != nil {
				return ctrl.Result{}, err
			}
			decision.Targets = resolved
		}
		if body, err = policy.Normalise(body, r.Policy.ClusterID, resolved); err != nil {
			return ctrl.Result{}, r.finish(ctx, exp, v1alpha1.PhaseRejected, "InvalidExperiment", err.Error())
		}
	}

	// Record that a launch is under way before sending, so a crash mid-send is noticed
	// rather than silently sending the attack twice.
	orig := exp.DeepCopy()
	exp.Status.Phase = v1alpha1.PhaseLaunching
	exp.Status.Privileged = decision.Privileged
	exp.Status.Targets = toTargetRefs(decision.Targets)
	exp.Status.ObservedGeneration = exp.Generation
	exp.Status.Message = ""
	if err := r.Status().Patch(ctx, exp, client.MergeFrom(orig)); err != nil {
		return ctrl.Result{}, err
	}

	id, err := r.Gremlin.Create(ctx, api, body)
	if err != nil {
		if gremlin.IsPermanent(err) {
			return ctrl.Result{}, r.finish(ctx, exp, v1alpha1.PhaseFailed, "GremlinRejected", err.Error())
		}
		// Not accepted (or not known to be): go back to Pending and retry with backoff.
		orig := exp.DeepCopy()
		exp.Status.Phase = v1alpha1.PhasePending
		exp.Status.Message = "sending to Gremlin failed, retrying: " + err.Error()
		if perr := r.Status().Patch(ctx, exp, client.MergeFrom(orig)); perr != nil {
			log.Error(perr, "recording the retry")
		}
		return ctrl.Result{}, err
	}

	now := metav1.NewTime(r.now())
	orig = exp.DeepCopy()
	exp.Status.Phase = v1alpha1.PhaseRunning
	exp.Status.AttackID = id
	exp.Status.StartedAt = &now
	if decision.MaxDuration > 0 {
		haltAt := metav1.NewTime(now.Add(decision.MaxDuration))
		exp.Status.HaltAt = &haltAt
	}
	setReady(exp, metav1.ConditionFalse, "Running", "attack "+id+" is running")
	if err := r.Status().Patch(ctx, exp, client.MergeFrom(orig)); err != nil {
		// An attack nobody can see or stop through Kubernetes is worse than no attack.
		log.Error(err, "could not record the attack; halting it", "attack", id)
		if herr := r.Gremlin.Halt(ctx, api, id, "chaos-operator could not record the attack"); herr != nil {
			log.Error(herr, "halting the unrecorded attack", "attack", id)
		}
		return ctrl.Result{}, err
	}
	r.Recorder.Eventf(exp, "Normal", "Launched", "Gremlin attack %s started against %d target(s)", id, len(decision.Targets))
	log.Info("attack launched", "attack", id, "privileged", decision.Privileged, "namespaces", decision.Namespaces)
	return ctrl.Result{RequeueAfter: r.nextPoll(exp)}, nil
}

func (r *Reconciler) watch(ctx context.Context, exp *v1alpha1.GremlinExperiment) (ctrl.Result, error) {
	api := string(exp.Spec.EffectiveAPI())
	id := exp.Status.AttackID

	reason := ""
	switch {
	case exp.Spec.Halt:
		reason = "halted: spec.halt was set"
	case exp.Status.HaltAt != nil && !r.now().Before(exp.Status.HaltAt.Time):
		reason = "halted: maxDuration reached"
	}
	if reason != "" {
		if err := r.Gremlin.Halt(ctx, api, id, "chaos-operator: "+reason); err != nil {
			return ctrl.Result{}, err
		}
		r.Recorder.Event(exp, "Normal", "Halted", reason)
		return ctrl.Result{}, r.finish(ctx, exp, v1alpha1.PhaseHalted, "Halted", reason)
	}

	attack, err := r.Gremlin.Get(ctx, api, id)
	if gremlin.IsNotFound(err) {
		return ctrl.Result{}, r.finish(ctx, exp, v1alpha1.PhaseFailed, "AttackNotFound", "Gremlin no longer knows attack "+id)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	switch gremlin.Classify(attack) {
	case gremlin.OutcomeSucceeded:
		return ctrl.Result{}, r.finishStage(ctx, exp, attack.Stage, v1alpha1.PhaseSucceeded, "Succeeded", "attack finished: "+attack.Stage)
	case gremlin.OutcomeFailed:
		return ctrl.Result{}, r.finishStage(ctx, exp, attack.Stage, v1alpha1.PhaseFailed, "AttackFailed", "attack failed: "+attack.Stage)
	case gremlin.OutcomeHalted:
		return ctrl.Result{}, r.finishStage(ctx, exp, attack.Stage, v1alpha1.PhaseHalted, "Halted", "attack halted in Gremlin: "+attack.Stage)
	}
	if attack.Stage != exp.Status.Stage {
		orig := exp.DeepCopy()
		exp.Status.Stage = attack.Stage
		if err := r.Status().Patch(ctx, exp, client.MergeFrom(orig)); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: r.nextPoll(exp)}, nil
}

// finalize halts a running attack before letting the experiment go.
func (r *Reconciler) finalize(ctx context.Context, exp *v1alpha1.GremlinExperiment) error {
	if !controllerutil.ContainsFinalizer(exp, v1alpha1.Finalizer) {
		return nil
	}
	if exp.Status.AttackID != "" && !exp.Status.Phase.Terminal() {
		err := r.Gremlin.Halt(ctx, string(exp.Spec.EffectiveAPI()), exp.Status.AttackID, "chaos-operator: experiment deleted")
		switch {
		case err == nil:
		case gremlin.IsPermanent(err):
			// Retrying cannot help, and holding the finalizer would block namespace deletion.
			// The attack still ends at its own length.
			logf.FromContext(ctx).Error(err, "could not halt the attack of a deleted experiment", "attack", exp.Status.AttackID)
		default:
			return err
		}
	}
	controllerutil.RemoveFinalizer(exp, v1alpha1.Finalizer)
	return r.Update(ctx, exp)
}

// resolve proves every target exists in the namespace it names and pins it by UID, so the
// attack hits that object and nothing that merely shares its name elsewhere.
func (r *Reconciler) resolve(ctx context.Context, targets []policy.Target) ([]policy.Target, error) {
	out := make([]policy.Target, len(targets))
	for i, t := range targets {
		gvk := policy.Kinds[t.Kind]
		obj := &metav1.PartialObjectMetadata{}
		obj.SetGroupVersionKind(schema.GroupVersionKind{Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind})
		err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: t.Namespace, Name: t.Name}, obj)
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil, &policy.DeniedError{Reasons: []string{fmt.Sprintf("%s %s/%s does not exist", gvk.Kind, t.Namespace, t.Name)}}
		}
		if err != nil {
			return nil, fmt.Errorf("looking up %s %s/%s: %w", gvk.Kind, t.Namespace, t.Name, err)
		}
		if t.UID != "" && t.UID != string(obj.GetUID()) {
			return nil, &policy.DeniedError{Reasons: []string{fmt.Sprintf("%s %s/%s has uid %s, not %s", gvk.Kind, t.Namespace, t.Name, obj.GetUID(), t.UID)}}
		}
		t.UID = string(obj.GetUID())
		out[i] = t
	}
	return out, nil
}

func (r *Reconciler) finishStage(ctx context.Context, exp *v1alpha1.GremlinExperiment, stage string, phase v1alpha1.Phase, reason, msg string) error {
	exp.Status.Stage = stage
	return r.finish(ctx, exp, phase, reason, msg)
}

// finish moves an experiment to a terminal phase.
func (r *Reconciler) finish(ctx context.Context, exp *v1alpha1.GremlinExperiment, phase v1alpha1.Phase, reason, msg string) error {
	orig := exp.DeepCopy()
	now := metav1.NewTime(r.now())
	exp.Status.Phase = phase
	exp.Status.Message = msg
	exp.Status.FinishedAt = &now
	exp.Status.ObservedGeneration = exp.Generation
	status := metav1.ConditionTrue
	if phase == v1alpha1.PhaseFailed || phase == v1alpha1.PhaseRejected {
		status = metav1.ConditionFalse
		r.Recorder.Event(exp, "Warning", reason, msg)
	}
	setReady(exp, status, reason, msg)
	// A status patch can carry an exp with an unrelated stale Stage; that is fine.
	return r.Status().Patch(ctx, exp, client.MergeFrom(orig))
}

func setReady(exp *v1alpha1.GremlinExperiment, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&exp.Status.Conditions, metav1.Condition{
		Type: conditionReady, Status: status, Reason: reason, Message: msg, ObservedGeneration: exp.Generation,
	})
}

func (r *Reconciler) nextPoll(exp *v1alpha1.GremlinExperiment) time.Duration {
	next := r.PollInterval
	if exp.Status.HaltAt != nil {
		if until := exp.Status.HaltAt.Sub(r.now()); until < next {
			next = max(until, time.Second)
		}
	}
	return next
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func toTargetRefs(ts []policy.Target) []v1alpha1.TargetRef {
	var out []v1alpha1.TargetRef
	for _, t := range ts {
		out = append(out, v1alpha1.TargetRef{Namespace: t.Namespace, Kind: t.Kind, Name: t.Name, UID: t.UID})
	}
	return out
}

// SetupWithManager registers the reconciler. It reacts to spec changes and deletions only:
// its own status writes would otherwise wake it with a stale cache, and it polls Gremlin on
// a timer anyway.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	specOrDeletion := predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
				(e.ObjectOld.GetDeletionTimestamp() == nil && e.ObjectNew.GetDeletionTimestamp() != nil)
		},
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.GremlinExperiment{}, builder.WithPredicates(specOrDeletion)).
		Named("gremlinexperiment").
		Complete(r)
}
