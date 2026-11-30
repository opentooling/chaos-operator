// Package policy decides whether a namespace may run a Gremlin experiment, and against what.
//
// It is the tenancy boundary of the operator, so it fails closed: in a tenant namespace any
// part of the experiment JSON it does not understand is refused, because an unknown targeting
// field could select containers outside the namespaces the team may use.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// The Gremlin APIs an experiment can be sent to. They match api/v1alpha1.API.
const (
	APIKubernetes    = "Kubernetes"
	APIAttacks       = "Attacks"
	APILegacyAttacks = "LegacyAttacks"
)

// Config is the operator-wide policy, set by the platform team.
type Config struct {
	// ClusterID is this cluster's ID in Gremlin. Tenant experiments may only target it, and
	// it is filled in where an experiment leaves it out.
	ClusterID string
	// PrivilegedNamespaces may run any experiment against anything: any API, any namespace,
	// no limits. Only the platform team should be able to create objects in them.
	PrivilegedNamespaces []string
	// ProtectedNamespaces are glob patterns (path.Match) no tenant experiment may target,
	// whatever access the requester has, e.g. "openshift-*".
	ProtectedNamespaces []string
	// MaxDuration is the longest a tenant attack may run before the operator halts it, and
	// the default for every experiment that sets none. Zero means no limit.
	MaxDuration time.Duration
	// AllowedImpacts limits the impact types (impactDefinition commandType/type, compared
	// case-insensitively) a tenant may run. Empty allows all.
	AllowedImpacts []string
	// MaxPercentage caps targetDefinition.strategy.percentage for tenants. Zero means no cap.
	MaxPercentage int
}

// Validate reports configuration mistakes.
func (c *Config) Validate() error {
	if c.ClusterID == "" {
		return errors.New("the Gremlin cluster ID is required")
	}
	for _, p := range c.ProtectedNamespaces {
		if _, err := path.Match(p, "x"); err != nil {
			return fmt.Errorf("protected namespace pattern %q: %w", p, err)
		}
	}
	if c.MaxDuration < 0 || c.MaxPercentage < 0 || c.MaxPercentage > 100 {
		return errors.New("max duration must be >= 0 and max percentage 0-100")
	}
	return nil
}

// IsPrivileged reports whether experiments in namespace run under the privileged rules.
func (c *Config) IsPrivileged(namespace string) bool {
	return slices.Contains(c.PrivilegedNamespaces, namespace)
}

func (c *Config) isProtected(namespace string) bool {
	for _, p := range c.ProtectedNamespaces {
		if ok, _ := path.Match(p, namespace); ok {
			return true
		}
	}
	return false
}

// AccessChecker answers whether the person who asked for the experiment may target a namespace
// other than the experiment's own. The operator asks the API server, with a SubjectAccessReview
// for creating GremlinExperiments in that namespace.
type AccessChecker interface {
	CanTarget(ctx context.Context, namespace string) (bool, error)
}

// Request is an experiment to evaluate.
type Request struct {
	Namespace   string        // the experiment's own namespace
	API         string        // Kubernetes, Attacks or LegacyAttacks; empty means Kubernetes
	Experiment  []byte        // the Gremlin request body
	MaxDuration time.Duration // as requested; zero if unset
}

// Target is a Kubernetes object an experiment targets.
type Target struct {
	Namespace string
	Kind      string
	Name      string
	UID       string
}

// Decision is an admitted experiment.
type Decision struct {
	Privileged bool
	// Targets are the Kubernetes objects named by a Kubernetes-API experiment, in order.
	Targets []Target
	// Namespaces are the distinct target namespaces, sorted.
	Namespaces []string
	// MaxDuration is when the operator halts the attack; zero means never.
	MaxDuration time.Duration
}

// DeniedError is a policy refusal. Anything else Evaluate returns is a failure to decide
// (the API server could not be asked, say) and is worth retrying.
type DeniedError struct{ Reasons []string }

func (e *DeniedError) Error() string { return strings.Join(e.Reasons, "; ") }

// IsDenied reports whether err is a policy refusal.
func IsDenied(err error) bool {
	var d *DeniedError
	return errors.As(err, &d)
}

var dns1123 = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

// Fields a tenant experiment may use, by level. Anything else is refused.
var (
	tenantTopLevel  = []string{"impactDefinition", "targetDefinition", "includeNewTargets", "continueOnEmptyTargets"}
	tenantTargetDef = []string{"strategy"}
	tenantStrategy  = []string{"k8sObjects", "containerSelection", "count", "percentage"}
	tenantK8sObject = []string{"clusterId", "uid", "namespace", "name", "kind"}
)

// Evaluate applies the policy to an experiment.
func (c *Config) Evaluate(ctx context.Context, req Request, access AccessChecker) (*Decision, error) {
	api := req.API
	if api == "" {
		api = APIKubernetes
	}
	if api != APIKubernetes && api != APIAttacks && api != APILegacyAttacks {
		return nil, deny("unknown api %q", api)
	}
	var body map[string]any
	if err := decode(req.Experiment, &body); err != nil {
		return nil, deny("spec.experiment is not a JSON object: %v", err)
	}

	if c.IsPrivileged(req.Namespace) {
		d := &Decision{Privileged: true, MaxDuration: req.MaxDuration}
		if d.MaxDuration == 0 {
			d.MaxDuration = c.MaxDuration
		}
		if api == APIKubernetes {
			// Best effort, for the status only: privileged experiments are not restricted.
			d.Targets, _ = k8sObjects(body, false)
			d.Namespaces = namespacesOf(d.Targets)
		}
		return d, nil
	}

	var reasons []string
	add := func(format string, a ...any) { reasons = append(reasons, fmt.Sprintf(format, a...)) }

	if api != APIKubernetes {
		add("api %s can target hosts and containers outside your namespaces and is only allowed in privileged namespaces; use api Kubernetes", api)
		return nil, &DeniedError{Reasons: reasons}
	}

	reasons = append(reasons, unknownFields("spec.experiment", body, tenantTopLevel)...)

	impact, ok := body["impactDefinition"].(map[string]any)
	if !ok {
		add("spec.experiment.impactDefinition must be an object")
	} else if len(c.AllowedImpacts) > 0 {
		t := impactType(impact)
		if t == "" {
			add("spec.experiment.impactDefinition has no commandType or type, so it cannot be checked against the allowed impacts %v", c.AllowedImpacts)
		} else if !slices.ContainsFunc(c.AllowedImpacts, func(a string) bool { return strings.EqualFold(a, t) }) {
			add("impact %q is not allowed in tenant namespaces; allowed: %v", t, c.AllowedImpacts)
		}
	}

	targetDef, ok := body["targetDefinition"].(map[string]any)
	if !ok {
		add("spec.experiment.targetDefinition must be an object")
		return nil, &DeniedError{Reasons: reasons}
	}
	reasons = append(reasons, unknownFields("spec.experiment.targetDefinition", targetDef, tenantTargetDef)...)
	strategy, ok := targetDef["strategy"].(map[string]any)
	if !ok {
		add("spec.experiment.targetDefinition.strategy must be an object")
		return nil, &DeniedError{Reasons: reasons}
	}
	reasons = append(reasons, unknownFields("spec.experiment.targetDefinition.strategy", strategy, tenantStrategy)...)
	for _, k := range []string{"count", "percentage"} {
		v, present := strategy[k]
		if !present {
			continue
		}
		num, isNum := v.(json.Number)
		n, err := num.Int64()
		if !isNum || err != nil || n < 0 {
			add("targetDefinition.strategy.%s must be a whole number", k)
			continue
		}
		if k == "percentage" && c.MaxPercentage > 0 && n > int64(c.MaxPercentage) {
			add("targetDefinition.strategy.percentage may be at most %d in tenant namespaces", c.MaxPercentage)
		}
	}

	targets, errs := k8sObjects(body, true)
	reasons = append(reasons, errs...)
	if len(targets) == 0 && len(errs) == 0 {
		add("spec.experiment.targetDefinition.strategy.k8sObjects must name at least one object")
	}
	for i, t := range targets {
		raw := strategy["k8sObjects"].([]any)[i].(map[string]any)
		if id, ok := raw["clusterId"].(string); ok && id != "" && id != c.ClusterID {
			add("k8sObjects[%d] targets cluster %q; experiments here may only target this cluster (%q)", i, id, c.ClusterID)
		}
		if c.isProtected(t.Namespace) {
			add("k8sObjects[%d]: namespace %s is protected and cannot be targeted from a tenant namespace", i, t.Namespace)
		}
	}

	maxDuration := req.MaxDuration
	switch {
	case maxDuration == 0:
		maxDuration = c.MaxDuration
	case c.MaxDuration > 0 && maxDuration > c.MaxDuration:
		add("spec.maxDuration %s is longer than the %s allowed in tenant namespaces", req.MaxDuration, c.MaxDuration)
	}

	if len(reasons) > 0 {
		return nil, &DeniedError{Reasons: reasons}
	}

	namespaces := namespacesOf(targets)
	for _, ns := range namespaces {
		if ns == req.Namespace {
			continue
		}
		if access == nil {
			add("namespace %s is not this experiment's namespace, and no access check is available", ns)
			continue
		}
		ok, err := access.CanTarget(ctx, ns)
		if err != nil {
			return nil, fmt.Errorf("checking access to namespace %s: %w", ns, err)
		}
		if !ok {
			add("you cannot target namespace %s: you may not create GremlinExperiments there", ns)
		}
	}
	if len(reasons) > 0 {
		return nil, &DeniedError{Reasons: reasons}
	}
	return &Decision{Targets: targets, Namespaces: namespaces, MaxDuration: maxDuration}, nil
}

// k8sObjects reads targetDefinition.strategy.k8sObjects. With strict set, every entry must be
// a well-formed reference to a kind in Kinds, using only the known fields.
func k8sObjects(body map[string]any, strict bool) ([]Target, []string) {
	td, _ := body["targetDefinition"].(map[string]any)
	st, _ := td["strategy"].(map[string]any)
	rawList, present := st["k8sObjects"]
	list, ok := rawList.([]any)
	if !ok {
		if strict && present {
			return nil, []string{"spec.experiment.targetDefinition.strategy.k8sObjects must be a list"}
		}
		return nil, nil
	}
	var (
		targets []Target
		errs    []string
	)
	for i, item := range list {
		obj, ok := item.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf("k8sObjects[%d] must be an object", i))
			continue
		}
		str := func(k string) string { s, _ := obj[k].(string); return s }
		t := Target{Namespace: str("namespace"), Kind: strings.ToUpper(str("kind")), Name: str("name"), UID: str("uid")}
		if strict {
			before := len(errs)
			errs = append(errs, unknownFields(fmt.Sprintf("k8sObjects[%d]", i), obj, tenantK8sObject)...)
			for _, k := range tenantK8sObject {
				if v, ok := obj[k]; ok {
					if _, isString := v.(string); !isString {
						errs = append(errs, fmt.Sprintf("k8sObjects[%d].%s must be a string", i, k))
					}
				}
			}
			if !dns1123.MatchString(t.Namespace) {
				errs = append(errs, fmt.Sprintf("k8sObjects[%d].namespace must be a namespace name, got %q", i, t.Namespace))
			}
			if !dns1123.MatchString(t.Name) {
				errs = append(errs, fmt.Sprintf("k8sObjects[%d].name must be an object name (no patterns), got %q", i, t.Name))
			}
			if _, known := Kinds[t.Kind]; !known {
				errs = append(errs, fmt.Sprintf("k8sObjects[%d].kind %q is not a kind Gremlin can target", i, str("kind")))
			}
			if len(errs) > before {
				continue
			}
		}
		targets = append(targets, t)
	}
	if strict && len(errs) > 0 {
		return nil, errs
	}
	return targets, errs
}

func impactType(impact map[string]any) string {
	for _, k := range []string{"commandType", "type", "infraCommandType"} {
		if s, ok := impact[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func unknownFields(where string, obj map[string]any, allowed []string) []string {
	var out []string
	for k := range obj {
		if !slices.Contains(allowed, k) {
			out = append(out, fmt.Sprintf("%s.%s is not allowed in tenant namespaces (allowed: %s)", where, k, strings.Join(allowed, ", ")))
		}
	}
	sort.Strings(out)
	return out
}

func namespacesOf(targets []Target) []string {
	var ns []string
	for _, t := range targets {
		if t.Namespace != "" && !slices.Contains(ns, t.Namespace) {
			ns = append(ns, t.Namespace)
		}
	}
	sort.Strings(ns)
	return ns
}

func deny(format string, a ...any) error {
	return &DeniedError{Reasons: []string{fmt.Sprintf(format, a...)}}
}

// decode parses JSON keeping numbers exact, so a body passed through is not altered.
func decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the JSON object")
	}
	return nil
}

// Normalise returns the experiment body with this cluster's ID filled into every
// k8sObjects entry that has none, and, when resolved is given, each entry's uid set to the
// live object's UID (resolved[i] belongs to k8sObjects[i]). Other content is unchanged.
func Normalise(experiment []byte, clusterID string, resolved []Target) ([]byte, error) {
	var body map[string]any
	if err := decode(experiment, &body); err != nil {
		return nil, err
	}
	td, _ := body["targetDefinition"].(map[string]any)
	st, _ := td["strategy"].(map[string]any)
	list, _ := st["k8sObjects"].([]any)
	if resolved != nil && len(resolved) != len(list) {
		return nil, fmt.Errorf("resolved %d targets for %d k8sObjects", len(resolved), len(list))
	}
	for i, item := range list {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if s, _ := obj["clusterId"].(string); s == "" {
			obj["clusterId"] = clusterID
		}
		if resolved != nil {
			obj["uid"] = resolved[i].UID
			obj["kind"] = resolved[i].Kind
		}
	}
	return json.Marshal(body)
}
