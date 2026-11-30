package policy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeAccess allows exactly the namespaces listed.
type fakeAccess struct {
	allowed []string
	err     error
	asked   []string
}

func (f *fakeAccess) CanTarget(_ context.Context, ns string) (bool, error) {
	f.asked = append(f.asked, ns)
	if f.err != nil {
		return false, f.err
	}
	for _, a := range f.allowed {
		if a == ns {
			return true, nil
		}
	}
	return false, nil
}

func cfg() *Config {
	return &Config{
		ClusterID:            "prod-eu",
		PrivilegedNamespaces: []string{"chaos-platform"},
		ProtectedNamespaces:  []string{"openshift-*", "kube-*", "gremlin"},
		MaxDuration:          15 * time.Minute,
		MaxPercentage:        50,
	}
}

const cpuImpact = `{"commandType":"CPU","commandArgs":{"cliArgs":["cpu","-l","60","-c","1"],"length":60}}`

func exp(objects string) []byte {
	return []byte(`{"impactDefinition":` + cpuImpact + `,"targetDefinition":{"strategy":{"k8sObjects":[` + objects + `],"percentage":50}}}`)
}

func obj(ns, kind, name string) string {
	return `{"namespace":"` + ns + `","kind":"` + kind + `","name":"` + name + `"}`
}

func mustDeny(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected a denial containing %q, got admission", want)
	}
	if !IsDenied(err) {
		t.Fatalf("expected a policy denial, got %v", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("denial %q does not mention %q", err, want)
	}
}

func TestOwnNamespaceNeedsNoAccessCheck(t *testing.T) {
	access := &fakeAccess{}
	d, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(obj("team-a", "DEPLOYMENT", "checkout"))}, access)
	if err != nil {
		t.Fatal(err)
	}
	if len(access.asked) != 0 {
		t.Fatalf("asked about %v; the experiment's own namespace needs no check", access.asked)
	}
	if d.Privileged || len(d.Targets) != 1 || d.Namespaces[0] != "team-a" || d.MaxDuration != 15*time.Minute {
		t.Fatalf("unexpected decision %+v", d)
	}
}

func TestOtherNamespaceNeedsAccess(t *testing.T) {
	e := exp(obj("team-a", "DEPLOYMENT", "checkout") + "," + obj("team-a-stage", "statefulset", "db"))

	access := &fakeAccess{allowed: []string{"team-a-stage"}}
	d, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: e}, access)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(d.Namespaces, ",") != "team-a,team-a-stage" || d.Targets[1].Kind != "STATEFULSET" {
		t.Fatalf("unexpected decision %+v", d)
	}

	_, err = cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: e}, &fakeAccess{})
	mustDeny(t, err, "you cannot target namespace team-a-stage")

	_, err = cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: e}, nil)
	mustDeny(t, err, "no access check is available")
}

func TestAccessCheckFailureIsNotADenial(t *testing.T) {
	_, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(obj("team-b", "POD", "web-0"))},
		&fakeAccess{err: errors.New("apiserver down")})
	if err == nil || IsDenied(err) {
		t.Fatalf("expected a retryable error, got %v", err)
	}
}

func TestProtectedNamespacesAreNeverTenantTargets(t *testing.T) {
	_, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(obj("openshift-ingress", "DEPLOYMENT", "router-default"))},
		&fakeAccess{allowed: []string{"openshift-ingress"}})
	mustDeny(t, err, "namespace openshift-ingress is protected")
}

func TestTenantsMayOnlyUseTheKubernetesAPI(t *testing.T) {
	for _, api := range []string{APIAttacks, APILegacyAttacks} {
		_, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", API: api,
			Experiment: []byte(`{"command":{"type":"cpu"},"target":{"type":"Random"}}`)}, nil)
		mustDeny(t, err, "only allowed in privileged namespaces")
	}
	_, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", API: "Nope", Experiment: exp(obj("team-a", "POD", "x"))}, nil)
	mustDeny(t, err, `unknown api "Nope"`)
}

func TestUnknownFieldsFailClosed(t *testing.T) {
	cases := map[string]struct{ body, want string }{
		"top level": {
			`{"impactDefinition":` + cpuImpact + `,"targetDefinition":{"strategy":{"k8sObjects":[` + obj("team-a", "POD", "x") + `]}},"target":{"type":"Random"}}`,
			"spec.experiment.target is not allowed",
		},
		"label selection": {
			`{"impactDefinition":` + cpuImpact + `,"targetDefinition":{"strategy":{"k8sObjects":[` + obj("team-a", "POD", "x") + `]},"labelSelection":{"allNamespaces":true}}}`,
			"targetDefinition.labelSelection is not allowed",
		},
		"internal objects": {
			`{"impactDefinition":` + cpuImpact + `,"targetDefinition":{"strategy":{"k8sObjects":[` + obj("team-a", "POD", "x") + `],"k8sObjectsInternal":[{"namespace":"team-b"}]}}}`,
			"strategy.k8sObjectsInternal is not allowed",
		},
		"object labels": {
			`{"impactDefinition":` + cpuImpact + `,"targetDefinition":{"strategy":{"k8sObjects":[{"namespace":"team-a","kind":"POD","name":"x","labels":{"a":"b"}}]}}}`,
			"k8sObjects[0].labels is not allowed",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: []byte(c.body)}, nil)
			mustDeny(t, err, c.want)
		})
	}
}

func TestMalformedTargets(t *testing.T) {
	cases := map[string]struct{ objects, want string }{
		"no objects":   {``, "must name at least one object"},
		"pattern name": {obj("team-a", "DEPLOYMENT", ".*"), "no patterns"},
		"no namespace": {`{"kind":"POD","name":"x"}`, "namespace must be a namespace name"},
		"bad kind":     {obj("team-a", "NODE", "worker-1"), `kind "NODE" is not a kind`},
		"other cluster": {`{"clusterId":"prod-us","namespace":"team-a","kind":"POD","name":"x"}`,
			`targets cluster "prod-us"`},
		"number name": {`{"namespace":"team-a","kind":"POD","name":7}`, "k8sObjects[0].name must be a string"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(c.objects)}, &fakeAccess{})
			mustDeny(t, err, c.want)
		})
	}

	_, err := cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: []byte(`[1,2]`)}, nil)
	mustDeny(t, err, "not a JSON object")
	_, err = cfg().Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: []byte(`{"targetDefinition":{"strategy":{"k8sObjects":"x"}}}`)}, nil)
	mustDeny(t, err, "k8sObjects must be a list")
}

func TestLimits(t *testing.T) {
	c := cfg()
	_, err := c.Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(obj("team-a", "POD", "x")), MaxDuration: time.Hour}, nil)
	mustDeny(t, err, "longer than the 15m0s allowed")

	d, err := c.Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(obj("team-a", "POD", "x")), MaxDuration: time.Minute}, nil)
	if err != nil || d.MaxDuration != time.Minute {
		t.Fatalf("a shorter max duration should be kept: %v %+v", err, d)
	}

	body := strings.Replace(string(exp(obj("team-a", "POD", "x"))), `"percentage":50`, `"percentage":100`, 1)
	_, err = c.Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: []byte(body)}, nil)
	mustDeny(t, err, "percentage may be at most 50")

	body = strings.Replace(string(exp(obj("team-a", "POD", "x"))), `"percentage":50`, `"percentage":"all"`, 1)
	_, err = c.Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: []byte(body)}, nil)
	mustDeny(t, err, "percentage must be a whole number")

	c.AllowedImpacts = []string{"latency", "packet_loss"}
	_, err = c.Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(obj("team-a", "POD", "x"))}, nil)
	mustDeny(t, err, `impact "CPU" is not allowed`)
	c.AllowedImpacts = []string{"cpu"}
	if _, err = c.Evaluate(context.Background(), Request{Namespace: "team-a", Experiment: exp(obj("team-a", "POD", "x"))}, nil); err != nil {
		t.Fatalf("allowed impacts are compared case-insensitively: %v", err)
	}
}

func TestPrivilegedNamespaceIsUnrestricted(t *testing.T) {
	c := cfg()
	d, err := c.Evaluate(context.Background(), Request{Namespace: "chaos-platform", API: APIAttacks,
		Experiment: []byte(`{"command":{"type":"shutdown"},"target":{"type":"Random"}}`), MaxDuration: 3 * time.Hour}, nil)
	if err != nil || !d.Privileged || d.MaxDuration != 3*time.Hour {
		t.Fatalf("privileged experiment refused or changed: %v %+v", err, d)
	}

	d, err = c.Evaluate(context.Background(), Request{Namespace: "chaos-platform",
		Experiment: exp(obj("openshift-ingress", "DEPLOYMENT", "router-default") + "," + obj("team-b", "POD", "x"))}, nil)
	if err != nil || strings.Join(d.Namespaces, ",") != "openshift-ingress,team-b" || d.MaxDuration != 15*time.Minute {
		t.Fatalf("privileged kubernetes experiment: %v %+v", err, d)
	}
}

func TestNormalise(t *testing.T) {
	in := []byte(`{"impactDefinition":{"commandType":"CPU","commandArgs":{"length":60,"ratio":0.25}},"targetDefinition":{"strategy":{"k8sObjects":[{"namespace":"team-a","kind":"deployment","name":"checkout"},{"clusterId":"other","namespace":"team-a","kind":"POD","name":"x"}],"percentage":50}}}`)

	out, err := Normalise(in, "prod-eu", []Target{{UID: "u-1", Kind: "DEPLOYMENT"}, {UID: "u-2", Kind: "POD"}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Impact struct {
			Args map[string]json.RawMessage `json:"commandArgs"`
		} `json:"impactDefinition"`
		TD struct {
			S struct {
				Objs []map[string]string `json:"k8sObjects"`
			} `json:"strategy"`
		} `json:"targetDefinition"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	o := got.TD.S.Objs
	if o[0]["clusterId"] != "prod-eu" || o[0]["uid"] != "u-1" || o[0]["kind"] != "DEPLOYMENT" {
		t.Fatalf("first object not filled in: %v", o[0])
	}
	if o[1]["clusterId"] != "other" || o[1]["uid"] != "u-2" {
		t.Fatalf("an explicit cluster ID must be kept: %v", o[1])
	}
	if string(got.Impact.Args["ratio"]) != "0.25" || string(got.Impact.Args["length"]) != "60" {
		t.Fatalf("numbers must pass through unchanged: %s", out)
	}

	if _, err := Normalise(in, "prod-eu", []Target{{UID: "u-1"}}); err == nil {
		t.Fatal("expected an error when resolved targets don't line up with k8sObjects")
	}
}

func TestConfigValidate(t *testing.T) {
	if err := (&Config{}).Validate(); err == nil {
		t.Fatal("a cluster ID is required")
	}
	if err := (&Config{ClusterID: "x", ProtectedNamespaces: []string{"["}}).Validate(); err == nil {
		t.Fatal("a bad glob must be refused")
	}
	if err := cfg().Validate(); err != nil {
		t.Fatal(err)
	}
}
