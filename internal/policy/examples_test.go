package policy_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/opentooling/chaos-operator/internal/policy"
)

type allowStage struct{}

func (allowStage) CanTarget(_ context.Context, ns string) (bool, error) {
	return ns == "team-a-stage", nil
}

// Every example in examples/ is admitted by a policy like the chart's CI values.
func TestExamplesAreAdmitted(t *testing.T) {
	files, _ := filepath.Glob("../../examples/*")
	if len(files) == 0 {
		t.Fatal("no examples found")
	}
	cfg := &policy.Config{
		ClusterID:            "ci-cluster",
		PrivilegedNamespaces: []string{"chaos-platform"},
		ProtectedNamespaces:  []string{"openshift-*", "kube-*", "default", "gremlin"},
		MaxDuration:          30 * time.Minute,
		MaxPercentage:        100,
		AllowedImpacts:       []string{"CPU", "Latency"},
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var obj struct {
				Metadata struct{ Namespace string } `json:"metadata"`
				Spec     struct {
					API         string          `json:"api"`
					MaxDuration string          `json:"maxDuration"`
					Experiment  json.RawMessage `json:"experiment"`
				} `json:"spec"`
			}
			if err := yaml.Unmarshal(data, &obj); err != nil {
				t.Fatal(err)
			}
			d, _ := time.ParseDuration(obj.Spec.MaxDuration)
			dec, err := cfg.Evaluate(context.Background(), policy.Request{
				Namespace: obj.Metadata.Namespace, API: obj.Spec.API, Experiment: obj.Spec.Experiment, MaxDuration: d,
			}, allowStage{})
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			t.Logf("privileged=%v namespaces=%v", dec.Privileged, dec.Namespaces)
		})
	}
}
