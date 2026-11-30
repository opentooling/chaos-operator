package gremlin

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type seen struct {
	method, path, team, auth, body string
}

func server(t *testing.T, status int, reply string, got *seen) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = seen{r.Method, r.URL.Path, r.URL.Query().Get("teamId"), r.Header.Get("Authorization"), string(b)}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL+"/v1/", "secret-key", "team-1")
}

func TestCreateKubernetesAttack(t *testing.T) {
	var got seen
	c := server(t, http.StatusCreated, "1f2e3d4c-aaaa-bbbb-cccc-1234567890ab", &got)
	id, err := c.Create(context.Background(), APIKubernetes, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if id != "1f2e3d4c-aaaa-bbbb-cccc-1234567890ab" {
		t.Fatalf("id = %q", id)
	}
	if got.method != http.MethodPost || got.path != "/v1/kubernetes/attacks/new" || got.team != "team-1" ||
		got.auth != "Key secret-key" || got.body != `{"a":1}` {
		t.Fatalf("unexpected request %+v", got)
	}
}

func TestCreateReadsJSONIDs(t *testing.T) {
	for reply, want := range map[string]string{
		`"abc-123"`:                "abc-123",
		`{"guid":"g-1"}`:           "g-1",
		`{"attackId":"a-1"}`:       "a-1",
		`{"something":"else"}`:     "",
		`not an id because spaces`: "",
	} {
		var got seen
		c := server(t, http.StatusCreated, reply, &got)
		id, err := c.Create(context.Background(), APIAttacks, []byte(`{}`))
		if want == "" {
			if err == nil {
				t.Fatalf("reply %s: expected an error, got id %q", reply, id)
			}
			continue
		}
		if err != nil || id != want {
			t.Fatalf("reply %s: id %q err %v", reply, id, err)
		}
		if got.path != "/v1/attacks" {
			t.Fatalf("Attacks API posted to %s", got.path)
		}
	}
}

func TestErrors(t *testing.T) {
	var got seen
	c := server(t, http.StatusForbidden, "missing EXPERIMENTS_RUN", &got)
	_, err := c.Create(context.Background(), APIKubernetes, []byte(`{}`))
	if !IsPermanent(err) {
		t.Fatalf("403 should be permanent: %v", err)
	}
	c = server(t, http.StatusTooManyRequests, "slow down", &got)
	_, err = c.Create(context.Background(), APIKubernetes, []byte(`{}`))
	if err == nil || IsPermanent(err) {
		t.Fatalf("429 should be retryable: %v", err)
	}
	if _, err := c.Create(context.Background(), "Nope", nil); err == nil {
		t.Fatal("unknown api must fail")
	}
}

func TestGetAndHalt(t *testing.T) {
	var got seen
	c := server(t, http.StatusOK, `{"stage":"Running","stageLifecycle":"Active","other":1}`, &got)
	a, err := c.Get(context.Background(), APIKubernetes, "g/1")
	if err != nil || a.Stage != "Running" || got.path != "/v1/kubernetes/attacks/g/1" {
		t.Fatalf("get: %+v %v %+v", a, err, got)
	}

	if err := c.Halt(context.Background(), APIKubernetes, "g1", "deleted"); err != nil {
		t.Fatal(err)
	}
	if got.method != http.MethodPost || got.path != "/v1/kubernetes/attacks/g1/halt" || got.body != `{"reason":"deleted"}` {
		t.Fatalf("halt: %+v", got)
	}
	if err := c.Halt(context.Background(), APILegacyAttacks, "g1", "x"); err != nil || got.method != http.MethodDelete || got.path != "/v1/attacks/g1" {
		t.Fatalf("legacy halt: %v %+v", err, got)
	}

	c = server(t, http.StatusNotFound, "gone", &got)
	if err := c.Halt(context.Background(), APIKubernetes, "g1", "x"); err != nil {
		t.Fatalf("halting an unknown attack is not an error: %v", err)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		stage, lifecycle string
		want             Outcome
	}{
		{"Running", "Active", OutcomeRunning},
		{"Pending", "NotStarted", OutcomeRunning},
		{"Successful", "Complete", OutcomeSucceeded},
		{"UserHalted", "Complete", OutcomeHalted},
		{"HaltDistributed", "Complete", OutcomeHalted},
		{"Failed", "Complete", OutcomeFailed},
		{"InitializationFailed", "Error", OutcomeFailed},
		{"Successful", "", OutcomeSucceeded},
		{"UserHalted", "", OutcomeHalted},
		{"TargetNotFound", "", OutcomeFailed},
		{"SomethingNew", "", OutcomeRunning},
	}
	for _, c := range cases {
		if got := Classify(&Attack{Stage: c.stage, StageLifecycle: c.lifecycle}); got != c.want {
			t.Errorf("%s/%s = %v, want %v", c.stage, c.lifecycle, got, c.want)
		}
	}
}
