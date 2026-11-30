// Package gremlin is a small client for the parts of the Gremlin API the operator uses:
// create an attack, read its stage, halt it.
package gremlin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultBaseURL is Gremlin's public API.
const DefaultBaseURL = "https://api.gremlin.com/v1"

// API values; they match api/v1alpha1.API.
const (
	APIKubernetes    = "Kubernetes"
	APIAttacks       = "Attacks"
	APILegacyAttacks = "LegacyAttacks"
)

// Client talks to the Gremlin API for one team.
type Client struct {
	BaseURL string
	APIKey  string
	TeamID  string
	HTTP    *http.Client
}

// New returns a client with a sensible HTTP timeout.
func New(baseURL, apiKey, teamID string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		TeamID:  teamID,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

// APIError is a non-2xx answer from Gremlin.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("gremlin API returned %d: %s", e.Status, e.Body)
}

// Permanent reports whether retrying the same request cannot help (a 4xx other than 408/429).
func (e *APIError) Permanent() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != http.StatusRequestTimeout && e.Status != http.StatusTooManyRequests
}

// IsPermanent reports whether err is an APIError retrying cannot fix.
func IsPermanent(err error) bool {
	var a *APIError
	return errors.As(err, &a) && a.Permanent()
}

// IsNotFound reports whether err is a 404 from Gremlin.
func IsNotFound(err error) bool {
	var a *APIError
	return errors.As(err, &a) && a.Status == http.StatusNotFound
}

func paths(api string) (create, get, halt string, haltMethod string, err error) {
	switch api {
	case "", APIKubernetes:
		return "/kubernetes/attacks/new", "/kubernetes/attacks/%s", "/kubernetes/attacks/%s/halt", http.MethodPost, nil
	case APIAttacks:
		return "/attacks", "/attacks/%s", "/attacks/%s", http.MethodDelete, nil
	case APILegacyAttacks:
		return "/attacks/new", "/attacks/%s", "/attacks/%s", http.MethodDelete, nil
	}
	return "", "", "", "", fmt.Errorf("unknown api %q", api)
}

// Create sends an attack and returns its GUID.
func (c *Client) Create(ctx context.Context, api string, body []byte) (string, error) {
	create, _, _, _, err := paths(api)
	if err != nil {
		return "", err
	}
	resp, err := c.do(ctx, http.MethodPost, create, body)
	if err != nil {
		return "", err
	}
	id := attackID(resp)
	if id == "" {
		return "", fmt.Errorf("gremlin accepted the attack but returned no attack ID: %q", truncate(string(resp)))
	}
	return id, nil
}

// Attack is what the operator reads back about an attack.
type Attack struct {
	Stage          string // e.g. Running, Successful, Failed, UserHalted
	StageLifecycle string // e.g. NotStarted, Active, Complete, Error
}

// Get reads an attack's stage.
func (c *Client) Get(ctx context.Context, api, id string) (*Attack, error) {
	_, get, _, _, err := paths(api)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodGet, fmt.Sprintf(get, url.PathEscape(id)), nil)
	if err != nil {
		return nil, err
	}
	var a struct {
		Stage          string `json:"stage"`
		StageLifecycle string `json:"stageLifecycle"`
	}
	if err := json.Unmarshal(resp, &a); err != nil {
		return nil, fmt.Errorf("reading attack %s: %w", id, err)
	}
	return &Attack{Stage: a.Stage, StageLifecycle: a.StageLifecycle}, nil
}

// Halt stops an attack. Halting one that has already finished, or that Gremlin no longer
// knows, is not an error.
func (c *Client) Halt(ctx context.Context, api, id, reason string) error {
	_, _, halt, method, err := paths(api)
	if err != nil {
		return err
	}
	var body []byte
	if method == http.MethodPost {
		body, _ = json.Marshal(map[string]string{"reason": reason})
	}
	_, err = c.do(ctx, method, fmt.Sprintf(halt, url.PathEscape(id)), body)
	if IsNotFound(err) {
		return nil
	}
	return err
}

func (c *Client) do(ctx context.Context, method, p string, body []byte) ([]byte, error) {
	u, err := url.Parse(c.BaseURL + p)
	if err != nil {
		return nil, err
	}
	if c.TeamID != "" {
		q := u.Query()
		q.Set("teamId", c.TeamID)
		u.RawQuery = q.Encode()
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Key "+c.APIKey)
	req.Header.Set("Accept", "application/json, text/plain")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, &APIError{Status: res.StatusCode, Body: truncate(strings.TrimSpace(string(data)))}
	}
	return data, nil
}

// attackID reads the GUID from a create response: a bare string, a JSON string, or an
// object with guid, id, attackId or attackGuid.
func attackID(resp []byte) string {
	s := strings.TrimSpace(string(resp))
	if s == "" {
		return ""
	}
	var str string
	if json.Unmarshal(resp, &str) == nil {
		return strings.TrimSpace(str)
	}
	var obj map[string]any
	if json.Unmarshal(resp, &obj) == nil {
		for _, k := range []string{"guid", "attackId", "attackGuid", "id"} {
			if v, ok := obj[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	if strings.ContainsAny(s, " \n\t{}[]\"") {
		return ""
	}
	return s
}

func truncate(s string) string {
	if len(s) > 500 {
		return s[:500] + "…"
	}
	return s
}

// Outcome is what an attack's stage means for the experiment.
type Outcome int

const (
	OutcomeRunning Outcome = iota
	OutcomeSucceeded
	OutcomeFailed
	OutcomeHalted
)

// Classify maps Gremlin's stage to an outcome. Stages it does not recognise count as still
// running, so the operator keeps watching (and maxDuration still applies).
func Classify(a *Attack) Outcome {
	stage := strings.ToLower(a.Stage)
	switch strings.ToLower(a.StageLifecycle) {
	case "complete":
		switch {
		case stage == "successful" || stage == "succeeded":
			return OutcomeSucceeded
		case strings.Contains(stage, "halt"):
			return OutcomeHalted
		case stage == "":
			return OutcomeSucceeded
		default:
			return OutcomeFailed
		}
	case "error":
		return OutcomeFailed
	}
	switch {
	case stage == "successful" || stage == "succeeded":
		return OutcomeSucceeded
	case stage == "userhalted" || stage == "halted":
		return OutcomeHalted
	case strings.Contains(stage, "fail") || strings.Contains(stage, "notfound") ||
		stage == "clientaborted" || stage == "lostcommunication":
		return OutcomeFailed
	}
	return OutcomeRunning
}
