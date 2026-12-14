package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// fakeBaselines is an in-memory BaselineStore.
type fakeBaselines struct {
	shapes  map[uuid.UUID]map[string]string
	loadErr error
}

func (f *fakeBaselines) Baseline(_ context.Context, id uuid.UUID) (map[string]string, bool, error) {
	if f.loadErr != nil {
		return nil, false, f.loadErr
	}
	shape, ok := f.shapes[id]
	return shape, ok, nil
}

func (f *fakeBaselines) SaveBaseline(_ context.Context, id uuid.UUID, shape map[string]string) error {
	if f.shapes == nil {
		f.shapes = map[uuid.UUID]map[string]string{}
	}
	f.shapes[id] = shape
	return nil
}

// testEngine returns an engine that may reach the local httptest server. The
// production engine (NewEngine) always validates with netguard.
func testEngine(baselines BaselineStore, env map[string]string) *Engine {
	e := NewEngine(http.DefaultClient, baselines)
	e.validate = func(*url.URL) error { return nil }
	e.lookupEnv = func(k string) string { return env[k] }
	return e
}

func TestMatchesShape(t *testing.T) {
	data := map[string]any{"user": map[string]any{"id": "u_1", "active": true}, "count": float64(3)}
	if !MatchesShape(data, map[string]any{"user": map[string]any{"id": "string", "active": "boolean"}, "count": "number"}) {
		t.Fatal("expected matching shape")
	}
	if MatchesShape(data, map[string]any{"missing": "string"}) {
		t.Fatal("missing field must fail")
	}
	if MatchesShape(data, map[string]any{"count": "string"}) {
		t.Fatal("wrong type must fail")
	}
}

func TestAssertions(t *testing.T) {
	data := map[string]any{"user": map[string]any{"id": "u_1", "score": float64(9)}}
	for _, tc := range []struct {
		a    Assertion
		want bool
	}{
		{Assertion{"user.id", "non_empty", nil}, true}, {Assertion{"user.none", "exists", nil}, false},
		{Assertion{"user.id", "equals", "u_1"}, true}, {Assertion{"user.score", "greater_than", 5}, true},
		{Assertion{"user.score", "less_than", 5}, false}, {Assertion{"user.id", "unknown_rule", nil}, false},
	} {
		v, ok := JSONPath(data, tc.a.Field)
		if got := AssertionOK(v, ok, tc.a); got != tc.want {
			t.Fatalf("%+v: got %v", tc.a, got)
		}
	}
}

func TestDiffShapes(t *testing.T) {
	got := DiffShapes(map[string]string{"a": "string", "b": "number"}, map[string]string{"a": "number", "c": "boolean"})
	want := []BaselineChange{{Path: "a", Change: "type_changed", Before: "string", After: "number"}, {Path: "b", Change: "removed", Before: "number"}, {Path: "c", Change: "added", After: "boolean"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("change %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRedactionHidesCredentials(t *testing.T) {
	preview := safeResponsePreview([]byte(`{"user":{"name":"a","api_key":"k"},"items":[{"Token":"t"}]}`)).(map[string]any)
	user := preview["user"].(map[string]any)
	item := preview["items"].([]any)[0].(map[string]any)
	if user["api_key"] != "[redacted]" || item["Token"] != "[redacted]" || user["name"] != "a" {
		t.Fatalf("unexpected preview %+v", preview)
	}
	if safeResponsePreview([]byte("<html>")) != "[non-JSON response preview omitted]" {
		t.Fatal("non-JSON bodies must not be previewed")
	}
}

func TestRunAllLayersPassAndCaptureBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","count":3}`))
	}))
	defer srv.Close()
	baselines := &fakeBaselines{}
	e := testEngine(baselines, map[string]string{"API_TOKEN": "s3cret"})
	target := Target{ID: uuid.New(), BaseURL: srv.URL, Type: "rest"}
	var cfg Config
	cfg.L2 = AuthConfig{AuthType: "bearer", TokenEnvVar: "API_TOKEN"}
	cfg.L3 = ContractConfig{Path: "/health", ExpectedShape: map[string]any{"status": "string"}}
	cfg.L4.Assertions = []Assertion{{Field: "count", Rule: "greater_than", Value: 1}}

	results, failed := e.Run(context.Background(), target, cfg)
	if failed || len(results) != 4 {
		t.Fatalf("failed=%v results=%+v", failed, results)
	}
	for i, r := range results {
		if r.Layer != i+1 || r.Status != StatusPass {
			t.Fatalf("layer %d = %+v", i+1, r)
		}
	}
	if d := results[2].Diagnostics; d == nil || !d.BaselineCaptured {
		t.Fatalf("first run should capture a baseline, got %+v", d)
	}
	if baselines.shapes[target.ID]["count"] != "number" {
		t.Fatalf("baseline not stored: %+v", baselines.shapes)
	}

	// A second run compares with the stored baseline instead of replacing it.
	baselines.shapes[target.ID] = map[string]string{"status": "string", "count": "string"}
	results, _ = e.Run(context.Background(), target, cfg)
	if d := results[2].Diagnostics; d == nil || len(d.BaselineChanges) != 1 || d.BaselineChanges[0].Change != "type_changed" {
		t.Fatalf("expected a baseline change, got %+v", results[2].Diagnostics)
	}
}

func TestRunStopsAtFirstFailingLayer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom","password":"hunter2"}`))
	}))
	defer srv.Close()
	e := testEngine(&fakeBaselines{}, nil)
	results, failed := e.Run(context.Background(), Target{ID: uuid.New(), BaseURL: srv.URL, Type: "rest"}, Config{})
	if !failed {
		t.Fatal("expected failure")
	}
	if results[2].Status != StatusFail || results[3].Status != StatusSkip {
		t.Fatalf("unexpected results %+v", results)
	}
	if !strings.Contains(results[2].ErrorMessage, "expected status 200, got 500") {
		t.Fatalf("error = %q", results[2].ErrorMessage)
	}
	if preview := results[2].Diagnostics.ResponsePreview.(map[string]any); preview["password"] != "[redacted]" {
		t.Fatalf("preview leaked a secret: %+v", preview)
	}
}

func TestRunMissingTokenFailsL2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	var cfg Config
	cfg.L2 = AuthConfig{AuthType: "bearer", TokenEnvVar: "UNSET"}
	results, failed := testEngine(&fakeBaselines{}, nil).Run(context.Background(), Target{BaseURL: srv.URL}, cfg)
	if !failed || results[1].Status != StatusFail || results[2].Status != StatusSkip || results[3].Status != StatusSkip {
		t.Fatalf("unexpected results %+v", results)
	}
}

func TestRunGraphQLErrorsFailContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("GraphQL probes must POST, got %s", r.Method)
		}
		_, _ = w.Write([]byte(`{"errors":[{"message":"nope"}]}`))
	}))
	defer srv.Close()
	var cfg Config
	cfg.L3.Query = "{ viewer { id } }"
	results, failed := testEngine(&fakeBaselines{}, nil).Run(context.Background(), Target{BaseURL: srv.URL, Type: "graphql"}, cfg)
	if !failed || results[2].ErrorMessage != "GraphQL response contains errors" {
		t.Fatalf("unexpected results %+v", results)
	}
}

func TestBaselineErrorsDoNotFailTheRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer srv.Close()
	results, failed := testEngine(&fakeBaselines{loadErr: errors.New("db down")}, nil).Run(context.Background(), Target{BaseURL: srv.URL}, Config{})
	if failed || results[2].Diagnostics != nil {
		t.Fatalf("a baseline store error must not change the result: %+v", results)
	}
}

func TestProductionEngineBlocksPrivateAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	results, failed := NewEngine(http.DefaultClient, &fakeBaselines{}).Run(context.Background(), Target{BaseURL: srv.URL}, Config{})
	if !failed || !strings.Contains(results[0].ErrorMessage, "blocked by outbound security policy") {
		t.Fatalf("loopback target must be blocked at L1: %+v", results[0])
	}
}

func TestRunConnectivityFailureSkipsLaterLayers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens here now
	var cfg Config
	cfg.L1.TimeoutMS = 500
	e := testEngine(&fakeBaselines{}, nil)
	results, failed := e.Run(context.Background(), Target{ID: uuid.New(), BaseURL: "http://" + addr, Type: "rest"}, cfg)
	if !failed || len(results) != 4 {
		t.Fatalf("expected a failed run with four results: %+v", results)
	}
	if results[0].Status != StatusFail || !strings.Contains(results[0].ErrorMessage, "connectivity failed") {
		t.Fatalf("layer 1: %+v", results[0])
	}
	for _, r := range results[1:] {
		if r.Status != StatusSkip {
			t.Fatalf("layers after a failure are skipped: %+v", results)
		}
	}
}
