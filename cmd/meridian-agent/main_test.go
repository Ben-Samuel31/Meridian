package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/meridian-observability/meridian/internal/probe"
)

// The agent decodes the configuration the server serializes from
// probe.Config. Every setting must survive the trip; a silently dropped field
// (as with the old duplicate json tag on assertions) disables a check.
func TestAgentDecodesServerConfig(t *testing.T) {
	var server probe.Config
	server.L1.TimeoutMS = 1500
	server.L2 = probe.AuthConfig{AuthType: "bearer", TokenEnvVar: "API_TOKEN", HeaderName: "X-Auth", ExpectedStatus: 204}
	server.L3 = probe.ContractConfig{Method: "POST", Path: "/v1/items", Query: "{ items }", ExpectedStatus: 201}
	server.L4.Assertions = []probe.Assertion{{Field: "data.id", Rule: "exists"}, {Field: "count", Rule: "greater_than", Value: float64(2)}}
	wire, err := json.Marshal(server)
	if err != nil {
		t.Fatal(err)
	}
	var got probeConfig
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	if got.L1.Timeout != 1500 || got.L2.AuthType != "bearer" || got.L2.TokenEnvVar != "API_TOKEN" || got.L2.HeaderName != "X-Auth" || got.L2.Expected != 204 {
		t.Fatalf("L1/L2 not decoded: %+v %+v", got.L1, got.L2)
	}
	if got.L3.Method != "POST" || got.L3.Path != "/v1/items" || got.L3.Query != "{ items }" || got.L3.Expected != 201 {
		t.Fatalf("L3 not decoded: %+v", got.L3)
	}
	if len(got.L4.Assertions) != 2 {
		t.Fatalf("assertions: %+v", got.L4.Assertions)
	}
	for i, a := range got.L4.Assertions {
		want := server.L4.Assertions[i]
		if a.Field != want.Field || a.Rule != want.Rule || a.Value != want.Value {
			t.Fatalf("assertion %d decoded as %+v, want %+v", i, a, want)
		}
	}
}

// Agent L4 results must match the server engine's for the same input.
func TestDataAssertionsMatchServerRules(t *testing.T) {
	data := map[string]any{"name": "ok", "blank": " ", "count": float64(5), "data": map[string]any{"id": "x1"}}
	cases := []struct {
		a    probe.Assertion
		pass bool
	}{
		{probe.Assertion{Field: "name", Rule: "exists"}, true},
		{probe.Assertion{Field: "missing", Rule: "exists"}, false},
		{probe.Assertion{Field: "data.id", Rule: "exists"}, true},
		{probe.Assertion{Field: "data.nope", Rule: "exists"}, false},
		{probe.Assertion{Field: "name", Rule: "non_empty"}, true},
		{probe.Assertion{Field: "blank", Rule: "non_empty"}, false},
		{probe.Assertion{Field: "name", Rule: "equals", Value: "ok"}, true},
		{probe.Assertion{Field: "name", Rule: "equals", Value: "nope"}, false},
		{probe.Assertion{Field: "count", Rule: "greater_than", Value: float64(2)}, true},
		{probe.Assertion{Field: "count", Rule: "less_than", Value: float64(2)}, false},
		{probe.Assertion{Field: "name", Rule: "no_such_rule"}, false},
	}
	for _, tc := range cases {
		var cfg probeConfig
		cfg.L4.Assertions = []assertion{tc.a}
		got := dataAssertions(cfg, data)
		if (got.Status == "pass") != tc.pass {
			t.Errorf("%s %s: status %s, want pass=%v", tc.a.Field, tc.a.Rule, got.Status, tc.pass)
		}
		v, ok := probe.JSONPath(data, tc.a.Field)
		if server := probe.AssertionOK(v, ok, tc.a); server != tc.pass {
			t.Errorf("%s %s: server engine says %v, test expects %v", tc.a.Field, tc.a.Rule, server, tc.pass)
		}
	}
}

// End to end: a config fetched as JSON from the server, run against an API
// whose data breaks the assertion, must report an L4 failure.
func TestExecuteFailsL4OnBadData(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"degraded"}`))
	}))
	defer api.Close()
	wire := `{"target":{"id":"t1","name":"api","base_url":"` + api.URL + `","type":"rest","schedule_interval_seconds":60},
	          "config":{"l3":{"path":"/health"},"l4":{"assertions":[{"field":"status","rule":"equals","value":"ok"}]}}}`
	var item assignment
	if err := json.Unmarshal([]byte(wire), &item); err != nil {
		t.Fatal(err)
	}
	run := execute(item)
	if run.Status != "fail" || len(run.Results) != 4 || run.Results[3].Status != "fail" {
		t.Fatalf("run = %+v", run)
	}
	if run.Results[3].Error != "assertion failed: status equals" {
		t.Fatalf("L4 error = %q", run.Results[3].Error)
	}
}
