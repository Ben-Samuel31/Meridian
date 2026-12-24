//go:build e2e

// Package e2e drives a complete, running Meridian stack: the API, its
// databases and a real private-network agent probing a mock upstream API.
// Run it with scripts/e2e.sh, which starts the stack; it is not part of
// `go test ./...`.
package e2e

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

var (
	apiURL        = env("MERIDIAN_E2E_API", "http://localhost:8080")
	mockURL       = env("MERIDIAN_E2E_MOCK", "http://localhost:19090")
	adminEmail    = env("MERIDIAN_E2E_ADMIN_EMAIL", "admin@meridian.local")
	adminPassword = env("MERIDIAN_E2E_ADMIN_PASSWORD", "meridian-demo")
	webhookSecret = env("MERIDIAN_E2E_WEBHOOK_SECRET", "local-webhook-secret")
	// The mock API's address on the agent's private network.
	privateBaseURL = env("MERIDIAN_E2E_TARGET_BASE_URL", "http://203.0.113.10")
	waitLimit      = 3 * time.Minute
)

type client struct {
	t     *testing.T
	token string
}

func (c client) do(method, url string, body any, headers map[string]string) (int, []byte) {
	c.t.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// api calls the Meridian API and decodes the JSON answer into out.
func (c client) api(method, path string, body any, want int, out any) {
	c.t.Helper()
	code, raw := c.do(method, apiURL+path, body, nil)
	if code != want {
		c.t.Fatalf("%s %s: status %d, want %d: %s", method, path, code, want, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
}

// mock switches the mock API: service "" means every service.
func (c client) mock(service, mode string) {
	c.t.Helper()
	path := "/control"
	if service != "" {
		path += "/" + service
	}
	if code, raw := (client{t: c.t}).do("PUT", mockURL+path+"?mode="+mode, nil, nil); code != http.StatusNoContent {
		c.t.Fatalf("mock %s %s: %d %s", service, mode, code, raw)
	}
	c.t.Logf("mock: %s -> %s", map[bool]string{true: "all services", false: service}[service == ""], mode)
}

type target struct {
	ID, Name, service string
}

type run struct {
	ID            string `json:"id"`
	OverallStatus string `json:"overall_status"`
}

type cause struct {
	Kind              string `json:"kind"`
	Title             string `json:"title"`
	Confidence        int    `json:"confidence"`
	Level             string `json:"level"`
	Reason            string `json:"reason"`
	DeploymentVersion string `json:"deployment_version"`
}

type incident struct {
	ID          string  `json:"id"`
	TargetID    string  `json:"target_id"`
	Status      string  `json:"status"`
	FailedLayer int     `json:"failed_layer"`
	Causes      []cause `json:"causes"`
}

func (c client) incidents() []incident {
	var out []incident
	c.api("GET", "/incidents", nil, 200, &out)
	return out
}

func (c client) runs(id string) []run {
	var out []run
	c.api("GET", "/targets/"+id+"/runs", nil, 200, &out)
	return out
}

// waitFor polls until ok returns true, or fails the test after waitLimit.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > waitLimit {
			t.Fatalf("timed out after %s waiting for %s", waitLimit, what)
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("%s (%s)", what, time.Since(start).Round(time.Second))
}

// openIncident returns the open incident of a target, if any.
func (c client) openIncident(targetID string) (incident, bool) {
	for _, i := range c.incidents() {
		if i.TargetID == targetID && i.Status == "open" {
			return i, true
		}
	}
	return incident{}, false
}

func describe(causes []cause) string {
	var parts []string
	for _, c := range causes {
		parts = append(parts, fmt.Sprintf("%s %q %d%% %s", c.Kind, c.Title, c.Confidence, c.Level))
	}
	return strings.Join(parts, "; ")
}

func TestAttributionEndToEnd(t *testing.T) {
	anon := client{t: t}
	var login struct {
		Token string `json:"token"`
	}
	anon.api("POST", "/auth/login", map[string]string{"email": adminEmail, "password": adminPassword}, 200, &login)
	c := client{t: t, token: login.Token}

	// Four targets on the private network, each probed every 30 seconds by
	// the agent, with an L3 status check and an L4 data rule.
	suffix := time.Now().UTC().Format("150405")
	var targets []target
	for _, name := range []string{"checkout", "search", "billing", "profile"} {
		var created struct {
			ID string `json:"id"`
		}
		c.api("POST", "/targets", map[string]string{"name": name + " " + suffix, "base_url": privateBaseURL, "type": "rest"}, 201, &created)
		c.api("PUT", "/targets/"+created.ID+"/config", map[string]any{
			"l1": map[string]any{"timeout_ms": 2000},
			"l2": map[string]any{"auth_type": "none"},
			"l3": map[string]any{"method": "GET", "path": "/svc/" + name, "expected_status": 200},
			"l4": map[string]any{"assertions": []map[string]string{{"field": "status", "rule": "non_empty"}}},
		}, 200, nil)
		c.api("PUT", "/targets/"+created.ID+"/schedule", map[string]int{"interval_seconds": 30}, 200, nil)
		targets = append(targets, target{ID: created.ID, Name: name + " " + suffix, service: name})
	}
	checkout, search := targets[0], targets[1]
	c.mock("", "ok")

	var agent struct {
		ID  string `json:"id"`
		Key string `json:"agent_key"`
	}
	c.api("POST", "/agents", map[string]string{"name": "e2e-agent-" + suffix}, 201, &agent)
	for _, tg := range targets {
		c.api("PUT", "/targets/"+tg.ID+"/agent", map[string]string{"agent_id": agent.ID}, 200, nil)
	}
	start := exec.Command("docker", "compose", "up", "-d", "--no-deps", "agent")
	start.Dir = ".." // the repository root, where COMPOSE_FILE's paths are relative to
	start.Env = append(os.Environ(), "MERIDIAN_AGENT_KEY="+agent.Key)
	if out, err := start.CombinedOutput(); err != nil {
		t.Fatalf("starting the agent: %v\n%s", err, out)
	}

	passed := func(tg target) bool {
		for _, r := range c.runs(tg.ID) {
			if r.OverallStatus == "pass" {
				return true
			}
		}
		return false
	}
	waitFor(t, "every target passing through the agent", func() bool {
		for _, tg := range targets {
			if !passed(tg) {
				return false
			}
		}
		return true
	})

	t.Run("failure with no deployment", func(t *testing.T) {
		c.t = t
		c.mock(search.service, "bad_data")
		var inc incident
		waitFor(t, "an incident on "+search.Name, func() bool { var ok bool; inc, ok = c.openIncident(search.ID); return ok })
		t.Logf("causes: %s", describe(inc.Causes))
		if inc.FailedLayer != 4 || len(inc.Causes) != 1 {
			t.Fatalf("a data failure with nothing else going on has one cause: %+v", inc)
		}
		top := inc.Causes[0]
		if top.Kind != "target" || top.Title != "Data assertions failed" || top.Confidence != 50 || top.Level != "medium" || !strings.Contains(top.Reason, "No deployment of this target in the last 24 hours") {
			t.Fatalf("top cause: %+v", top)
		}
		c.mock(search.service, "ok")
		waitFor(t, search.Name+" recovering", func() bool { _, open := c.openIncident(search.ID); return !open })
	})

	version := "v2.4.0-e2e-" + suffix
	t.Run("deployment then failure", func(t *testing.T) {
		c.t = t
		payload, _ := json.Marshal(map[string]string{"target_id": checkout.ID, "version": version, "deployed_by": "release-pipeline", "delivery_id": "e2e-" + suffix})
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		mac.Write(payload)
		if code, raw := anon.do("POST", apiURL+"/webhooks/deployments", payload, map[string]string{"X-Meridian-Signature": "sha256=" + hex.EncodeToString(mac.Sum(nil))}); code != http.StatusAccepted {
			t.Fatalf("deployment webhook: %d %s", code, raw)
		}
		c.mock(checkout.service, "error") // the release breaks the API
		var inc incident
		waitFor(t, "an incident on "+checkout.Name, func() bool { var ok bool; inc, ok = c.openIncident(checkout.ID); return ok })
		t.Logf("causes: %s", describe(inc.Causes))
		top := inc.Causes[0]
		// 100 when no run slipped in between the webhook and the break; 50
		// if one passing run did (the "passed since" factor halves it).
		if inc.FailedLayer != 3 || top.Kind != "deployment" || top.DeploymentVersion != version || top.Confidence < 50 ||
			!strings.Contains(top.Reason, "Deployment "+version+" by release-pipeline went out") || !strings.Contains(top.Reason, "The target was passing before it.") {
			t.Fatalf("the deployment must be the top cause: %+v", inc.Causes)
		}
		c.mock(checkout.service, "ok")
		waitFor(t, checkout.Name+" recovering", func() bool { _, open := c.openIncident(checkout.ID); return !open })
	})

	t.Run("many targets failing at once", func(t *testing.T) {
		c.t = t
		c.mock("", "error") // a shared outage: every service fails
		// The first target to fail sees no other failure yet; repeat failures
		// re-score the open incident, so every incident converges on the
		// shared outage once the others have failed too.
		var open map[string]incident
		waitFor(t, "every target's incident attributed to a shared outage", func() bool {
			open = map[string]incident{}
			for _, i := range c.incidents() {
				if i.Status == "open" {
					open[i.TargetID] = i
				}
			}
			for _, tg := range targets {
				i, ok := open[tg.ID]
				if !ok || len(i.Causes) == 0 || i.Causes[0].Kind != "widespread" || i.Causes[0].Level != "high" {
					return false
				}
			}
			return true
		})
		for _, tg := range targets {
			t.Logf("%s: %s", tg.Name, describe(open[tg.ID].Causes))
		}
		// 3 other targets of 3 failing: strength 0.9 + 0.1 majority bonus,
		// times the L3 fit 0.75 = 75.
		for _, tg := range targets {
			top := open[tg.ID].Causes[0]
			if top.Confidence != 75 || !strings.Contains(top.Reason, "3 of the 3 other targets checked in the last 15 minutes are failing at the same time") {
				t.Fatalf("%s: %+v", tg.Name, top)
			}
		}
		// checkout's recent deployment is still listed, but ranked below the
		// outage: it passed checks after the release, and the outage is shared.
		var deploy *cause
		for i, cs := range open[checkout.ID].Causes {
			if cs.Kind == "deployment" {
				deploy = &open[checkout.ID].Causes[i]
			}
		}
		if deploy == nil || deploy.DeploymentVersion != version || deploy.Confidence >= 40 || !strings.Contains(deploy.Reason, "Other targets failing at the same time make this deployment a less likely cause.") {
			t.Fatalf("checkout's deployment during the outage: %+v", open[checkout.ID].Causes)
		}
	})

	// Leave the outage running so the dashboard check (scripts/e2e.sh) can
	// see open incidents; record what it should find.
	if path := os.Getenv("MERIDIAN_E2E_FACTS"); path != "" {
		facts, _ := json.Marshal(map[string]string{"deployment_version": version, "checkout": checkout.Name, "search": search.Name})
		if err := os.WriteFile(path, facts, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
