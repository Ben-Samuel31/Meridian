package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/config"
	"github.com/meridian-observability/meridian/internal/incident"
	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/scheduler"
	mongostore "github.com/meridian-observability/meridian/internal/store/mongo"
	"github.com/meridian-observability/meridian/internal/store/postgres"
	"github.com/meridian-observability/meridian/internal/testdb"
)

// This file drives the real HTTP API against real PostgreSQL and MongoDB
// (see internal/testdb), with every production service wired as in
// cmd/meridian. Two things are swapped, both only here:
//
//   - The probe Runner is scripted. The engine's layer 1 opens a TCP
//     connection itself, which would reach the internet; the engine has its
//     own unit tests.
//   - Outbound HTTP for workflows and alert webhooks uses a client whose
//     dialer sends every connection to a local test server. Targets and
//     webhooks use a public IP literal, so netguard.ValidateURL still runs and
//     passes, and internal addresses are still rejected (asserted below).

const publicIP = "93.184.215.14"

// scriptedRunner returns the queued layer results, or four passes.
type scriptedRunner struct {
	mu   sync.Mutex
	next [][]probe.LayerResult
}

func (r *scriptedRunner) failNext(layer int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	var results []probe.LayerResult
	for i := 1; i <= 4; i++ {
		status := probe.StatusPass
		switch {
		case i == layer:
			status = probe.StatusFail
		case i > layer:
			status = probe.StatusSkip
		}
		results = append(results, probe.LayerResult{Layer: i, Status: status, LatencyMS: 7, CheckedAt: now})
	}
	r.next = append(r.next, results)
}

func (r *scriptedRunner) Run(context.Context, probe.Target, probe.Config) ([]probe.LayerResult, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.next) > 0 {
		results := r.next[0]
		r.next = r.next[1:]
		return results, true
	}
	now := time.Now().UTC()
	var results []probe.LayerResult
	for i := 1; i <= 4; i++ {
		results = append(results, probe.LayerResult{Layer: i, Status: probe.StatusPass, LatencyMS: 5, CheckedAt: now})
	}
	return results, false
}

// routedClient sends plain-HTTP connections to plain and TLS connections to
// secure, whatever address was requested.
func routedClient(plain, secure *httptest.Server) *http.Client {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		target := plain.Listener.Addr().String()
		if strings.HasSuffix(addr, ":443") {
			target = secure.Listener.Addr().String()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext:     dial,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test server certificate
	}}
}

type apiClient struct {
	t   *testing.T
	srv http.Handler
}

// call sends a request and fails the test unless the response has status
// want. body may be nil, a string (sent as is) or a value (sent as JSON).
func (a apiClient) call(method, path, bearer string, body any, want int, headers ...string) any {
	a.t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			a.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	a.srv.ServeHTTP(rec, req)
	var out any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != want {
		a.t.Fatalf("%s %s: status %d, want %d; body %s", method, path, rec.Code, want, rec.Body.String())
	}
	return out
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func list(v any) []any         { l, _ := v.([]any); return l }
func str(v any) string         { s, _ := v.(string); return s }

func TestAPIIntegration(t *testing.T) {
	pgURL := testdb.Postgres(t)
	mongoURL, mongoDB := testdb.Mongo(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gin.SetMode(gin.TestMode)

	db, err := postgres.Open(ctx, pgURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const adminEmail, adminPassword = "admin@meridian.local", "meridian-demo-password"
	if err := db.SeedAdmin(ctx, adminEmail, adminPassword); err != nil {
		t.Fatal(err)
	}
	// A rule stored before webhook encryption existed is encrypted at startup.
	legacyTarget, err := db.CreateTarget(ctx, "Legacy", "https://"+publicIP, "rest")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateAlertRule(ctx, legacyTarget.ID, "legacy", 5, "https://"+publicIP+"/legacy", "", true); err != nil {
		t.Fatal(err)
	}
	mongo, err := mongostore.Connect(mongoURL, mongoDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mongo.Drop(context.Background()); _ = mongo.Close(context.Background()) })

	var hooksMu sync.Mutex
	var hooks []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "abc123"})
		case "/orders/abc123":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	hookServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hooksMu.Lock()
		hooks = append(hooks, r.URL.Path)
		hooksMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hookServer.Close()
	client := routedClient(upstream, hookServer)

	cfg := config.Config{
		JWTSecret: "integration-jwt-secret", WebhookSecret: "integration-webhook-secret",
		AlertWebhookEncryptionKey: "integration-webhook-key", MFAEncryptionKey: "integration-mfa-key",
		SessionHours: 12, RetentionDays: 90, DashboardURL: "http://meridian.localhost:5173",
		CORSOrigins: config.DefaultCORSOrigins,
	}
	webhooks := alert.NewWebhookCipher(cfg.AlertWebhookEncryptionKey)
	mailer := alert.NewMailer(alert.SMTPConfig{})
	alerts := alert.NewDispatcher(db, client, webhooks, mailer)
	if err := alerts.EncryptPlaintextWebhooks(ctx); err != nil {
		t.Fatal(err)
	}
	if plain, err := db.PlaintextWebhookRules(ctx); err != nil || len(plain) != 0 {
		t.Fatalf("plaintext webhooks after startup: %v %v", plain, err)
	}
	runner := &scriptedRunner{}
	probes := probe.NewService(runner, db, mongo, incident.NewService(db, alerts))
	sched := scheduler.New(ctx, func(ctx context.Context, id uuid.UUID) { _, _ = probes.Execute(ctx, id, "scheduler") })
	if err := sched.Start(db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sched.Stop)

	srv := New(Deps{
		Config: cfg, Store: db, Configs: mongo, Scheduler: sched, Probes: probes,
		Auth:   auth.NewService(db, auth.NewSigner(cfg.JWTSecret), cfg.MFAEncryptionKey, cfg.SessionHours),
		OIDC:   auth.NewOIDC(auth.OIDCConfig{}, client),
		Alerts: alerts, Webhooks: webhooks, Mailer: mailer, Client: client,
	})
	api := apiClient{t: t, srv: srv.Handler()}

	// Health.
	api.call("GET", "/healthz", "", nil, 200)
	api.call("GET", "/readyz", "", nil, 200)
	api.call("GET", "/metrics", "", nil, 200)

	// Login and MFA.
	api.call("GET", "/targets", "", nil, 401)
	api.call("POST", "/auth/login", "", "x", 400)
	api.call("POST", "/auth/login", "", map[string]string{"email": adminEmail, "password": "wrong"}, 401)
	login := obj(api.call("POST", "/auth/login", "", map[string]string{"email": adminEmail, "password": adminPassword}, 200))
	admin := str(login["token"])
	adminID := str(obj(login["user"])["id"])
	if me := obj(api.call("GET", "/auth/me", admin, nil, 200)); me["role"] != "admin" || me["id"] != adminID {
		t.Fatalf("me: %v", me)
	}
	api.call("GET", "/auth/oidc/config", "", nil, 200)
	api.call("GET", "/auth/oidc/login", "", nil, 404)
	api.call("POST", "/auth/password-reset/request", "", map[string]string{"email": adminEmail}, 503)
	api.call("POST", "/auth/password-reset/confirm", "", map[string]string{"token": "meridian_reset_unknown", "password": "long-enough-password"}, 400)

	setup := obj(api.call("POST", "/auth/mfa/setup", admin, nil, 200))
	secret := str(setup["secret"])
	api.call("POST", "/auth/mfa/confirm", admin, map[string]string{"code": "000000"}, 400)
	code, _ := auth.TOTPCode(secret, time.Now())
	confirmed := obj(api.call("POST", "/auth/mfa/confirm", admin, map[string]string{"code": code}, 200))
	recovery := str(list(confirmed["recovery_codes"])[0])
	if obj(api.call("GET", "/auth/mfa/status", admin, nil, 200))["enabled"] != true {
		t.Fatal("MFA should be enabled")
	}
	challenge := str(obj(api.call("POST", "/auth/login", "", map[string]string{"email": adminEmail, "password": adminPassword}, 200))["challenge"])
	api.call("GET", "/auth/me", challenge, nil, 401) // a challenge is not a session
	api.call("POST", "/auth/mfa/verify", "", map[string]string{"challenge": challenge, "code": "000000"}, 401)
	api.call("POST", "/auth/mfa/verify", "", map[string]string{"challenge": challenge, "code": strings.ToLower(recovery)}, 200)
	api.call("POST", "/auth/mfa/verify", "", map[string]string{"challenge": challenge, "code": recovery}, 401) // used once
	code, _ = auth.TOTPCode(secret, time.Now())
	mfaSession := str(obj(api.call("POST", "/auth/mfa/verify", "", map[string]string{"challenge": challenge, "code": code}, 200))["token"])
	api.call("GET", "/auth/me", mfaSession, nil, 200)
	api.call("POST", "/auth/mfa/disable", admin, map[string]string{"code": "000000"}, 401)
	api.call("POST", "/auth/mfa/disable", admin, map[string]string{"code": code}, 200)
	if sessions := list(api.call("GET", "/auth/sessions", admin, nil, 200)); len(sessions) != 3 {
		t.Fatalf("sessions: %v", sessions)
	}

	// Users and session revocation.
	api.call("POST", "/users", admin, map[string]string{"email": "x@y.z", "password": "short", "role": "admin"}, 400)
	opUser := obj(api.call("POST", "/users", admin, map[string]string{"email": "op@meridian.local", "password": "operator-password", "role": "operator"}, 201))
	api.call("POST", "/users", admin, map[string]string{"email": "op@meridian.local", "password": "operator-password", "role": "operator"}, 409)
	if users := list(api.call("GET", "/users", admin, nil, 200)); len(users) != 2 {
		t.Fatalf("users: %v", users)
	}
	api.call("DELETE", "/users/"+adminID, admin, nil, 400)
	api.call("DELETE", "/users/not-a-uuid", admin, nil, 400)
	operator := str(obj(api.call("POST", "/auth/login", "", map[string]string{"email": "op@meridian.local", "password": "operator-password"}, 200))["token"])
	api.call("GET", "/users", operator, nil, 403)
	api.call("POST", "/users/"+str(opUser["id"])+"/sessions/revoke", admin, nil, 200)
	api.call("GET", "/targets", operator, nil, 401)
	operator = str(obj(api.call("POST", "/auth/login", "", map[string]string{"email": "op@meridian.local", "password": "operator-password"}, 200))["token"])

	// Targets, configuration and schedules.
	api.call("POST", "/targets", admin, map[string]string{"name": "", "base_url": "x", "type": "rest"}, 400)
	api.call("POST", "/targets", admin, map[string]string{"name": "local", "base_url": "http://127.0.0.1:8080", "type": "rest"}, 400)
	api.call("POST", "/targets", admin, map[string]string{"name": "metadata", "base_url": "http://169.254.169.254", "type": "rest"}, 400)
	target := obj(api.call("POST", "/targets", admin, map[string]string{"name": "Shop", "base_url": "http://" + publicIP, "type": "rest"}, 201))
	tid := str(target["id"])
	api.call("POST", "/targets", admin, map[string]string{"name": " shop ", "base_url": "http://" + publicIP, "type": "rest"}, 409)
	other := str(obj(api.call("POST", "/targets", admin, map[string]string{"name": "Graph", "base_url": "https://" + publicIP, "type": "graphql"}, 201))["id"])
	if targets := list(api.call("GET", "/targets", operator, nil, 200)); len(targets) != 3 {
		t.Fatalf("targets: %v", targets)
	}
	api.call("POST", "/targets", operator, map[string]string{"name": "nope", "base_url": "http://" + publicIP, "type": "rest"}, 403)
	api.call("GET", "/targets/"+uuid.NewString(), admin, nil, 404)
	api.call("POST", "/targets/"+tid+"/probe", admin, nil, 400) // no configuration yet
	api.call("PUT", "/targets/"+tid+"/config", admin, "{", 400)
	probeConfig := map[string]any{"l1": map[string]any{}, "l2": map[string]any{"auth_type": "none"}, "l3": map[string]any{"method": "GET", "path": "/"}, "l4": map[string]any{}}
	api.call("PUT", "/targets/"+tid+"/config", admin, probeConfig, 200)
	api.call("PUT", "/targets/"+other+"/config", admin, probeConfig, 200)
	api.call("PUT", "/targets/"+uuid.NewString()+"/config", admin, probeConfig, 404)
	if got := obj(api.call("GET", "/targets/"+tid, admin, nil, 200)); obj(got["config"])["l1"] == nil {
		t.Fatalf("target with config: %v", got)
	}
	api.call("PUT", "/targets/"+tid+"/schedule", admin, map[string]int{"interval_seconds": 5}, 400)
	api.call("PUT", "/targets/"+tid+"/schedule", admin, map[string]int{"interval_seconds": 3600}, 200)
	if scheduled, _ := sched.Stats(); scheduled != 1 {
		t.Fatalf("scheduled targets: %d", scheduled)
	}
	api.call("POST", "/targets/"+tid+"/pause", admin, nil, 200)
	api.call("POST", "/targets/"+uuid.NewString()+"/pause", admin, nil, 404)

	// CentralWatch targets: agent-run only, through both real databases.
	cwNames := map[string]any{"service": "Shop", "scenario": "Checkout works", "environment": "Production"}
	cw := obj(api.call("POST", "/targets", admin, map[string]any{"name": "Checkout", "type": "centralwatch", "centralwatch": cwNames}, 201))
	cwID := str(cw["id"])
	if got := obj(api.call("GET", "/targets/"+cwID, admin, nil, 200)); obj(obj(got["config"])["centralwatch"])["scenario"] != "Checkout works" {
		t.Fatalf("centralwatch config: %v", got)
	}
	api.call("PUT", "/targets/"+cwID+"/schedule", admin, map[string]int{"interval_seconds": 3600}, 200)
	api.call("POST", "/targets/"+cwID+"/probe", admin, nil, 409)
	api.call("POST", "/targets/"+cwID+"/gate", admin, nil, 409)
	api.call("PUT", "/targets/"+cwID+"/agent", admin, map[string]string{"agent_id": ""}, 200)
	if scheduled, _ := sched.Stats(); scheduled != 0 {
		t.Fatalf("scheduled after centralwatch changes: %d", scheduled)
	}
	api.call("DELETE", "/targets/"+cwID, admin, nil, 204)

	// Signed deployment webhook.
	deploy := func(body []byte, secret string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	dep, _ := json.Marshal(map[string]string{"target_id": tid, "version": "v42", "deployed_by": "ci", "delivery_id": "d-1"})
	api.call("POST", "/webhooks/deployments", "", string(dep), 401, "X-Meridian-Signature", "sha256=00")
	api.call("POST", "/webhooks/deployments", "", string(dep), 401, "X-Meridian-Signature", deploy(dep, "wrong-secret"))
	api.call("POST", "/webhooks/deployments", "", string(dep), 202, "X-Meridian-Signature", deploy(dep, cfg.WebhookSecret))
	api.call("POST", "/webhooks/deployments", "", string(dep), 202, "X-Meridian-Signature", deploy(dep, cfg.WebhookSecret)) // redelivery

	// Alert rules.
	api.call("POST", "/alert-rules", admin, map[string]any{"name": "x", "target_id": tid, "webhook_url": "http://" + publicIP + "/x", "min_failure_count": 1}, 400)
	api.call("POST", "/alert-rules", admin, map[string]any{"name": "x", "target_id": tid, "webhook_url": "https://10.0.0.1/x", "min_failure_count": 1}, 400)
	rule := str(obj(api.call("POST", "/alert-rules", admin, map[string]any{"name": "Ops", "target_id": tid, "webhook_url": "https://" + publicIP + "/hooks/ops", "min_failure_count": 1, "email_to": "ops@example.com"}, 201))["id"])
	for _, r := range list(api.call("GET", "/alert-rules", operator, nil, 200)) {
		if strings.Contains(fmt.Sprint(r), "/hooks/ops") || strings.Contains(fmt.Sprint(r), "/legacy") {
			t.Fatalf("alert rules must not expose webhook URLs: %v", r)
		}
	}
	api.call("POST", "/alert-rules/"+uuid.NewString()+"/test", admin, nil, 404)

	// Probes, the release gate, incidents and alert delivery.
	runner.failNext(3)
	failed := obj(api.call("POST", "/targets/"+tid+"/probe", operator, nil, 201))
	if failed["overall_status"] != "fail" || failed["incident_id"] == nil {
		t.Fatalf("failed probe: %v", failed)
	}
	incidentID := str(failed["incident_id"])
	waitFor(t, "incident alert webhook", func() bool {
		hooksMu.Lock()
		defer hooksMu.Unlock()
		return len(hooks) == 1 && hooks[0] == "/hooks/ops"
	})
	runner.failNext(3)
	api.call("POST", "/targets/"+tid+"/gate", admin, nil, 409)
	passed := obj(api.call("POST", "/targets/"+tid+"/gate", admin, nil, 200))
	if passed["overall_status"] != "pass" {
		t.Fatalf("passing gate: %v", passed)
	}
	runs := list(api.call("GET", "/targets/"+tid+"/runs", admin, nil, 200))
	if len(runs) != 3 {
		t.Fatalf("runs: %v", runs)
	}
	run := obj(api.call("GET", "/runs/"+str(failed["id"]), admin, nil, 200))
	if len(list(run["results"])) != 4 {
		t.Fatalf("run: %v", run)
	}
	api.call("GET", "/runs/"+uuid.NewString(), admin, nil, 404)
	incidents := list(api.call("GET", "/incidents", admin, nil, 200))
	if len(incidents) != 1 || obj(incidents[0])["nearest_deploy_id"] == nil {
		t.Fatalf("incident should be correlated with the deployment: %v", incidents)
	}
	// The deployment went out moments before the first-ever run failed at L3:
	// recency 1.0 x contract fit 1.0 x no earlier run 0.7 = 70, high.
	causes := list(obj(incidents[0])["causes"])
	top := obj(causes[0])
	if len(causes) != 2 || top["kind"] != "deployment" || top["deployment_version"] != "v42" || top["confidence"] != float64(70) || top["level"] != "high" ||
		!strings.Contains(str(top["reason"]), "Deployment v42 by ci went out less than a minute before this contract (L3) failure") || obj(causes[1])["kind"] != "target" {
		t.Fatalf("ranked causes: %v", causes)
	}
	if !strings.HasPrefix(str(failed["verdict"]), "contract failure. Most likely cause: Deployment v42 (high confidence, 70%).") {
		t.Fatalf("run verdict: %v", failed["verdict"])
	}

	// Scoped API tokens.
	api.call("POST", "/api-tokens", admin, map[string]any{"name": "ci", "scopes": []string{"admin"}}, 400)
	api.call("POST", "/api-tokens", admin, map[string]any{"name": "ci", "scopes": []string{"gates:run"}, "expires_at": "2000-01-01T00:00:00Z"}, 400)
	tok := obj(api.call("POST", "/api-tokens", admin, map[string]any{"name": "ci", "scopes": []string{"gates:run"}, "target_id": tid}, 201))
	token := str(tok["token"])
	api.call("GET", "/api-tokens", admin, nil, 200)
	api.call("GET", "/targets", token, nil, 403)
	api.call("POST", "/targets/"+tid+"/probe", token, nil, 403)
	api.call("POST", "/targets/"+other+"/gate", token, nil, 403)
	api.call("POST", "/targets/"+tid+"/gate", token, nil, 200)
	api.call("POST", "/api-tokens/"+str(tok["id"])+"/revoke", admin, nil, 200)
	api.call("POST", "/api-tokens/"+str(tok["id"])+"/revoke", admin, nil, 404)
	api.call("POST", "/targets/"+tid+"/gate", token, nil, 401)

	// Private-network agents.
	api.call("POST", "/agents", admin, map[string]any{}, 400)
	agent := obj(api.call("POST", "/agents", admin, map[string]string{"name": "edge"}, 201))
	api.call("POST", "/agents", admin, map[string]string{"name": "edge"}, 409)
	key := str(agent["agent_key"])
	api.call("POST", "/agent/v1/heartbeat", "", nil, 401, "X-Meridian-Agent-Key", "nope")
	api.call("POST", "/agent/v1/heartbeat", "", nil, 401, "X-Meridian-Agent-Key", "meridian_agent_unknown")
	api.call("POST", "/agent/v1/heartbeat", "", nil, 200, "X-Meridian-Agent-Key", key)

	// Scenario results from a CentralWatch agent: pass, deploy, fail, resend.
	cwID = str(obj(api.call("POST", "/targets", admin, map[string]any{"name": "Checkout", "type": "centralwatch", "centralwatch": cwNames}, 201))["id"])
	api.call("PUT", "/targets/"+cwID+"/agent", admin, map[string]string{"agent_id": str(agent["id"])}, 200)
	scenarioRun := func(outcome string) map[string]any {
		now := time.Now().UTC()
		run := map[string]any{"run_id": uuid.NewString(), "target_id": cwID, "started_at": now.Add(-50 * time.Millisecond), "finished_at": now, "outcome": outcome}
		if outcome == "error" {
			run["error_reason"] = "secret is missing"
			return run
		}
		run["steps"] = []any{
			map[string]any{"name": "Log in", "setup": true, "status": "pass", "duration_ms": 20, "http_status": 200, "transport_failed": false, "checks": []any{map[string]any{"kind": "status", "passed": true}}},
			map[string]any{"name": "Create order", "status": outcome, "duration_ms": 30, "http_status": 500, "transport_failed": false, "checks": []any{map[string]any{"kind": "status", "passed": outcome == "pass", "message": "expected 201"}}},
		}
		return run
	}
	report := func(run map[string]any, want int) string {
		t.Helper()
		return str(obj(api.call("POST", "/agent/v1/scenario-runs", "", run, want, "X-Meridian-Agent-Key", key))["id"])
	}
	cwIncident := func() map[string]any {
		t.Helper()
		var found []any
		for _, i := range list(api.call("GET", "/incidents", admin, nil, 200)) {
			if obj(i)["target_id"] == cwID {
				found = append(found, i)
			}
		}
		if len(found) != 1 {
			t.Fatalf("want one incident for the scenario: %v", found)
		}
		return obj(found[0])
	}
	scenarioPass := scenarioRun("pass")
	report(scenarioPass, 201)
	cwDeploy, _ := json.Marshal(map[string]string{"target_id": cwID, "version": "v7", "deployed_by": "ci", "delivery_id": "d-cw"})
	api.call("POST", "/webhooks/deployments", "", string(cwDeploy), 202, "X-Meridian-Signature", deploy(cwDeploy, cfg.WebhookSecret))
	time.Sleep(100 * time.Millisecond) // the failed run starts after the deployment
	scenarioFail := scenarioRun("fail")
	failedID := report(scenarioFail, 201)
	if again := report(scenarioFail, 200); again != failedID {
		t.Fatalf("resend: %s, want %s", again, failedID)
	}
	report(scenarioPass, 200) // a late resend must not resolve the incident
	latePass := scenarioRun("pass")
	latePass["started_at"], latePass["finished_at"] = scenarioPass["started_at"], scenarioPass["finished_at"]
	report(latePass, 201) // nor must a pass that arrives late for the first time
	report(scenarioRun("error"), 201)
	got := cwIncident()
	cause := obj(list(got["causes"])[0])
	if got["status"] != "open" || got["failed_layer"] != float64(3) || got["failure_count"] != float64(1) || got["run_id"] != failedID || cause["kind"] != "deployment" || cause["deployment_version"] != "v7" {
		t.Fatalf("scenario incident: %v", got)
	}
	storedRun := obj(api.call("GET", "/runs/"+failedID, admin, nil, 200))
	if steps := list(storedRun["steps"]); len(steps) != 2 || obj(steps[0])["setup"] != true || obj(steps[1])["name"] != "Create order" || obj(list(obj(steps[1])["checks"])[0])["message"] != "expected 201" || len(list(storedRun["results"])) != 4 {
		t.Fatalf("scenario run: %v", storedRun)
	}
	// An older failure that arrives late counts; the newer one resent does not.
	lateFail := scenarioRun("fail")
	lateFail["started_at"], lateFail["finished_at"] = scenarioPass["started_at"], scenarioPass["finished_at"]
	report(lateFail, 201)
	report(scenarioFail, 200)
	if got := cwIncident(); got["status"] != "open" || got["failure_count"] != float64(2) {
		t.Fatalf("late failure and resend: %v", got)
	}
	report(scenarioRun("pass"), 201)
	if got := cwIncident(); got["status"] != "resolved" {
		t.Fatalf("a pass resolves the incident: %v", got)
	}
	api.call("GET", "/analytics/trends", admin, nil, 200)
	api.call("DELETE", "/targets/"+cwID, admin, nil, 204)

	api.call("PUT", "/targets/"+tid+"/agent", admin, map[string]string{"agent_id": "x"}, 400)
	api.call("PUT", "/targets/"+tid+"/agent", admin, map[string]string{"agent_id": str(agent["id"])}, 200)
	assignments := obj(api.call("GET", "/agent/v1/assignments", "", nil, 200, "X-Meridian-Agent-Key", key))
	if len(list(assignments["assignments"])) != 1 {
		t.Fatalf("assignments: %v", assignments)
	}
	var results []map[string]any
	for i := 1; i <= 4; i++ {
		status := map[bool]string{true: "pass", false: "skip"}[i < 3]
		if i == 3 {
			status = "fail"
		}
		results = append(results, map[string]any{"layer": i, "status": status, "latency_ms": 5, "checked_at": time.Now().UTC().Format(time.RFC3339)})
	}
	api.call("POST", "/agent/v1/runs", "", map[string]any{"target_id": tid}, 400, "X-Meridian-Agent-Key", key)
	api.call("POST", "/agent/v1/runs", "", map[string]any{"target_id": other, "overall_status": "fail", "results": results}, 403, "X-Meridian-Agent-Key", key)
	api.call("POST", "/agent/v1/runs", "", map[string]any{"target_id": tid, "overall_status": "fail", "results": results}, 201, "X-Meridian-Agent-Key", key)
	if agents := list(api.call("GET", "/agents", admin, nil, 200)); obj(agents[0])["assigned_targets"] != float64(1) {
		t.Fatalf("agents: %v", agents)
	}
	api.call("PUT", "/targets/"+tid+"/agent", admin, map[string]string{"agent_id": ""}, 200)
	api.call("DELETE", "/agents/"+str(agent["id"]), admin, nil, 204)
	api.call("DELETE", "/agents/"+str(agent["id"]), admin, nil, 404)
	api.call("POST", "/agent/v1/heartbeat", "", nil, 401, "X-Meridian-Agent-Key", key)

	// Incident workflow.
	incidents = list(api.call("GET", "/incidents", admin, nil, 200))
	var open string
	for _, i := range incidents {
		if obj(i)["status"] == "open" {
			open = str(obj(i)["id"])
		}
	}
	if open == "" {
		t.Fatalf("the agent's failed run should open an incident: %v (first was %s)", incidents, incidentID)
	}
	api.call("POST", "/incidents/"+open+"/acknowledge", admin, map[string]string{"owner": " "}, 400)
	api.call("POST", "/incidents/"+open+"/acknowledge", operator, map[string]string{"owner": "sam", "note": "looking"}, 200)
	api.call("POST", "/incidents/"+open+"/resolve", operator, map[string]string{"note": "fixed"}, 200)
	api.call("POST", "/incidents/"+open+"/resolve", operator, map[string]string{"note": "fixed"}, 409)

	// Alert test delivery, then the delivery history.
	api.call("POST", "/alert-rules/"+rule+"/test", admin, nil, 202)
	waitFor(t, "test alert deliveries", func() bool {
		hooksMu.Lock()
		defer hooksMu.Unlock()
		return len(hooks) >= 3
	})
	waitFor(t, "recorded deliveries", func() bool {
		return len(list(api.call("GET", "/alert-rules/"+rule+"/deliveries", admin, nil, 200))) >= 6
	})

	// Transaction workflows, run through the SSRF-guarded workflow client.
	api.call("POST", "/workflows", admin, map[string]any{"name": "x", "target_id": tid, "steps": []any{}}, 400)
	api.call("POST", "/workflows", admin, map[string]any{"name": "x", "target_id": tid, "steps": []any{map[string]string{"name": "a"}}}, 400)
	wf := str(obj(api.call("POST", "/workflows", admin, map[string]any{"name": "checkout", "target_id": tid, "steps": []any{
		map[string]any{"name": "login", "method": "POST", "path": "/login", "body": `{"user":"demo"}`, "save_as": "auth"},
		map[string]any{"name": "order", "path": "/orders/{{auth.token}}", "expected_status": 200},
	}}, 201))["id"])
	if wfs := list(api.call("GET", "/workflows", operator, nil, 200)); len(wfs) != 1 {
		t.Fatalf("workflows: %v", wfs)
	}
	wfRun := obj(api.call("POST", "/workflows/"+wf+"/run", operator, nil, 201))
	if wfRun["status"] != "pass" {
		t.Fatalf("workflow run: %v", wfRun)
	}
	api.call("DELETE", "/workflows/"+wf, admin, nil, 204)
	api.call("DELETE", "/workflows/"+wf, admin, nil, 404)

	// Analytics, SLOs and the overview.
	api.call("GET", "/analytics?hours=5", admin, nil, 400)
	analytics := obj(api.call("GET", "/analytics", admin, nil, 200))
	if len(list(analytics["targets"])) != 3 {
		t.Fatalf("analytics: %v", analytics)
	}
	api.call("GET", "/analytics/trends?hours=168", admin, nil, 200)
	api.call("GET", "/analytics/trends?target_id=x", admin, nil, 400)
	layers := obj(api.call("GET", "/analytics/layers?target_id="+tid, admin, nil, 200))
	if l3 := obj(list(layers["layers"])[2]); l3["failures"] != float64(3) {
		t.Fatalf("layer 3 failures: %v", layers)
	}
	api.call("GET", "/targets/"+tid+"/slo", admin, nil, 404)
	api.call("PUT", "/targets/"+tid+"/slo", admin, map[string]any{"target_uptime_percent": 100, "window_hours": 24}, 400)
	api.call("PUT", "/targets/"+tid+"/slo", admin, map[string]any{"target_uptime_percent": 99.5, "window_hours": 168}, 200)
	slo := obj(api.call("GET", "/targets/"+tid+"/slo", admin, nil, 200))
	// Five runs: the failed probe, the failed and passing gates, the token's
	// gate and the agent's failed run. 99.5% of 5 allows 0.025 failed runs.
	if slo["runs"] != float64(5) || slo["failed_runs"] != float64(3) || slo["actual_uptime_percent"] != float64(40) ||
		slo["error_budget_allowed"] != 0.025 || slo["error_budget_remaining"] != -2.975 || slo["state"] != "breached" {
		t.Fatalf("slo: %v", slo)
	}
	if overview := obj(api.call("GET", "/overview", admin, nil, 200)); len(list(overview["targets"])) != 3 {
		t.Fatalf("overview: %v", overview)
	}

	// Administration.
	ops := obj(api.call("GET", "/operations/status", admin, nil, 200))
	if ops["database"] != "healthy" || ops["mongo"] != "healthy" {
		t.Fatalf("operations: %v", ops)
	}
	api.call("POST", "/operations/retention/run", admin, nil, 200)
	if audit := list(api.call("GET", "/audit-events", admin, nil, 200)); len(audit) < 20 {
		t.Fatalf("audit events: %d", len(audit))
	}

	// Cleanup paths.
	api.call("DELETE", "/alert-rules/"+rule, admin, nil, 204)
	api.call("DELETE", "/alert-rules/"+rule, admin, nil, 404)
	api.call("DELETE", "/targets/"+tid, admin, nil, 204)
	api.call("DELETE", "/targets/"+tid, admin, nil, 404)
	api.call("DELETE", "/users/"+str(opUser["id"]), admin, nil, 204)
	api.call("DELETE", "/auth/sessions/"+uuid.NewString(), admin, nil, 404)
	sessions := list(api.call("GET", "/auth/sessions", admin, nil, 200))
	for _, s := range sessions {
		if obj(s)["current"] != true {
			api.call("DELETE", "/auth/sessions/"+str(obj(s)["id"]), admin, nil, 200)
		}
	}
	api.call("GET", "/auth/me", mfaSession, nil, 401)
	api.call("POST", "/auth/logout", admin, nil, 200)
	api.call("GET", "/auth/me", admin, nil, 401)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
