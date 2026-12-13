package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/config"
	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/store"
)

// fakeStore embeds Store so a test only implements the methods it needs;
// any other call panics, which shows up as a test failure.
type fakeStore struct {
	Store
	targets  map[uuid.UUID]probe.Target
	created  []string
	audits   []string
	assigned map[uuid.UUID]uuid.UUID // target -> agent
	touched  int
	deploys  []string // target/version/source/delivery of recorded deployments
}

func newFakeStore() *fakeStore {
	return &fakeStore{targets: map[uuid.UUID]probe.Target{}, assigned: map[uuid.UUID]uuid.UUID{}}
}

func (f *fakeStore) CreateTarget(_ context.Context, name, baseURL, kind string) (probe.Target, error) {
	for _, t := range f.targets {
		if strings.EqualFold(t.Name, name) {
			return probe.Target{}, store.ErrDuplicateTargetName
		}
	}
	t := probe.Target{ID: uuid.New(), Name: name, BaseURL: baseURL, Type: kind}
	f.targets[t.ID] = t
	f.created = append(f.created, name)
	return t, nil
}
func (f *fakeStore) ListTargets(context.Context) ([]probe.Target, error) {
	out := []probe.Target{}
	for _, t := range f.targets {
		out = append(out, t)
	}
	return out, nil
}
func (f *fakeStore) RecordAudit(_ context.Context, _, _, action, _, _, _ string) {
	f.audits = append(f.audits, action)
}
func (f *fakeStore) TargetAssignedTo(_ context.Context, targetID, agentID uuid.UUID) (bool, error) {
	return f.assigned[targetID] == agentID, nil
}
func (f *fakeStore) TouchAgent(context.Context, uuid.UUID) { f.touched++ }

// fakeAuth is the auth.Store behind the real auth.Service.
type fakeAuth struct {
	tokens   map[string]auth.APIToken // token hash -> token
	sessions map[uuid.UUID][2]string  // session -> email, role
	agents   map[string]uuid.UUID     // key hash -> agent
}

func (f *fakeAuth) ActiveAPIToken(_ context.Context, hash string) (auth.APIToken, error) {
	t, ok := f.tokens[hash]
	if !ok {
		return t, errors.New("no rows")
	}
	return t, nil
}
func (f *fakeAuth) TouchAPIToken(context.Context, uuid.UUID) {}
func (f *fakeAuth) ActiveSessionUser(_ context.Context, sid, _ uuid.UUID) (string, string, error) {
	u, ok := f.sessions[sid]
	if !ok {
		return "", "", errors.New("no rows")
	}
	return u[0], u[1], nil
}
func (f *fakeAuth) TouchSession(context.Context, uuid.UUID) {}
func (f *fakeAuth) CreateSession(context.Context, uuid.UUID, time.Time) (uuid.UUID, error) {
	return uuid.New(), nil
}
func (f *fakeAuth) ActiveAgentID(_ context.Context, hash string) (uuid.UUID, error) {
	id, ok := f.agents[hash]
	if !ok {
		return uuid.Nil, errors.New("no rows")
	}
	return id, nil
}
func (f *fakeAuth) EnabledMFASecret(context.Context, uuid.UUID) (string, error) {
	return "", errors.New("no rows")
}
func (f *fakeAuth) UseRecoveryCode(context.Context, uuid.UUID, string) error {
	return errors.New("no rows")
}

type fakeProber struct{ executed []string }

func (f *fakeProber) Execute(_ context.Context, id uuid.UUID, trigger string) (probe.Run, error) {
	f.executed = append(f.executed, trigger+":"+id.String())
	return probe.Run{ID: uuid.New(), TargetID: id, OverallStatus: probe.StatusPass}, nil
}
func (f *fakeProber) RecordAgentRun(_ context.Context, in probe.AgentRun) (uuid.UUID, error) {
	f.executed = append(f.executed, "agent:"+in.TargetID.String())
	return uuid.New(), nil
}

type harness struct {
	t      *testing.T
	srv    http.Handler
	db     *fakeStore
	auth   *fakeAuth
	probes *fakeProber
	signer auth.Signer
}

func newHarness(t *testing.T) *harness {
	gin.SetMode(gin.TestMode)
	h := &harness{t: t, db: newFakeStore(), auth: &fakeAuth{tokens: map[string]auth.APIToken{}, sessions: map[uuid.UUID][2]string{}, agents: map[string]uuid.UUID{}}, probes: &fakeProber{}, signer: auth.NewSigner("test-secret")}
	s := New(Deps{
		Config: config.Config{CORSOrigins: config.DefaultCORSOrigins},
		Store:  h.db,
		Probes: h.probes,
		Auth:   auth.NewService(h.auth, h.signer, "", 12),
	})
	h.srv = s.Handler()
	return h
}

// session returns a bearer header for a signed-in user with role.
func (h *harness) session(role string) string {
	sid := uuid.New()
	h.auth.sessions[sid] = [2]string{role + "@example.com", role}
	return "Bearer " + h.signer.SessionToken(role+"@example.com", uuid.New(), sid, role, time.Now().Add(time.Hour))
}

// apiToken returns a bearer header for an integration token.
func (h *harness) apiToken(scopes []string, target *uuid.UUID) string {
	plain, hash, err := auth.NewToken(auth.APITokenPrefix)
	if err != nil {
		h.t.Fatal(err)
	}
	h.auth.tokens[hash] = auth.APIToken{ID: uuid.New(), Name: "ci", Scopes: scopes, TargetID: target}
	return "Bearer " + plain
}

func (h *harness) do(method, path, authz, body string) (int, map[string]any) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestUnauthenticatedAndRevokedSessionsAreRejected(t *testing.T) {
	h := newHarness(t)
	if code, _ := h.do("GET", "/targets", "", ""); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	header := h.session("viewer")
	if code, _ := h.do("GET", "/targets", header, ""); code != 200 {
		t.Fatalf("valid session: %d", code)
	}
	h.auth.sessions = map[uuid.UUID][2]string{} // revoke every session
	code, body := h.do("GET", "/targets", header, "")
	if code != 401 || body["error"] != auth.ErrSessionRevoked.Error() {
		t.Fatalf("revoked session: %d %v", code, body)
	}
}

func TestRolesAreEnforced(t *testing.T) {
	h := newHarness(t)
	code, _ := h.do("POST", "/targets", h.session("viewer"), `{"name":"api","base_url":"https://example.com","type":"rest"}`)
	if code != 403 || len(h.db.created) != 0 {
		t.Fatalf("viewer created a target: %d", code)
	}
	if code, _ := h.do("GET", "/users", h.session("operator"), ""); code != 403 {
		t.Fatalf("operator listed users: %d", code)
	}
}

func TestAPITokenIsLimitedToItsScopedAction(t *testing.T) {
	h := newHarness(t)
	target := uuid.New()
	token := h.apiToken([]string{"probes:run"}, &target)

	if code, _ := h.do("GET", "/targets", token, ""); code != 403 {
		t.Fatalf("token read targets: %d", code)
	}
	if code, _ := h.do("POST", "/targets", token, `{}`); code != 403 {
		t.Fatalf("token created a target: %d", code)
	}
	if code, body := h.do("POST", "/targets/"+target.String()+"/gate", token, ""); code != 403 || body["error"] != "API token does not include the required scope" {
		t.Fatalf("token without gates:run used gate: %d %v", code, body)
	}
	if code, body := h.do("POST", "/targets/"+uuid.NewString()+"/probe", token, ""); code != 403 || body["error"] != "API token is not allowed for this target" {
		t.Fatalf("token probed another target: %d %v", code, body)
	}
	if code, _ := h.do("POST", "/targets/"+target.String()+"/probe", token, ""); code != 201 {
		t.Fatalf("token probe on its target: %d", code)
	}
	if len(h.probes.executed) != 1 || h.probes.executed[0] != "manual:"+target.String() {
		t.Fatalf("executed %v", h.probes.executed)
	}
	if len(h.db.audits) != 1 || h.db.audits[0] != "target.probe_started" {
		t.Fatalf("audits %v", h.db.audits)
	}
	if code, body := h.do("GET", "/targets", "Bearer "+auth.APITokenPrefix+"forged", ""); code != 401 || body["error"] != auth.ErrInvalidAPIToken.Error() {
		t.Fatalf("unknown token: %d %v", code, body)
	}
}

func TestCreateTargetBlocksInternalAddresses(t *testing.T) {
	h := newHarness(t)
	admin := h.session("admin")
	for _, u := range []string{"http://127.0.0.1:8080", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5", "http://localhost"} {
		code, body := h.do("POST", "/targets", admin, `{"name":"x","base_url":"`+u+`","type":"rest"}`)
		if code != 400 || !strings.HasPrefix(body["error"].(string), "base_url is blocked by outbound security policy") {
			t.Fatalf("%s: %d %v", u, code, body)
		}
	}
	if len(h.db.created) != 0 {
		t.Fatalf("blocked URLs reached the store: %v", h.db.created)
	}
}

func TestCreateTargetValidationAndDuplicates(t *testing.T) {
	h := newHarness(t)
	admin := h.session("admin")
	if code, _ := h.do("POST", "/targets", admin, `{"name":" ","base_url":"https://example.com","type":"rest"}`); code != 400 {
		t.Fatalf("blank name: %d", code)
	}
	if code, _ := h.do("POST", "/targets", admin, `{"name":"a","base_url":"ftp://example.com","type":"rest"}`); code != 400 {
		t.Fatalf("ftp url: %d", code)
	}
	if code, _ := h.do("POST", "/targets", admin, `{"name":"  Payments  ","base_url":"https://93.184.215.14","type":"rest"}`); code != 201 {
		t.Fatalf("create: %d", code)
	}
	if h.db.created[0] != "Payments" {
		t.Fatalf("name not trimmed: %q", h.db.created[0])
	}
	code, body := h.do("POST", "/targets", admin, `{"name":"payments","base_url":"https://93.184.215.14","type":"graphql"}`)
	if code != 409 || body["code"] != "duplicate_target_name" {
		t.Fatalf("duplicate: %d %v", code, body)
	}
	if len(h.db.audits) != 1 || h.db.audits[0] != "target.created" {
		t.Fatalf("audit only successful creates, got %v", h.db.audits)
	}
}

func TestAgentCanOnlyReportAssignedTargets(t *testing.T) {
	h := newHarness(t)
	agent := uuid.New()
	key, hash, _ := auth.NewToken(auth.AgentKeyPrefix)
	h.auth.agents[hash] = agent
	mine, other := uuid.New(), uuid.New()
	h.db.assigned[mine] = agent
	run := func(target uuid.UUID, key string) int {
		body := `{"target_id":"` + target.String() + `","overall_status":"pass","results":[{"layer":1,"status":"pass"},{"layer":2,"status":"pass"},{"layer":3,"status":"pass"},{"layer":4,"status":"pass"}]}`
		req := httptest.NewRequest("POST", "/agent/v1/runs", strings.NewReader(body))
		req.Header.Set("X-Meridian-Agent-Key", key)
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := run(mine, "meridian_agent_wrong"); code != 401 {
		t.Fatalf("bad key: %d", code)
	}
	if code := run(other, key); code != 403 {
		t.Fatalf("unassigned target: %d", code)
	}
	if code := run(mine, key); code != 201 {
		t.Fatalf("assigned target: %d", code)
	}
	if len(h.probes.executed) != 1 || h.db.touched != 1 {
		t.Fatalf("executed %v touched %d", h.probes.executed, h.db.touched)
	}
}
