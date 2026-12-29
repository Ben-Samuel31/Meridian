package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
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

	erroring    uuid.UUID // target whose latest run is an error run
	passing     uuid.UUID // target whose latest run passed
	targetErr   error
	assignments int // AssignAgent calls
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

// Target also answers for targets known only through an assignment.
func (f *fakeStore) Target(_ context.Context, id uuid.UUID) (probe.Target, error) {
	if f.targetErr != nil {
		return probe.Target{}, f.targetErr
	}
	if t, ok := f.targets[id]; ok {
		return t, nil
	}
	if _, ok := f.assigned[id]; ok {
		return probe.Target{ID: id, Type: "rest"}, nil
	}
	return probe.Target{}, errors.New("no rows")
}
func (f *fakeStore) DeleteTarget(_ context.Context, id uuid.UUID) (bool, error) {
	_, ok := f.targets[id]
	delete(f.targets, id)
	return ok, nil
}
func (f *fakeStore) AgentTargets(_ context.Context, agentID uuid.UUID) ([]probe.Target, error) {
	var out []probe.Target
	for id, a := range f.assigned {
		if a == agentID {
			out = append(out, f.targets[id])
		}
	}
	return out, nil
}
func (f *fakeStore) AssignAgent(_ context.Context, id uuid.UUID, _ *uuid.UUID) (int, error) {
	f.assignments++
	return f.targets[id].ScheduleIntervalSeconds, nil
}
func (f *fakeStore) SetSchedule(_ context.Context, id uuid.UUID, seconds int) (probe.Target, *uuid.UUID, error) {
	t := f.targets[id]
	t.ScheduleIntervalSeconds = seconds
	f.targets[id] = t
	return t, nil, nil
}
func (f *fakeStore) CreateWorkflow(context.Context, uuid.UUID, string, []byte) (uuid.UUID, error) {
	return uuid.New(), nil
}
func (f *fakeStore) Workflow(context.Context, uuid.UUID) (uuid.UUID, []byte, error) {
	for id := range f.targets {
		return id, []byte(`[{"path":"/x"}]`), nil
	}
	return uuid.Nil, nil, errors.New("no rows")
}

type fakeConfigStore struct {
	ConfigStore
	saved   map[uuid.UUID]probe.Config
	saveErr error
}

func (f *fakeConfigStore) Config(_ context.Context, id uuid.UUID) (probe.Config, error) {
	c, ok := f.saved[id]
	if !ok {
		return probe.Config{}, errors.New("no documents")
	}
	return c, nil
}
func (f *fakeConfigStore) SaveConfig(_ context.Context, c probe.Config) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saved[uuid.MustParse(c.TargetID)] = c
	return nil
}

type fakeScheduler struct {
	Scheduler
	calls []string
}

func (f *fakeScheduler) Upsert(_ uuid.UUID, d time.Duration) {
	f.calls = append(f.calls, "upsert "+d.String())
}
func (f *fakeScheduler) Pause(uuid.UUID) { f.calls = append(f.calls, "pause") }

// fakeAuth is the auth.Store behind the real auth.Service.
type fakeAuth struct {
	tokens   map[string]auth.APIToken // token hash -> token
	sessions map[uuid.UUID][2]string  // session -> email, role
	agents   map[string]uuid.UUID     // key hash -> agent
	agentErr error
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
	if f.agentErr != nil {
		return uuid.Nil, f.agentErr
	}
	id, ok := f.agents[hash]
	if !ok {
		return uuid.Nil, auth.ErrRevokedAgentKey
	}
	return id, nil
}
func (f *fakeAuth) EnabledMFASecret(context.Context, uuid.UUID) (string, error) {
	return "", errors.New("no rows")
}
func (f *fakeAuth) UseRecoveryCode(context.Context, uuid.UUID, string) error {
	return errors.New("no rows")
}

type fakeProber struct {
	executed  []string
	scenarios []probe.ScenarioRun
	runIDs    map[uuid.UUID]uuid.UUID // client run ID -> run ID
	err       error
}

func (f *fakeProber) Execute(_ context.Context, id uuid.UUID, trigger string) (probe.Run, error) {
	if f.err != nil {
		return probe.Run{}, f.err
	}
	f.executed = append(f.executed, trigger+":"+id.String())
	return probe.Run{ID: uuid.New(), TargetID: id, OverallStatus: probe.StatusPass}, nil
}
func (f *fakeProber) RecordAgentRun(_ context.Context, in probe.AgentRun) (uuid.UUID, error) {
	f.executed = append(f.executed, "agent:"+in.TargetID.String())
	return uuid.New(), nil
}

func (f *fakeProber) RecordScenarioRun(_ context.Context, in probe.ScenarioRun) (uuid.UUID, bool, error) {
	if f.err != nil {
		return uuid.Nil, false, f.err
	}
	if id, ok := f.runIDs[in.ClientRunID]; ok {
		return id, false, nil
	}
	id := uuid.New()
	f.runIDs[in.ClientRunID] = id
	f.scenarios = append(f.scenarios, in)
	return id, true, nil
}

type harness struct {
	t      *testing.T
	srv    http.Handler
	db     *fakeStore
	auth   *fakeAuth
	probes *fakeProber
	cfgs   *fakeConfigStore
	sched  *fakeScheduler
	signer auth.Signer
}

func newHarness(t *testing.T) *harness {
	gin.SetMode(gin.TestMode)
	h := &harness{t: t, db: newFakeStore(), auth: &fakeAuth{tokens: map[string]auth.APIToken{}, sessions: map[uuid.UUID][2]string{}, agents: map[string]uuid.UUID{}}, probes: &fakeProber{runIDs: map[uuid.UUID]uuid.UUID{}}, cfgs: &fakeConfigStore{saved: map[uuid.UUID]probe.Config{}}, sched: &fakeScheduler{}, signer: auth.NewSigner("test-secret")}
	s := New(Deps{
		Config:    config.Config{CORSOrigins: config.DefaultCORSOrigins},
		Store:     h.db,
		Probes:    h.probes,
		Configs:   h.cfgs,
		Scheduler: h.sched,
		Auth:      auth.NewService(h.auth, h.signer, "", 12),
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

const centralWatchBody = `{"name":"Checkout","type":"centralwatch","centralwatch":{"service":"Shop","scenario":"Checkout works","environment":"Production"}}`

// centralWatchTarget adds a scheduled CentralWatch target to the fake store.
func (h *harness) centralWatchTarget() uuid.UUID {
	id := uuid.New()
	h.db.targets[id] = probe.Target{ID: id, Name: "Checkout", Type: probe.TypeCentralWatch, ScheduleIntervalSeconds: 60}
	h.cfgs.saved[id] = probe.Config{TargetID: id.String(), CentralWatch: &probe.CentralWatchConfig{Service: "Shop", Scenario: "Checkout works", Environment: "Production"}}
	return id
}

// agent enrols an agent and returns its ID and key.
func (h *harness) agent() (uuid.UUID, string) {
	id := uuid.New()
	key, hash, err := auth.NewToken(auth.AgentKeyPrefix)
	if err != nil {
		h.t.Fatal(err)
	}
	h.auth.agents[hash] = id
	return id, key
}

func (h *harness) asAgent(method, path, key, body string) (int, map[string]any) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Meridian-Agent-Key", key)
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestCreateCentralWatchTarget(t *testing.T) {
	h := newHarness(t)
	admin := h.session("admin")
	for _, bad := range []string{
		`{"name":"a","type":"centralwatch"}`,
		`{"name":"a","type":"centralwatch","centralwatch":{"service":" ","scenario":"s","environment":"e"}}`,
		`{"name":"a","type":"centralwatch","centralwatch":{"service":"s","scenario":"","environment":"e"}}`,
		`{"name":"a","type":"centralwatch","centralwatch":{"service":"s","scenario":"s","environment":""}}`,
	} {
		if code, _ := h.do("POST", "/targets", admin, bad); code != 400 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	if len(h.db.created) != 0 {
		t.Fatalf("invalid targets reached the store: %v", h.db.created)
	}
	code, body := h.do("POST", "/targets", admin, centralWatchBody)
	if code != 201 || body["base_url"] != "" || body["type"] != "centralwatch" {
		t.Fatalf("create: %d %v", code, body)
	}
	id := uuid.MustParse(body["id"].(string))
	got := h.cfgs.saved[id].CentralWatch
	if got == nil || *got != (probe.CentralWatchConfig{Service: "Shop", Scenario: "Checkout works", Environment: "Production"}) {
		t.Fatalf("saved config: %+v", got)
	}
	path := "/targets/" + id.String() + "/config"
	if code, _ := h.do("PUT", path, admin, `{"centralwatch":{"service":"Shop","scenario":" ","environment":"Staging"}}`); code != 400 {
		t.Fatalf("blank name on update: %d", code)
	}
	if code, _ := h.do("PUT", path, admin, `{"centralwatch":{"service":"Shop","scenario":"Refund","environment":"Staging"}}`); code != 200 || h.cfgs.saved[id].CentralWatch.Scenario != "Refund" {
		t.Fatalf("update: %d %+v", code, h.cfgs.saved[id])
	}
}

func TestCreateCentralWatchTargetRollsBack(t *testing.T) {
	h := newHarness(t)
	h.cfgs.saveErr = errors.New("mongo down")
	code, _ := h.do("POST", "/targets", h.session("admin"), centralWatchBody)
	if code != 500 || len(h.db.created) != 1 || len(h.db.targets) != 0 {
		t.Fatalf("code %d created %v left %v", code, h.db.created, h.db.targets)
	}
}

func TestProbeAndGateRefuseCentralWatchTargets(t *testing.T) {
	h := newHarness(t)
	h.probes.err = probe.ErrAgentOnly
	id := h.centralWatchTarget().String()
	for _, action := range []string{"probe", "gate"} {
		code, body := h.do("POST", "/targets/"+id+"/"+action, h.session("admin"), "")
		if code != 409 || body["error"] != probe.ErrAgentOnly.Error() {
			t.Fatalf("%s: %d %v", action, code, body)
		}
	}
}

func TestAssignmentsHideCentralWatchByDefault(t *testing.T) {
	h := newHarness(t)
	agent, key := h.agent()
	for _, kind := range []string{"rest", "graphql", probe.TypeCentralWatch} {
		id := uuid.New()
		h.db.targets[id] = probe.Target{ID: id, Type: kind}
		h.db.assigned[id] = agent
		h.cfgs.saved[id] = probe.Config{TargetID: id.String()}
	}
	types := func(query string) string {
		code, body := h.asAgent("GET", "/agent/v1/assignments"+query, key, "")
		if code != 200 {
			t.Fatalf("%q: %d %v", query, code, body)
		}
		var out []string
		for _, a := range body["assignments"].([]any) {
			out = append(out, a.(map[string]any)["target"].(map[string]any)["type"].(string))
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	if got := types(""); got != "graphql,rest" {
		t.Fatalf("default: %s", got)
	}
	if got := types("?types=centralwatch"); got != "centralwatch" {
		t.Fatalf("centralwatch: %s", got)
	}
	if got := types("?types=rest,centralwatch"); got != "centralwatch,rest" {
		t.Fatalf("list: %s", got)
	}
	if code, _ := h.asAgent("GET", "/agent/v1/assignments?types=soap", key, ""); code != 400 {
		t.Fatalf("unknown type: %d", code)
	}
}

func TestAgentRunRefusesCentralWatchTarget(t *testing.T) {
	h := newHarness(t)
	agent, key := h.agent()
	id := h.centralWatchTarget()
	h.db.assigned[id] = agent
	body := `{"target_id":"` + id.String() + `","overall_status":"pass","results":[{"layer":1,"status":"pass"},{"layer":2,"status":"pass"},{"layer":3,"status":"pass"},{"layer":4,"status":"pass"}]}`
	if code, _ := h.asAgent("POST", "/agent/v1/runs", key, body); code != 400 || len(h.probes.executed) != 0 {
		t.Fatalf("%d %v", code, h.probes.executed)
	}
}

func TestUnassigningNeverSchedulesCentralWatch(t *testing.T) {
	h := newHarness(t)
	admin := h.session("admin")
	id := h.centralWatchTarget().String()
	if code, _ := h.do("PUT", "/targets/"+id+"/agent", admin, `{"agent_id":""}`); code != 200 {
		t.Fatalf("unassign: %d", code)
	}
	if code, _ := h.do("PUT", "/targets/"+id+"/schedule", admin, `{"interval_seconds":30}`); code != 200 {
		t.Fatalf("schedule: %d", code)
	}
	if got := strings.Join(h.sched.calls, ","); got != "pause,pause" {
		t.Fatalf("scheduler calls: %s", got)
	}
}

func TestWorkflowRefusesCentralWatchTarget(t *testing.T) {
	h := newHarness(t)
	admin := h.session("admin")
	id := h.centralWatchTarget().String()
	if code, _ := h.do("POST", "/workflows", admin, `{"target_id":"`+id+`","name":"w","steps":[{"path":"/x"}]}`); code != 400 {
		t.Fatalf("create: %d", code)
	}
	if code, body := h.do("POST", "/workflows/"+uuid.NewString()+"/run", admin, ""); code != 409 || body["error"] != probe.ErrAgentOnly.Error() {
		t.Fatalf("run: %d %v", code, body)
	}
}

func TestFailedTargetLoadLeavesTheAssignment(t *testing.T) {
	h := newHarness(t)
	id := uuid.New()
	h.db.targets[id] = probe.Target{ID: id, Type: "rest", ScheduleIntervalSeconds: 60}
	h.db.targetErr = errors.New("connection reset")
	code, _ := h.do("PUT", "/targets/"+id.String()+"/agent", h.session("admin"), `{"agent_id":""}`)
	if code != 404 || h.db.assignments != 0 || len(h.sched.calls) != 0 {
		t.Fatalf("code %d, assignments %d, scheduler %v", code, h.db.assignments, h.sched.calls)
	}
}

func TestCreateWorkflowReportsAFailedTargetLoad(t *testing.T) {
	h := newHarness(t)
	h.db.targetErr = errors.New("connection reset")
	code, _ := h.do("POST", "/workflows", h.session("admin"), `{"target_id":"`+uuid.NewString()+`","name":"w","steps":[{"path":"/x"}]}`)
	if code != 500 {
		t.Fatalf("code %d", code)
	}
}

// scenarioBody returns a valid failed run of target, with the given top-level
// fields replaced.
func scenarioBody(target uuid.UUID, replace map[string]any) string {
	body := map[string]any{
		"run_id": uuid.NewString(), "target_id": target, "outcome": "fail",
		"started_at": "2026-01-01T12:00:00Z", "finished_at": "2026-01-01T12:00:02Z",
		"steps": []any{scenarioStep("fail", nil)},
	}
	for k, v := range replace {
		body[k] = v
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func scenarioStep(status string, replace map[string]any) map[string]any {
	step := map[string]any{
		"name": "Create order", "setup": false, "status": status, "duration_ms": 120, "http_status": 500, "transport_failed": false,
		"checks": []any{map[string]any{"kind": "status", "passed": status == "pass", "message": "expected 201"}},
	}
	for k, v := range replace {
		step[k] = v
	}
	return step
}

const scenarioPath = "/agent/v1/scenario-runs"

func TestScenarioRunEndpoint(t *testing.T) {
	h := newHarness(t)
	agent, key := h.agent()
	target, other, rest := h.centralWatchTarget(), h.centralWatchTarget(), uuid.New()
	h.db.targets[rest] = probe.Target{ID: rest, Type: "rest"}
	h.db.assigned[target], h.db.assigned[rest] = agent, agent

	body := scenarioBody(target, map[string]any{"future_field": "ignored"})
	if code, _ := h.asAgent("POST", scenarioPath, "meridian_agent_wrong", body); code != 401 {
		t.Fatalf("bad key: %d", code)
	}
	if code, _ := h.asAgent("POST", scenarioPath, key, scenarioBody(other, nil)); code != 403 {
		t.Fatalf("unassigned: %d", code)
	}
	if code, _ := h.asAgent("POST", scenarioPath, key, scenarioBody(rest, nil)); code != 400 {
		t.Fatalf("rest target: %d", code)
	}
	if len(h.probes.scenarios) != 0 || h.db.touched != 0 {
		t.Fatalf("refused runs were recorded: %+v", h.probes.scenarios)
	}
	code, first := h.asAgent("POST", scenarioPath, key, body)
	if code != 201 || first["id"] == nil {
		t.Fatalf("first: %d %v", code, first)
	}
	if code, again := h.asAgent("POST", scenarioPath, key, body); code != 200 || again["id"] != first["id"] {
		t.Fatalf("resend: %d %v, first %v", code, again, first)
	}
	if h.db.touched != 2 {
		t.Fatalf("touched %d", h.db.touched)
	}
	got := h.probes.scenarios[0]
	want := probe.ScenarioStep{Name: "Create order", Status: "fail", DurationMS: 120, HTTPStatus: 500, Checks: []probe.ScenarioCheck{{Kind: "status", Message: "expected 201"}}}
	if got.AgentID != agent || got.TargetID != target || got.Outcome != "fail" || got.FinishedAt.Sub(got.StartedAt) != 2*time.Second || len(got.Steps) != 1 || !reflect.DeepEqual(got.Steps[0], want) {
		t.Fatalf("recorded: %+v", got)
	}

	// The agent retries only when told that the run was not fully handled.
	h.probes.err = probe.ErrSaveIncident
	if code, _ := h.asAgent("POST", scenarioPath, key, body); code != 500 {
		t.Fatalf("incident failure: %d", code)
	}
}

func TestScenarioRunValidation(t *testing.T) {
	h := newHarness(t)
	agent, key := h.agent()
	target := h.centralWatchTarget()
	h.db.assigned[target] = agent
	steps := func(n int, step any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = step
		}
		return out
	}
	pass, fail := scenarioStep("pass", nil), scenarioStep("fail", nil)
	// Characters are counted, not bytes.
	atLimit, tooLong := strings.Repeat("é", 1000), strings.Repeat("é", 1001)
	checkSaying := func(message string) []any {
		return []any{map[string]any{"kind": "status", "passed": false, "message": message}}
	}
	for name, tc := range map[string]struct {
		replace map[string]any
		want    int
	}{
		"no run_id":                {map[string]any{"run_id": nil}, 400},
		"no target_id":             {map[string]any{"target_id": nil}, 400},
		"no finished_at":           {map[string]any{"finished_at": nil}, 400},
		"bad outcome":              {map[string]any{"outcome": "skip"}, 400},
		"fail, no failed step":     {map[string]any{"steps": steps(1, pass)}, 400},
		"pass, failed step":        {map[string]any{"outcome": "pass"}, 400},
		"pass, no steps":           {map[string]any{"outcome": "pass", "steps": steps(0, nil)}, 400},
		"error, no reason":         {map[string]any{"outcome": "error", "steps": nil}, 400},
		"error, blank reason":      {map[string]any{"outcome": "error", "error_reason": " "}, 400},
		"error, long reason":       {map[string]any{"outcome": "error", "error_reason": tooLong}, 400},
		"bad step status":          {map[string]any{"steps": []any{fail, scenarioStep("skip", nil)}}, 400},
		"negative duration":        {map[string]any{"steps": steps(1, scenarioStep("fail", map[string]any{"duration_ms": -1}))}, 400},
		"201 steps":                {map[string]any{"steps": steps(201, fail)}, 400},
		"long step message":        {map[string]any{"steps": steps(1, scenarioStep("fail", map[string]any{"message": tooLong}))}, 400},
		"long check message":       {map[string]any{"steps": steps(1, scenarioStep("fail", map[string]any{"checks": checkSaying(tooLong)}))}, 400},
		"long step name":           {map[string]any{"steps": steps(1, scenarioStep("fail", map[string]any{"name": tooLong}))}, 400},
		"long check kind":          {map[string]any{"steps": steps(1, scenarioStep("fail", map[string]any{"checks": []any{map[string]any{"kind": tooLong}}}))}, 400},
		"1,000-character names":    {map[string]any{"steps": steps(1, scenarioStep("fail", map[string]any{"name": atLimit, "checks": []any{map[string]any{"kind": atLimit}}}))}, 201},
		"200 steps":                {map[string]any{"steps": steps(200, fail)}, 201},
		"1,000-character messages": {map[string]any{"steps": steps(1, scenarioStep("fail", map[string]any{"message": atLimit, "checks": checkSaying(atLimit)}))}, 201},
		"pass":                     {map[string]any{"outcome": "pass", "steps": steps(1, pass)}, 201},
		"error without steps":      {map[string]any{"outcome": "error", "steps": nil, "error_reason": "secret is missing"}, 201},
	} {
		recorded := len(h.probes.scenarios)
		code, body := h.asAgent("POST", scenarioPath, key, scenarioBody(target, tc.replace))
		if code != tc.want || (len(h.probes.scenarios) > recorded) != (tc.want == 201) {
			t.Errorf("%s: %d %v, want %d", name, code, body, tc.want)
		}
	}
	for _, bad := range []string{"", "{", "[]", scenarioBody(target, nil) + "x"} {
		if code, _ := h.asAgent("POST", scenarioPath, key, bad); code != 400 {
			t.Errorf("%.10q: %d", bad, code)
		}
	}
}

// endless is a request body that never ends and counts what was read.
type endless struct{ read int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	e.read += len(p)
	return len(p), nil
}

func TestScenarioRunSizeLimit(t *testing.T) {
	h := newHarness(t)
	agent, key := h.agent()
	target := h.centralWatchTarget()
	h.db.assigned[target] = agent
	body := scenarioBody(target, nil)
	const limit = 1 << 20
	if code, _ := h.asAgent("POST", scenarioPath, key, body+strings.Repeat(" ", limit-len(body))); code != 201 {
		t.Fatalf("at the limit: %d", code)
	}
	if code, _ := h.asAgent("POST", scenarioPath, key, body+strings.Repeat(" ", limit-len(body)+1)); code != 413 {
		t.Fatalf("one byte over: %d", code)
	}
	stream := &endless{}
	req := httptest.NewRequest("POST", scenarioPath, stream)
	req.Header.Set("X-Meridian-Agent-Key", key)
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != 413 || stream.read > 2*limit {
		t.Fatalf("endless body: %d after %d bytes", rec.Code, stream.read)
	}
}

func TestScenarioRunKeepsOnlyWhatItMayStore(t *testing.T) {
	h := newHarness(t)
	agent, key := h.agent()
	target := h.centralWatchTarget()
	h.db.assigned[target] = agent
	// PostgreSQL cannot store NUL, and a refused result would hide a failure.
	step := scenarioStep("fail", map[string]any{"name": "Pay\x00", "message": "got \x00", "checks": []any{map[string]any{"kind": "status\x00", "message": "\x00no"}}})
	if code, body := h.asAgent("POST", scenarioPath, key, scenarioBody(target, map[string]any{"error_reason": "only for errors", "steps": []any{step}})); code != 201 {
		t.Fatalf("%d %v", code, body)
	}
	got := h.probes.scenarios[0]
	if got.ErrorReason != "" || got.Steps[0].Name != "Pay" || got.Steps[0].Message != "got " || got.Steps[0].Checks[0] != (probe.ScenarioCheck{Kind: "status", Message: "no"}) {
		t.Fatalf("recorded: %+v", got)
	}
}

func (f *fakeStore) WindowStats(context.Context, int) ([]store.TargetWindowStats, error) {
	out := []store.TargetWindowStats{}
	for id := range f.targets {
		out = append(out, store.TargetWindowStats{ID: id})
	}
	return out, nil
}
func (f *fakeStore) TargetSummaries(context.Context) map[uuid.UUID]probe.Target { return f.targets }
func (f *fakeStore) LatestRuns(context.Context) map[uuid.UUID]store.LatestRun {
	return map[uuid.UUID]store.LatestRun{f.erroring: {Status: probe.StatusError, At: time.Now()}, f.passing: {Status: probe.StatusPass, At: time.Now()}}
}
func (f *fakeStore) HourlyCounts(context.Context, time.Time, int) map[uuid.UUID]map[int][2]int {
	return nil
}
func (f *fakeStore) SLOWindows(context.Context) []store.SLOWindow { return nil }

func TestErrorRunLooksNeitherHealthyNorFailing(t *testing.T) {
	h := newHarness(t)
	h.db.erroring = h.centralWatchTarget()
	code, body := h.do("GET", "/overview", h.session("viewer"), "")
	totals := body["totals"].(map[string]any)
	if code != 200 || totals["passing"] != 0.0 || totals["failing"] != 0.0 || totals["no_data"] != 1.0 {
		t.Fatalf("%d %v", code, totals)
	}
	if got := body["targets"].([]any)[0].(map[string]any)["latest_status"]; got != "error" {
		t.Fatalf("latest_status %v", got)
	}
}

func TestOverviewDoesNotCallAnUnmonitoredTargetHealthy(t *testing.T) {
	h := newHarness(t)
	id := h.centralWatchTarget()
	since := time.Now()
	target := h.db.targets[id]
	target.UnmonitoredSince = &since
	h.db.targets[id] = target
	h.db.passing = id
	_, body := h.do("GET", "/overview", h.session("viewer"), "")
	totals := body["totals"].(map[string]any)
	if totals["unmonitored"] != 1.0 || totals["passing"] != 0.0 || totals["no_data"] != 0.0 {
		t.Fatalf("%v", totals)
	}
	if body["targets"].([]any)[0].(map[string]any)["unmonitored_since"] == nil {
		t.Fatal("unmonitored_since is missing")
	}
}

func TestAgentAuthTellsAnOutageFromABadKey(t *testing.T) {
	h := newHarness(t)
	_, key := h.agent()
	for name, bad := range map[string]string{"missing": "", "malformed": "nope", "unknown or revoked": auth.AgentKeyPrefix + "gone"} {
		if code, _ := h.asAgent("POST", "/agent/v1/heartbeat", bad, ""); code != 401 {
			t.Errorf("%s key: %d", name, code)
		}
	}
	h.auth.agentErr = errors.New("dial tcp 10.0.0.5:5432: connection refused")
	code, body := h.asAgent("POST", "/agent/v1/heartbeat", key, "")
	if code != 503 || strings.Contains(fmt.Sprint(body), "10.0.0.5") {
		t.Fatalf("store down: %d %v", code, body)
	}
}
