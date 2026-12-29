package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/incident"
	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/store"
	"github.com/meridian-observability/meridian/internal/testdb"
)

// These integration tests run against a real PostgreSQL when
// MERIDIAN_TEST_DATABASE_URL is set (see internal/testdb); each test gets its
// own empty, migrated database.
func openTestStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	s, err := Open(ctx, testdb.Postgres(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s
}

// must and must2 unwrap a store call's result; Go only lets a multi-value
// call be the sole argument, so a failure panics, which fails the test.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newTarget(t *testing.T, s *Store, name string) probe.Target {
	t.Helper()
	return must(s.CreateTarget(context.Background(), name, "https://example.com", "rest"))
}

// oldTarget adds a target to a database that is not fully migrated.
func oldTarget(t *testing.T, s *Store, name string) (target probe.Target) {
	t.Helper()
	check(t, s.pg.QueryRow(context.Background(), `INSERT INTO targets(name,base_url,type) VALUES($1,'https://example.com','rest') RETURNING id`, name).Scan(&target.ID))
	return target
}

func newUser(t *testing.T, s *Store, email, role string) uuid.UUID {
	t.Helper()
	return must(s.CreateUser(context.Background(), email, "hash", role))
}

func TestOpenRejectsUnreachableDatabase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Open(ctx, "postgres://nobody:wrong@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"); err == nil {
		t.Fatal("Open must fail when the server is unreachable")
	}
}

func TestMigrateIsIdempotentAndSeedAdminKeepsPassword(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	check(t, s.Migrate(ctx))
	check(t, s.Ping(ctx))
	check(t, s.SeedAdmin(ctx, "admin@example.com", "first-password"))
	creds := must(s.CredentialsByEmail(ctx, "admin@example.com"))
	if creds.Role != "admin" || bcrypt.CompareHashAndPassword([]byte(creds.PasswordHash), []byte("first-password")) != nil {
		t.Fatalf("seeded admin: %+v", creds)
	}
	// A restart with a different configured password keeps the existing one
	// but restores the admin role.
	_, err := s.pg.Exec(ctx, `UPDATE users SET role='viewer' WHERE email='admin@example.com'`)
	check(t, err)
	check(t, s.SeedAdmin(ctx, "admin@example.com", "second-password"))
	creds = must(s.CredentialsByEmail(ctx, "admin@example.com"))
	if creds.Role != "admin" || bcrypt.CompareHashAndPassword([]byte(creds.PasswordHash), []byte("first-password")) != nil {
		t.Fatalf("re-seeded admin: %+v", creds)
	}
}

func TestUsersAndSessions(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	admin := newUser(t, s, "Admin@Example.com", "admin")
	op := newUser(t, s, "op@example.com", "operator")
	if _, err := s.CreateUser(ctx, "op@example.com", "hash", "viewer"); err == nil {
		t.Fatal("duplicate email must fail")
	}
	if _, err := s.CreateUser(ctx, "x@example.com", "hash", "superuser"); err == nil {
		t.Fatal("unknown role must fail")
	}
	if id, role := must2(s.UserByEmail(ctx, "admin@example.COM")); id != admin || role != "admin" {
		t.Fatalf("UserByEmail is case-insensitive: %v %s", id, role)
	}
	if id := must(s.UserIDByEmail(ctx, "OP@example.com")); id != op {
		t.Fatalf("UserIDByEmail: %v", id)
	}
	if _, err := s.UserIDByEmail(ctx, "nobody@example.com"); err == nil {
		t.Fatal("unknown email must fail")
	}
	if email, role := must2(s.UserEmailRole(ctx, op)); email != "op@example.com" || role != "operator" {
		t.Fatalf("UserEmailRole: %s %s", email, role)
	}
	if _, err := s.CredentialsByEmail(ctx, "admin@example.com"); err == nil {
		t.Fatal("login lookup is exact-match, as before")
	}
	users := must(s.ListUsers(ctx))
	if len(users) != 2 || users[0].Email != "Admin@Example.com" || users[1].Email != "op@example.com" {
		t.Fatalf("ListUsers ordered by email: %+v", users)
	}

	sid := must(s.CreateSession(ctx, op, time.Now().Add(time.Hour)))
	if email, role := must2(s.ActiveSessionUser(ctx, sid, op)); email != "op@example.com" || role != "operator" {
		t.Fatalf("ActiveSessionUser: %s %s", email, role)
	}
	if _, _, err := s.ActiveSessionUser(ctx, sid, admin); err == nil {
		t.Fatal("session must belong to the user")
	}
	s.TouchSession(ctx, sid)
	expired := must(s.CreateSession(ctx, op, time.Now().Add(-time.Minute)))
	if _, _, err := s.ActiveSessionUser(ctx, expired, op); err == nil {
		t.Fatal("expired session must be rejected")
	}
	if sessions := must(s.ListSessions(ctx, op.String())); len(sessions) != 2 {
		t.Fatalf("ListSessions: %+v", sessions)
	}
	if n := must(s.RevokeSession(ctx, sid, admin.String())); n != 0 {
		t.Fatal("cannot revoke another user's session")
	}
	if n := must(s.RevokeSession(ctx, sid, op.String())); n != 1 {
		t.Fatal("revoke own session")
	}
	if _, _, err := s.ActiveSessionUser(ctx, sid, op); err == nil {
		t.Fatal("revoked session must be rejected")
	}
	if n := must(s.RevokeUserSessions(ctx, op)); n != 1 {
		t.Fatalf("RevokeUserSessions revokes the remaining active session, got %d", n)
	}

	if n := must(s.DeleteUser(ctx, admin, admin)); n != 0 {
		t.Fatal("an admin cannot delete themselves")
	}
	if n := must(s.DeleteUser(ctx, op, admin)); n != 1 {
		t.Fatal("delete operator")
	}
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

func TestMFAAndRecoveryCodes(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	u := newUser(t, s, "u@example.com", "viewer")
	if _, err := s.MFASecret(ctx, u); err == nil {
		t.Fatal("no secret before setup")
	}
	check(t, s.StartMFASetup(ctx, u.String(), "enc:secret"))
	if on := must(s.MFAEnabled(ctx, u.String())); on {
		t.Fatal("setup alone must not enable MFA")
	}
	if _, err := s.EnabledMFASecret(ctx, u); err == nil {
		t.Fatal("EnabledMFASecret only returns enabled secrets")
	}
	if got := must(s.MFASecret(ctx, u)); got != "enc:secret" {
		t.Fatalf("MFASecret: %q", got)
	}
	check(t, s.EnableMFA(ctx, u, []string{"h1", "h2"}))
	if !must(s.MFAEnabled(ctx, u.String())) || must(s.EnabledMFASecret(ctx, u)) != "enc:secret" {
		t.Fatal("MFA should be enabled")
	}
	check(t, s.UseRecoveryCode(ctx, u, "h1"))
	if err := s.UseRecoveryCode(ctx, u, "h1"); err == nil {
		t.Fatal("a recovery code works once")
	}
	// Enabling again replaces the codes.
	check(t, s.EnableMFA(ctx, u, []string{"h3"}))
	if err := s.UseRecoveryCode(ctx, u, "h2"); err == nil {
		t.Fatal("old codes are replaced")
	}
	check(t, s.DisableMFA(ctx, u))
	if must(s.MFAEnabled(ctx, u.String())) {
		t.Fatal("MFA should be off")
	}
	if err := s.UseRecoveryCode(ctx, u, "h3"); err == nil {
		t.Fatal("codes are deleted when MFA is disabled")
	}
}

func TestPasswordReset(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	u := newUser(t, s, "u@example.com", "viewer")
	sid := must(s.CreateSession(ctx, u, time.Now().Add(time.Hour)))
	check(t, s.CreatePasswordReset(ctx, u, "first"))
	check(t, s.CreatePasswordReset(ctx, u, "second"))
	if err := s.ResetPassword(ctx, "first", "new"); !errors.Is(err, store.ErrResetTokenInvalid) {
		t.Fatalf("a newer reset invalidates older tokens: %v", err)
	}
	if err := s.ResetPassword(ctx, "unknown", "new"); !errors.Is(err, store.ErrResetTokenInvalid) {
		t.Fatalf("unknown token: %v", err)
	}
	check(t, s.ResetPassword(ctx, "second", "new-hash"))
	if err := s.ResetPassword(ctx, "second", "again"); !errors.Is(err, store.ErrResetTokenInvalid) {
		t.Fatalf("a token works once: %v", err)
	}
	if creds := must(s.CredentialsByEmail(ctx, "u@example.com")); creds.PasswordHash != "new-hash" {
		t.Fatalf("password not updated: %q", creds.PasswordHash)
	}
	if _, _, err := s.ActiveSessionUser(ctx, sid, u); err == nil {
		t.Fatal("a password reset revokes existing sessions")
	}
}

func TestAPITokensAndAudit(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	admin := newUser(t, s, "a@example.com", "admin")
	target := newTarget(t, s, "api")
	past := time.Now().Add(-time.Hour)
	scoped := must(s.CreateAPIToken(ctx, "ci", "hash-1", &target.ID, []string{"gates:run"}, nil, admin.String()))
	must(s.CreateAPIToken(ctx, "old", "hash-2", nil, []string{"probes:run"}, &past, ""))
	tok := must(s.ActiveAPIToken(ctx, "hash-1"))
	if tok.ID != scoped || tok.Name != "ci" || *tok.TargetID != target.ID || tok.Scopes[0] != "gates:run" {
		t.Fatalf("ActiveAPIToken: %+v", tok)
	}
	if _, err := s.ActiveAPIToken(ctx, "hash-2"); err == nil {
		t.Fatal("expired token must be rejected")
	}
	s.TouchAPIToken(ctx, scoped)
	list := must(s.ListAPITokens(ctx))
	if len(list) != 2 || list[1].LastUsedAt == nil {
		t.Fatalf("ListAPITokens newest first with last use: %+v", list)
	}
	if n := must(s.RevokeAPIToken(ctx, scoped)); n != 1 {
		t.Fatal("revoke")
	}
	if n := must(s.RevokeAPIToken(ctx, scoped)); n != 0 {
		t.Fatal("revoking twice changes nothing")
	}
	if _, err := s.ActiveAPIToken(ctx, "hash-1"); err == nil {
		t.Fatal("revoked token must be rejected")
	}

	s.RecordAudit(ctx, admin.String(), "a@example.com", "target.created", "target", target.ID.String(), "Created a target")
	s.RecordAudit(ctx, "", "system", "operations.retention_run", "operations", "", "Ran cleanup")
	s.RecordAudit(ctx, "not-a-uuid", "x", "bad", "x", "", "ignored") // failures never break the caller
	events := must(s.ListAuditEvents(ctx))
	if len(events) != 2 || events[0].Action != "operations.retention_run" || events[0].ResourceID != nil || *events[1].ResourceID != target.ID.String() {
		t.Fatalf("ListAuditEvents: %+v", events)
	}
}

func TestTargetLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	created := newTarget(t, s, "Payments")
	if _, err := s.CreateTarget(ctx, "PAYMENTS", "https://example.com", "rest"); !errors.Is(err, store.ErrDuplicateTargetName) {
		t.Fatalf("duplicate name: got %v", err)
	}
	if _, err := s.CreateTarget(ctx, "soap", "https://example.com", "soap"); err == nil || errors.Is(err, store.ErrDuplicateTargetName) {
		t.Fatalf("invalid type is a database error: %v", err)
	}
	if got := must(s.Target(ctx, created.ID)); got.Name != "Payments" || got.Type != "rest" {
		t.Fatalf("Target: %+v", got)
	}
	if _, err := s.Target(ctx, uuid.New()); err == nil {
		t.Fatal("missing target")
	}
	newTarget(t, s, "Search")
	if list := must(s.ListTargets(ctx)); len(list) != 2 || list[0].Name != "Search" {
		t.Fatalf("ListTargets newest first: %+v", list)
	}
	updated, agentID, err := s.SetSchedule(ctx, created.ID, 60)
	if err != nil || updated.ScheduleIntervalSeconds != 60 || agentID != nil {
		t.Fatalf("SetSchedule: %+v %v %v", updated, agentID, err)
	}
	if _, _, err := s.SetSchedule(ctx, created.ID, 10); err == nil {
		t.Fatal("intervals under 30s are rejected by the schema")
	}
	sched := must(s.ScheduledTargets(ctx))
	if len(sched) != 1 || sched[0].TargetID != created.ID || sched[0].Interval != time.Minute {
		t.Fatalf("ScheduledTargets: %+v", sched)
	}
	paused := must(s.PauseTarget(ctx, created.ID))
	if paused.ScheduleIntervalSeconds != 0 || len(must(s.ScheduledTargets(ctx))) != 0 {
		t.Fatal("pause")
	}
	if _, err := s.PauseTarget(ctx, uuid.New()); err == nil {
		t.Fatal("pause missing target")
	}

	// A target with runs and an incident can still be deleted.
	run := must(s.StartRun(ctx, created.ID, "manual", time.Now()))
	newIncident(t, s, incident.Attribution{TargetID: created.ID, RunID: run, Layer: 1, Class: "network"})
	if !must(s.DeleteTarget(ctx, created.ID)) {
		t.Fatal("delete")
	}
	if must(s.DeleteTarget(ctx, created.ID)) {
		t.Fatal("second delete should report not found")
	}
}

func TestRunsResultsAndBaselines(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	if _, found, err := s.Baseline(ctx, tg.ID); err != nil || found {
		t.Fatalf("no baseline yet: %v %v", found, err)
	}
	check(t, s.SaveBaseline(ctx, tg.ID, map[string]string{"id": "string"}))
	shape, found, err := s.Baseline(ctx, tg.ID)
	if err != nil || !found || shape["id"] != "string" {
		t.Fatalf("Baseline: %v %v %v", shape, found, err)
	}
	if err := s.SaveBaseline(ctx, tg.ID, map[string]string{}); err == nil {
		t.Fatal("the first baseline is kept")
	}

	started := time.Now().UTC().Add(-time.Minute)
	runID := must(s.StartRun(ctx, tg.ID, "manual", started))
	check(t, s.SaveResult(ctx, runID, probe.LayerResult{Layer: 2, Status: "fail", LatencyMS: 12, ErrorMessage: "401", CheckedAt: started, Diagnostics: &probe.Diagnostics{ExpectedStatus: 200, ActualStatus: 401}}))
	check(t, s.SaveResult(ctx, runID, probe.LayerResult{Layer: 1, Status: "pass", LatencyMS: 5, CheckedAt: started}))
	if err := s.SaveResult(ctx, runID, probe.LayerResult{Layer: 9, Status: "pass", CheckedAt: started}); err == nil {
		t.Fatal("layer outside 1-4 is rejected")
	}
	check(t, s.FinishRun(ctx, runID, time.Now().UTC(), "fail"))
	run := must(s.Run(ctx, runID))
	if run.OverallStatus != "fail" || len(run.Results) != 2 || run.Results[0].Layer != 1 || run.Results[1].Diagnostics == nil || run.Results[1].Diagnostics.ActualStatus != 401 {
		t.Fatalf("Run: %+v", run)
	}
	later := started.Add(30 * time.Second)
	empty := must(s.InsertCompletedRun(ctx, tg.ID, "agent:x", later, later, "pass"))
	if r := must(s.Run(ctx, empty)); r.Results != nil || r.OverallStatus != "pass" {
		t.Fatalf("run without results: %+v", r)
	}
	if _, err := s.Run(ctx, uuid.New()); err == nil {
		t.Fatal("missing run")
	}
	runs := must(s.ListRuns(ctx, tg.ID))
	if len(runs) != 2 || runs[0].ID != empty || len(runs[0].Results) != 0 {
		t.Fatalf("ListRuns newest first: %+v", runs)
	}
	if failed := runs[1].Results; len(failed) != 1 || failed[0].Layer != 2 || failed[0].Status != "fail" || failed[0].ErrorMessage != "401" {
		t.Fatalf("ListRuns says what failed: %+v", failed)
	}

	// A run in progress has no finish time. It must not hide the older ones.
	running := must(s.StartRun(ctx, tg.ID, "manual", later.Add(time.Second)))
	if runs := must(s.ListRuns(ctx, tg.ID)); len(runs) != 3 || runs[0].ID != running || !runs[0].FinishedAt.IsZero() || runs[1].FinishedAt.IsZero() {
		t.Fatalf("ListRuns with a run in progress: %+v", runs)
	}
	inProgress := must(s.Run(ctx, running))
	if raw := string(must(json.Marshal(inProgress))); inProgress.OverallStatus != "running" || strings.Contains(raw, "finished_at") {
		t.Fatalf("run in progress: %s", raw)
	}
}

func TestDeploymentsAndIncidents(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	check(t, s.RecordDeployment(ctx, tg.ID, "v2", "ci", time.Now().Add(-5*time.Minute), "github", "d-new"))
	check(t, s.RecordDeployment(ctx, tg.ID, "v2-dup", "ci", time.Now(), "github", "d-new")) // repeated delivery ignored
	e := must(s.AttributionEvidence(ctx, tg.ID, time.Now()))
	if len(e.Deployments) != 1 || e.Deployments[0].Version != "v2" {
		t.Fatalf("a repeated delivery is ignored: %+v", e.Deployments)
	}
	dep := e.Deployments[0]

	run := must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
	causes := incident.Score(incident.Evidence{Layer: 3, At: time.Now(), Deployments: e.Deployments})
	a := incident.Attribution{TargetID: tg.ID, RunID: run, Layer: 3, Class: "contract", DeployID: &dep.ID, DeployDeltaMins: 5, Causes: causes}
	id := newIncident(t, s, a)
	a.RunID = must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
	if again := newIncident(t, s, a); again != id {
		t.Fatalf("a repeat failure stays on the open incident: %v %v", id, again)
	}
	list := must(s.ListIncidents(ctx))
	if len(list) != 1 || list[0].TargetName != "api" || list[0].FailureCount != 2 || *list[0].NearestDeployID != dep.ID || list[0].Status != "open" {
		t.Fatalf("ListIncidents: %+v", list)
	}
	if !reflect.DeepEqual(list[0].Causes, causes) || list[0].Causes[0].Kind != incident.KindDeployment || *list[0].Causes[0].DeploymentID != dep.ID {
		t.Fatalf("causes round-trip through the database: %+v", list[0].Causes)
	}
	if n := must(s.AcknowledgeIncident(ctx, id, "sam", "looking")); n != 1 {
		t.Fatal("acknowledge")
	}
	if n := must(s.ResolveIncident(ctx, id, "fixed")); n != 1 {
		t.Fatal("resolve")
	}
	if n := must(s.AcknowledgeIncident(ctx, id, "sam", "")); n != 0 {
		t.Fatal("a resolved incident cannot be acknowledged")
	}
	if n := must(s.ResolveIncident(ctx, id, "")); n != 0 {
		t.Fatal("resolving twice changes nothing")
	}
	got := must(s.ListIncidents(ctx))[0]
	if got.Status != "resolved" || *got.Owner != "sam" || *got.ResolutionNote != "fixed" || got.ResolvedAt == nil {
		t.Fatalf("resolved incident: %+v", got)
	}

	run = must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
	second := newIncident(t, s, incident.Attribution{TargetID: tg.ID, RunID: run, Layer: 1, Class: "network"})
	pass := must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
	check(t, s.ResolveOpenIncidents(ctx, tg.ID, pass, time.Now()))
	for _, i := range must(s.ListIncidents(ctx)) {
		if i.Status != "resolved" {
			t.Fatalf("ResolveOpenIncidents should resolve %v: %+v", second, i)
		}
	}
}

// newIncident records a failure whose run is not on an incident yet.
func newIncident(t *testing.T, s *Store, a incident.Attribution) uuid.UUID {
	t.Helper()
	id, _, recorded, err := s.UpsertIncident(context.Background(), a)
	if err != nil || !recorded {
		t.Fatalf("UpsertIncident: recorded=%v err=%v", recorded, err)
	}
	return id
}

func TestConcurrentFailuresShareOneIncident(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	const n = 20
	var wg sync.WaitGroup
	counts := make(chan int, n)
	for range n {
		run := must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, count, recorded, err := s.UpsertIncident(ctx, incident.Attribution{TargetID: tg.ID, RunID: run, Layer: 3, Class: "contract"})
			if err != nil || !recorded {
				t.Errorf("recorded=%v err=%v", recorded, err)
			}
			counts <- count
		}()
	}
	wg.Wait()
	if list := must(s.ListIncidents(ctx)); len(list) != 1 || list[0].FailureCount != n {
		t.Fatalf("want one incident with %d failures: %+v", n, list)
	}
	close(counts)
	var got []int
	for c := range counts {
		got = append(got, c)
	}
	slices.Sort(got)
	for i, c := range got {
		if c != i+1 {
			t.Fatalf("every failure must get its own number from 1 to %d: %v", n, got)
		}
	}
}

func TestConcurrentRepeatsOfOneRunAreCountedOnce(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	a := incident.Attribution{TargetID: tg.ID, RunID: must(s.StartRun(ctx, tg.ID, "manual", time.Now())), Layer: 3, Class: "contract"}
	var wg sync.WaitGroup
	var recordedTimes atomic.Int32
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, recorded, err := s.UpsertIncident(ctx, a)
			if err != nil {
				t.Error(err)
			}
			if recorded {
				recordedTimes.Add(1)
			}
		}()
	}
	wg.Wait()
	if list := must(s.ListIncidents(ctx)); recordedTimes.Load() != 1 || len(list) != 1 || list[0].FailureCount != 1 {
		t.Fatalf("recorded %d times: %+v", recordedTimes.Load(), list)
	}
}

func TestFailureOnAcknowledgedIncidentStaysOnIt(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	a := incident.Attribution{TargetID: tg.ID, RunID: must(s.StartRun(ctx, tg.ID, "manual", time.Now())), Layer: 3, Class: "contract"}
	id := newIncident(t, s, a)
	if n := must(s.AcknowledgeIncident(ctx, id, "sam", "looking")); n != 1 {
		t.Fatal("acknowledge")
	}
	a.RunID = must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
	newIncident(t, s, a)
	list := must(s.ListIncidents(ctx))
	if len(list) != 1 || list[0].ID != id || list[0].RunID != a.RunID || list[0].Status != "acknowledged" || *list[0].Owner != "sam" || list[0].FailureCount != 2 {
		t.Fatalf("ListIncidents: %+v", list)
	}
}

func TestSameRunIsCountedOnce(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	a := incident.Attribution{TargetID: tg.ID, RunID: must(s.StartRun(ctx, tg.ID, "manual", time.Now())), Layer: 3, Class: "contract"}
	id := newIncident(t, s, a)
	repeat := func() {
		t.Helper()
		got, count, recorded, err := s.UpsertIncident(ctx, a)
		if err != nil || recorded || count != 0 || got != id {
			t.Fatalf("repeated run: %v recorded=%v err=%v", got, recorded, err)
		}
		if list := must(s.ListIncidents(ctx)); len(list) != 1 || list[0].FailureCount != 1 {
			t.Fatalf("ListIncidents: %+v", list)
		}
	}
	repeat()
	if n := must(s.ResolveIncident(ctx, id, "fixed")); n != 1 {
		t.Fatal("resolve")
	}
	repeat()
}

func TestEachRunChangesIncidentsOnce(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	target := scenarioTarget(t, s, "Checkout")
	now := time.Now()
	failure := func(at time.Time) incident.Attribution {
		return incident.Attribution{TargetID: target, RunID: insertScenario(t, s, scenarioRun(target, "fail", at), true), Layer: 3, Class: "contract"}
	}
	// An incident step that fails leaves no marker, so a resend can repeat it.
	newer := failure(now)
	broken, noDeploy := newer, uuid.New()
	broken.DeployID = &noDeploy
	if _, _, _, err := s.UpsertIncident(ctx, broken); err == nil {
		t.Fatal("an unknown deployment must be refused")
	}
	id := newIncident(t, s, newer)
	// An older failure takes over the incident; the newer one is not counted again.
	newIncident(t, s, failure(now.Add(-time.Second)))
	if _, count, recorded, err := s.UpsertIncident(ctx, newer); err != nil || recorded || count != 0 {
		t.Fatalf("repeat: count=%d recorded=%v err=%v", count, recorded, err)
	}
	if list := must(s.ListIncidents(ctx)); len(list) != 1 || list[0].ID != id || list[0].FailureCount != 2 {
		t.Fatalf("ListIncidents: %+v", list)
	}
	// A repeated pass does not resolve an incident opened after it was recorded.
	pass := insertScenario(t, s, scenarioRun(target, "pass", now), true)
	check(t, s.ResolveOpenIncidents(ctx, target, pass, now))
	second := newIncident(t, s, failure(now))
	check(t, s.ResolveOpenIncidents(ctx, target, pass, now))
	for _, i := range must(s.ListIncidents(ctx)) {
		if want := map[bool]string{true: "open", false: "resolved"}[i.ID == second]; i.Status != want {
			t.Fatalf("incident %v is %s, want %s", i.ID, i.Status, want)
		}
	}
}

func TestSlowClockDoesNotMoveIncidentTimesBack(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	target := scenarioTarget(t, s, "Checkout")
	hourAgo := time.Now().Add(-time.Hour)
	newIncident(t, s, incident.Attribution{TargetID: target, RunID: insertScenario(t, s, scenarioRun(target, "fail", hourAgo), true), Layer: 3, Class: "contract"})
	before := must(s.ListIncidents(ctx))[0]
	pass := insertScenario(t, s, scenarioRun(target, "pass", hourAgo.Add(time.Minute)), true)
	check(t, s.ResolveOpenIncidents(ctx, target, pass, hourAgo.Add(time.Minute)))
	got := must(s.ListIncidents(ctx))[0]
	if got.Status != "resolved" || got.ResolvedAt == nil || !got.ResolvedAt.Equal(got.FirstSeenAt) || !got.LastSeenAt.Equal(before.LastSeenAt) {
		t.Fatalf("before %+v, resolved %+v", before, got)
	}
}

func TestScheduledTargetsSkipCentralWatch(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	cw := must(s.CreateTarget(ctx, "Checkout", "", probe.TypeCentralWatch))
	// A restart re-runs every migration with this row stored.
	check(t, s.Migrate(ctx))
	if _, _, err := s.SetSchedule(ctx, cw.ID, 60); err != nil {
		t.Fatal(err)
	}
	if got := must(s.ScheduledTargets(ctx)); len(got) != 0 {
		t.Fatalf("scheduled: %+v", got)
	}

	// agent_id names a live agent only.
	agent := must(s.CreateAgent(ctx, "cw", "cw-hash"))
	must(s.AssignAgent(ctx, cw.ID, &agent))
	if got := must(s.Target(ctx, cw.ID)); got.AgentID == nil || *got.AgentID != agent {
		t.Fatalf("assigned: %+v", got)
	}
	if list := must(s.ListTargets(ctx)); len(list) != 1 || list[0].AgentID == nil {
		t.Fatalf("list: %+v", list)
	}
	must(s.RevokeAgent(ctx, agent))
	if got := must(s.Target(ctx, cw.ID)); got.AgentID != nil {
		t.Fatalf("revoked agent: %+v", got)
	}
	// Revoking leaves the assignment itself in place.
	if _, agentID, err := s.SetSchedule(ctx, cw.ID, 60); err != nil || agentID == nil {
		t.Fatalf("SetSchedule: %v %v", agentID, err)
	}
}

func TestMigrationMergesDuplicateIncidents(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, testdb.Postgres(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(s.Close)
	for _, name := range []string{"001_initial.sql", "002_attribution.sql"} {
		_, err := s.pg.Exec(ctx, string(must(migrations.ReadFile("migrations/"+name))))
		check(t, err)
	}
	tg := oldTarget(t, s, "api")
	insert := func(status string, layer int, age time.Duration) uuid.UUID {
		t.Helper()
		run := must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
		var id uuid.UUID
		check(t, s.pg.QueryRow(ctx, `INSERT INTO incidents(target_id,run_id,failed_layer,attributed_to,status,last_seen_at) VALUES($1,$2,$3,'contract',$4,$5) RETURNING id`, tg.ID, run, layer, status, time.Now().Add(-age)).Scan(&id))
		return id
	}
	acknowledge := func(id uuid.UUID, owner string, age time.Duration) {
		t.Helper()
		_, err := s.pg.Exec(ctx, `UPDATE incidents SET owner=$2,acknowledged_at=$3,acknowledgement_note=$2||' is looking' WHERE id=$1`, id, owner, time.Now().Add(-age))
		check(t, err)
	}
	// The most recently acknowledged duplicate is not the most recently seen.
	older := insert("acknowledged", 3, time.Hour)
	acknowledge(older, "sam", 2*time.Hour)
	oldest := insert("acknowledged", 3, 3*time.Hour)
	acknowledge(oldest, "alex", 4*time.Hour)
	newer := insert("open", 3, time.Minute)
	otherLayer := insert("open", 1, time.Hour)

	check(t, s.Migrate(ctx))
	check(t, s.Migrate(ctx))

	list := must(s.ListIncidents(ctx))
	if len(list) != 4 {
		t.Fatalf("duplicates are resolved, not deleted: %+v", list)
	}
	for _, i := range list {
		switch i.ID {
		case older, oldest:
			if i.Status != "resolved" || i.ResolvedAt == nil || i.ResolutionNote == nil || *i.ResolutionNote != "Merged into a newer incident for the same failure" {
				t.Fatalf("older duplicate: %+v", i)
			}
		case newer:
			if i.Status != "acknowledged" || i.Owner == nil || *i.Owner != "sam" || i.AcknowledgedAt == nil || i.AcknowledgementNote == nil || *i.AcknowledgementNote != "sam is looking" {
				t.Fatalf("the survivor keeps the latest acknowledgement: %+v", i)
			}
		case otherLayer:
			if i.Status != "open" || i.Owner != nil {
				t.Fatalf("unrelated incident: %+v", i)
			}
		}
	}
}

func TestAlertRulesAndDeliveries(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	first := must(s.CreateAlertRule(ctx, tg.ID, "pager", 1, "enc:v1:abc", "ops@example.com", true))
	must(s.CreateAlertRule(ctx, tg.ID, "legacy", 3, "https://hooks.example.com/x", "", true))
	must(s.CreateAlertRule(ctx, tg.ID, "off", 1, "enc:v1:def", "", false))
	if _, err := s.CreateAlertRule(ctx, uuid.New(), "orphan", 1, "x", "", true); err == nil {
		t.Fatal("rule for a missing target")
	}
	if rules := must(s.RulesForFailure(ctx, tg.ID, 1)); len(rules) != 1 || rules[0].ID != first || *rules[0].EmailTo != "ops@example.com" {
		t.Fatalf("RulesForFailure counts only enabled rules at their threshold: %+v", rules)
	}
	if rules := must(s.RulesForFailure(ctx, tg.ID, 2)); len(rules) != 0 {
		t.Fatalf("no rule at threshold 2: %+v", rules)
	}
	if r := must(s.Rule(ctx, first)); r.Name != "pager" || r.Webhook != "enc:v1:abc" {
		t.Fatalf("Rule: %+v", r)
	}
	if _, err := s.Rule(ctx, uuid.New()); err == nil {
		t.Fatal("missing rule")
	}
	plain := must(s.PlaintextWebhookRules(ctx))
	if len(plain) != 1 || plain[0].Webhook != "https://hooks.example.com/x" {
		t.Fatalf("PlaintextWebhookRules: %+v", plain)
	}
	check(t, s.SetRuleWebhook(ctx, plain[0].ID, "enc:v1:xyz"))
	if len(must(s.PlaintextWebhookRules(ctx))) != 0 {
		t.Fatal("all webhooks encrypted")
	}
	if rules := must(s.ListAlertRules(ctx)); len(rules) != 3 || rules[0].Name != "off" || rules[0].Enabled {
		t.Fatalf("ListAlertRules newest first: %+v", rules)
	}

	run := must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
	inc := newIncident(t, s, incident.Attribution{TargetID: tg.ID, RunID: run, Layer: 1, Class: "network"})
	s.RecordDelivery(ctx, alert.Delivery{RuleID: first, IncidentID: &inc, Channel: "webhook", Status: "failed", Attempt: 1, ResponseStatus: 500, Message: "server error"})
	s.RecordDelivery(ctx, alert.Delivery{RuleID: first, Channel: "email", Status: "sent", Attempt: 1})
	deliveries := must(s.ListAlertDeliveries(ctx, first))
	if len(deliveries) != 2 {
		t.Fatalf("ListAlertDeliveries: %+v", deliveries)
	}
	for _, d := range deliveries {
		switch d.Channel {
		case "webhook":
			if *d.ResponseStatus != 500 || *d.ErrorMessage != "server error" || *d.IncidentID != inc {
				t.Fatalf("webhook delivery: %+v", d)
			}
		case "email":
			if d.ResponseStatus != nil || d.ErrorMessage != nil || d.IncidentID != nil {
				t.Fatalf("zero status and empty message are stored as NULL: %+v", d)
			}
		}
	}
	if n := must(s.DeleteAlertRule(ctx, first)); n != 1 {
		t.Fatal("delete rule")
	}
	if n := must(s.DeleteAlertRule(ctx, first)); n != 0 {
		t.Fatal("delete twice")
	}
}

func TestAgentsAndWorkflows(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "internal")
	agent := must(s.CreateAgent(ctx, "edge", "key-hash"))
	if _, err := s.CreateAgent(ctx, "edge", "other-hash"); err == nil {
		t.Fatal("agent names are unique")
	}
	if got := must(s.ActiveAgentID(ctx, "key-hash")); got != agent {
		t.Fatalf("ActiveAgentID: %v", got)
	}
	if !must(s.AgentActive(ctx, agent)) || must(s.AgentActive(ctx, uuid.New())) {
		t.Fatal("AgentActive")
	}
	if _, _, err := s.SetSchedule(ctx, tg.ID, 60); err != nil {
		t.Fatal(err)
	}
	if interval := must(s.AssignAgent(ctx, tg.ID, &agent)); interval != 60 {
		t.Fatalf("AssignAgent returns the interval: %d", interval)
	}
	if _, err := s.AssignAgent(ctx, uuid.New(), &agent); err == nil {
		t.Fatal("assign to a missing target")
	}
	if len(must(s.ScheduledTargets(ctx))) != 0 {
		t.Fatal("agent-run targets are not scheduled by the server")
	}
	if !must(s.TargetAssignedTo(ctx, tg.ID, agent)) || must(s.TargetAssignedTo(ctx, tg.ID, uuid.New())) {
		t.Fatal("TargetAssignedTo")
	}
	if _, agentID, err := s.SetSchedule(ctx, tg.ID, 120); err != nil || agentID == nil || *agentID != agent {
		t.Fatalf("SetSchedule reports the agent: %v %v", agentID, err)
	}
	if ts := must(s.AgentTargets(ctx, agent)); len(ts) != 1 || ts[0].ID != tg.ID {
		t.Fatalf("AgentTargets: %+v", ts)
	}
	s.TouchAgent(ctx, agent)
	agents := must(s.ListAgents(ctx))
	if len(agents) != 1 || agents[0].AssignedTargets != 1 || agents[0].LastSeenAt == nil {
		t.Fatalf("ListAgents: %+v", agents)
	}
	must(s.AssignAgent(ctx, tg.ID, nil))
	if n := must(s.RevokeAgent(ctx, agent)); n != 1 {
		t.Fatal("revoke")
	}
	if n := must(s.RevokeAgent(ctx, agent)); n != 0 {
		t.Fatal("revoke twice")
	}
	for _, hash := range []string{"key-hash", "unknown"} {
		if _, err := s.ActiveAgentID(ctx, hash); err != auth.ErrRevokedAgentKey {
			t.Fatalf("revoked or unknown agent key: %v", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.ActiveAgentID(canceled, "key-hash"); err == nil || errors.Is(err, auth.ErrRevokedAgentKey) {
		t.Fatalf("failed lookup: %v", err)
	}

	wf := must(s.CreateWorkflow(ctx, tg.ID, "login", []byte(`[{"path":"/login"}]`)))
	if _, err := s.CreateWorkflow(ctx, uuid.New(), "x", []byte(`[]`)); err == nil {
		t.Fatal("workflow for a missing target")
	}
	if list := must(s.ListWorkflows(ctx)); len(list) != 1 || list[0].TargetName != "internal" || !strings.Contains(string(list[0].Steps), "/login") {
		t.Fatalf("ListWorkflows: %+v", list)
	}
	targetID, steps, err := s.Workflow(ctx, wf)
	if err != nil || targetID != tg.ID || !strings.Contains(string(steps), "/login") {
		t.Fatalf("Workflow: %v %s %v", targetID, steps, err)
	}
	s.RecordWorkflowRun(ctx, wf, time.Now(), time.Now(), "pass", []byte(`[]`))
	var runs int
	check(t, s.pg.QueryRow(ctx, `SELECT count(*) FROM transaction_runs WHERE workflow_id=$1`, wf).Scan(&runs))
	if runs != 1 {
		t.Fatalf("RecordWorkflowRun stored %d runs", runs)
	}
	if n := must(s.DeleteWorkflow(ctx, wf)); n != 1 {
		t.Fatal("delete workflow")
	}
	if n := must(s.DeleteWorkflow(ctx, wf)); n != 0 {
		t.Fatal("delete twice")
	}
}

// seedRun records a finished run with one result per layer status given.
func seedRun(t *testing.T, s *Store, target uuid.UUID, at time.Time, status string, latency int, layerStatus ...string) {
	t.Helper()
	ctx := context.Background()
	id := must(s.InsertCompletedRun(ctx, target, "manual", at, at, status))
	for i, ls := range layerStatus {
		check(t, s.SaveResult(ctx, id, probe.LayerResult{Layer: i + 1, Status: ls, LatencyMS: latency, CheckedAt: at}))
	}
}

func TestAnalytics(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	a := newTarget(t, s, "alpha")
	b := newTarget(t, s, "beta")
	now := time.Now().UTC()
	seedRun(t, s, a.ID, now.Add(-10*time.Minute), "pass", 10, "pass", "pass") // run latency 20
	seedRun(t, s, a.ID, now.Add(-90*time.Minute), "fail", 30, "pass", "fail") // run latency 60
	seedRun(t, s, a.ID, now.Add(-30*time.Hour), "pass", 100, "pass")          // outside 24h
	seedRun(t, s, b.ID, now.Add(-20*time.Minute), "fail", 5, "fail", "skip")  // run latency 10
	must(s.StartRun(ctx, b.ID, "manual", now.Add(-time.Minute)))              // still running

	stats := must(s.WindowStats(ctx, 24))
	if len(stats) != 2 || stats[0].Name != "alpha" {
		t.Fatalf("WindowStats ordered by name: %+v", stats)
	}
	if st := stats[0]; st.Runs != 2 || st.Passed != 1 || st.Failed != 1 || st.UptimePercent != 50 || st.AverageLatencyMS != 40 {
		t.Fatalf("alpha 24h: %+v", st)
	}
	if st := stats[1]; st.Runs != 2 || st.Failed != 1 || st.Passed != 0 {
		t.Fatalf("beta 24h counts the running run: %+v", st)
	}
	if st := must(s.WindowStats(ctx, 168))[0]; st.Runs != 3 {
		t.Fatalf("alpha 7d: %+v", st)
	}

	if meta := s.TargetSummaries(ctx); len(meta) != 2 || meta[a.ID].BaseURL != "https://example.com" {
		t.Fatalf("TargetSummaries: %+v", meta)
	}
	latest := s.LatestRuns(ctx)
	if latest[a.ID].Status != "pass" || latest[b.ID].Status != "fail" {
		t.Fatalf("LatestRuns ignores running runs: %+v", latest)
	}
	hourly := s.HourlyCounts(ctx, now, 24)
	if hourly[a.ID][0] != [2]int{1, 0} || hourly[a.ID][1] != [2]int{0, 1} || hourly[b.ID][0] != [2]int{0, 1} {
		t.Fatalf("HourlyCounts: %+v", hourly)
	}

	points := must(s.Trends(ctx, "hour", 24, ""))
	total := 0
	for _, p := range points {
		total += p.Total
	}
	if total != 4 {
		t.Fatalf("Trends over all targets: %+v", points)
	}
	if pts := must(s.Trends(ctx, "day", 168, a.ID.String())); sumTotals(pts) != 3 {
		t.Fatalf("Trends for one target: %+v", pts)
	}
	layers := must(s.LayerFailures(ctx, 24, ""))
	if layers[1] != 1 || layers[2] != 1 || layers[3] != 0 || layers[4] != 0 {
		t.Fatalf("LayerFailures: %+v", layers)
	}
	if l := must(s.LayerFailures(ctx, 24, a.ID.String())); l[1] != 0 || l[2] != 1 {
		t.Fatalf("LayerFailures for one target: %+v", l)
	}

	if _, _, err := s.SLO(ctx, a.ID); err == nil {
		t.Fatal("no SLO yet")
	}
	check(t, s.UpsertSLO(ctx, a.ID, 99.5, 24))
	check(t, s.UpsertSLO(ctx, a.ID, 99.9, 168))
	if pct, window := must2(s.SLO(ctx, a.ID)); pct != 99.9 || window != 168 {
		t.Fatalf("SLO: %v %d", pct, window)
	}
	if err := s.UpsertSLO(ctx, a.ID, 100, 24); err == nil {
		t.Fatal("100% is rejected by the schema")
	}
	if total, passed := s.RunCounts(ctx, a.ID, 168); total != 3 || passed != 2 {
		t.Fatalf("RunCounts: %d %d", total, passed)
	}
	windows := s.SLOWindows(ctx)
	if len(windows) != 1 || windows[0].TargetID != a.ID || windows[0].Total != 3 || windows[0].Passed != 2 || windows[0].WindowHours != 168 {
		t.Fatalf("SLOWindows: %+v", windows)
	}

	agent := must(s.CreateAgent(ctx, "edge", "k"))
	must(s.CreateAlertRule(ctx, a.ID, "on", 1, "enc:v1:x", "", true))
	must(s.CreateAlertRule(ctx, a.ID, "off", 1, "enc:v1:x", "", false))
	if c := s.OperationsCounts(ctx); c.Targets != 2 || c.EnabledAlertRules != 1 || c.ActiveAgents != 1 {
		t.Fatalf("OperationsCounts: %+v (agent %v)", c, agent)
	}
}

func sumTotals(points []store.TrendPoint) int {
	n := 0
	for _, p := range points {
		n += p.Total
	}
	return n
}

func TestCleanupRetention(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "api")
	u := newUser(t, s, "u@example.com", "viewer")
	old := time.Now().Add(-100 * 24 * time.Hour)
	oldRun := must(s.InsertCompletedRun(ctx, tg.ID, "manual", old, old, "fail"))
	newIncident(t, s, incident.Attribution{TargetID: tg.ID, RunID: oldRun, Layer: 1, Class: "network"})
	seedRun(t, s, tg.ID, time.Now(), "pass", 1, "pass")
	must(s.CreateSession(ctx, u, old))
	must(s.CreateSession(ctx, u, time.Now().Add(time.Hour)))
	s.RecordAudit(ctx, "", "system", "a", "x", "", "kept")
	_, err := s.pg.Exec(ctx, `INSERT INTO audit_events(actor_email,action,resource_type,summary,created_at) VALUES('system','old','x','old',$1)`, old)
	check(t, err)

	check(t, s.CleanupRetention(ctx, 90))
	if runs := must(s.ListRuns(ctx, tg.ID)); len(runs) != 1 {
		t.Fatalf("old runs deleted: %+v", runs)
	}
	if len(must(s.ListIncidents(ctx))) != 0 {
		t.Fatal("incidents of deleted runs are deleted")
	}
	if len(must(s.ListSessions(ctx, u.String()))) != 1 {
		t.Fatal("long-expired sessions deleted")
	}
	if ev := must(s.ListAuditEvents(ctx)); len(ev) != 1 || ev[0].Summary != "kept" {
		t.Fatalf("old audit events deleted: %+v", ev)
	}
}

func TestAttributionEvidence(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tg := newTarget(t, s, "checkout")
	at := time.Now().UTC().Truncate(time.Second)

	e := must(s.AttributionEvidence(ctx, tg.ID, at))
	if len(e.Deployments) != 0 || e.OthersFailing != 0 || e.OthersActive != 0 {
		t.Fatalf("empty history: %+v", e)
	}

	// Deployment history: v1 has no run before it; the target passed before
	// v2 and once between v2 and v3; it failed just before v3; v-old is
	// outside the lookback and v-future is after the failure.
	check(t, s.RecordDeployment(ctx, tg.ID, "v-old", "ci", at.Add(-25*time.Hour), "github", "old"))
	check(t, s.RecordDeployment(ctx, tg.ID, "v1", "", at.Add(-3*time.Hour), "github", "d1"))
	seedRun(t, s, tg.ID, at.Add(-2*time.Hour), "pass", 1, "pass")
	check(t, s.RecordDeployment(ctx, tg.ID, "v2", "alice", at.Add(-90*time.Minute), "github", "d2"))
	seedRun(t, s, tg.ID, at.Add(-80*time.Minute), "pass", 1, "pass")
	seedRun(t, s, tg.ID, at.Add(-20*time.Minute), "fail", 1, "fail")
	check(t, s.RecordDeployment(ctx, tg.ID, "v3", "ci", at.Add(-10*time.Minute), "github", "d3"))
	must(s.StartRun(ctx, tg.ID, "manual", at.Add(-time.Minute))) // still running: ignored
	check(t, s.RecordDeployment(ctx, tg.ID, "v-future", "ci", at.Add(time.Hour), "github", "future"))

	e = must(s.AttributionEvidence(ctx, tg.ID, at))
	if len(e.Deployments) != 3 {
		t.Fatalf("deployments in the lookback, newest first: %+v", e.Deployments)
	}
	v3, v2, v1 := e.Deployments[0], e.Deployments[1], e.Deployments[2]
	if v3.Version != "v3" || v2.Version != "v2" || v1.Version != "v1" || v2.DeployedBy != "alice" || v1.DeployedBy != "" {
		t.Fatalf("order and fields: %+v", e.Deployments)
	}
	if v3.HealthyBefore == nil || *v3.HealthyBefore || v3.PassesSince != 0 {
		t.Fatalf("v3 followed a failed run: %+v", v3)
	}
	if v2.HealthyBefore == nil || !*v2.HealthyBefore || v2.PassesSince != 1 {
		t.Fatalf("v2 followed a pass and was followed by one: %+v", v2)
	}
	if v1.HealthyBefore != nil || v1.PassesSince != 2 {
		t.Fatalf("v1 had no run before it: %+v", v1)
	}

	// Other targets: their latest finished run in the window decides.
	failing := newTarget(t, s, "search")
	seedRun(t, s, failing.ID, at.Add(-10*time.Minute), "pass", 1, "pass")
	seedRun(t, s, failing.ID, at.Add(-2*time.Minute), "fail", 1, "fail")
	recovered := newTarget(t, s, "billing")
	seedRun(t, s, recovered.ID, at.Add(-8*time.Minute), "fail", 1, "fail")
	seedRun(t, s, recovered.ID, at.Add(-3*time.Minute), "pass", 1, "pass")
	stale := newTarget(t, s, "profile")
	seedRun(t, s, stale.ID, at.Add(-40*time.Minute), "fail", 1, "fail") // outside the window
	later := newTarget(t, s, "later")
	seedRun(t, s, later.ID, at.Add(5*time.Minute), "fail", 1, "fail") // after the failure

	e = must(s.AttributionEvidence(ctx, tg.ID, at))
	if e.OthersFailing != 1 || e.OthersActive != 2 {
		t.Fatalf("only search is failing now, of search and billing: failing %d active %d", e.OthersFailing, e.OthersActive)
	}
	// The target's own runs never count as "others".
	e = must(s.AttributionEvidence(ctx, failing.ID, at))
	if e.OthersFailing != 0 || e.OthersActive != 1 {
		t.Fatalf("from search: checkout's latest finished run (-20m) is outside the window and billing passes: %+v", e)
	}
}

func TestMigrationAddsCausesToExistingIncidents(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, testdb.Postgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	// A database created before attribution scoring: only the first migration.
	initial, err := migrations.ReadFile("migrations/001_initial.sql")
	check(t, err)
	_, err = s.pg.Exec(ctx, string(initial))
	check(t, err)
	tg := oldTarget(t, s, "legacy")
	run := must(s.StartRun(ctx, tg.ID, "manual", time.Now()))
	_, err = s.pg.Exec(ctx, `INSERT INTO incidents(target_id,run_id,failed_layer,attributed_to) VALUES($1,$2,3,'contract')`, tg.ID, run)
	check(t, err)

	check(t, s.Migrate(ctx))
	check(t, s.Migrate(ctx)) // idempotent
	list := must(s.ListIncidents(ctx))
	if len(list) != 1 || list[0].Causes == nil || len(list[0].Causes) != 0 {
		t.Fatalf("an old incident has an empty cause list: %+v", list)
	}
}

func scenarioTarget(t *testing.T, s *Store, name string) uuid.UUID {
	t.Helper()
	return must(s.CreateTarget(context.Background(), name, "", probe.TypeCentralWatch)).ID
}

// scenarioRun returns a two-step run of target; error runs carry a reason only.
func scenarioRun(target uuid.UUID, outcome string, finished time.Time) probe.ScenarioRun {
	run := probe.ScenarioRun{ClientRunID: uuid.New(), AgentID: uuid.New(), TargetID: target, StartedAt: finished.Add(-2 * time.Second), FinishedAt: finished, Outcome: outcome}
	if outcome == probe.StatusError {
		run.ErrorReason = "secret is missing"
		return run
	}
	run.Steps = []probe.ScenarioStep{
		{Name: "Log in", Setup: true, Status: "pass", DurationMS: 30, HTTPStatus: 200, Checks: []probe.ScenarioCheck{{Kind: "status", Passed: true}}},
		{Name: "Pay \"now\"", Status: outcome, DurationMS: 12, HTTPStatus: 500, Message: "server error", Checks: []probe.ScenarioCheck{{Kind: "status", Passed: outcome == "pass", Message: "expected 201"}}},
	}
	return run
}

func insertScenario(t *testing.T, s *Store, run probe.ScenarioRun, wantCreated bool) uuid.UUID {
	t.Helper()
	var results []probe.LayerResult
	if run.Outcome != probe.StatusError {
		results = probe.ScenarioLayers(run.Steps, run.FinishedAt)
	}
	id, created, err := s.InsertScenarioRun(context.Background(), run, results)
	if err != nil || created != wantCreated {
		t.Fatalf("InsertScenarioRun: created=%v err=%v, want created=%v", created, err, wantCreated)
	}
	return id
}

func TestScenarioRunsAreStoredOncePerTarget(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	target, other := scenarioTarget(t, s, "Checkout"), scenarioTarget(t, s, "Refund")
	now := time.Now().UTC().Truncate(time.Microsecond)
	run := scenarioRun(target, "fail", now)
	id := insertScenario(t, s, run, true)
	got := must(s.Run(ctx, id))
	if got.OverallStatus != "fail" || !got.FinishedAt.Equal(now) || got.FinishedAt.Sub(got.StartedAt) != 2*time.Second || got.ErrorReason != "" || !reflect.DeepEqual(got.Steps, run.Steps) {
		t.Fatalf("stored run: %+v", got)
	}
	if len(got.Results) != 4 || got.Results[2].Status != "fail" || got.Results[2].LatencyMS != 42 || got.Results[3].Status != "skip" {
		t.Fatalf("layer results: %+v", got.Results)
	}

	// A resend changes nothing, even with other content, and a restart
	// re-runs the migrations with these rows stored.
	check(t, s.Migrate(ctx))
	changed := scenarioRun(target, "pass", now.Add(time.Hour))
	changed.ClientRunID = run.ClientRunID
	if again := insertScenario(t, s, changed, false); again != id {
		t.Fatalf("resend: %v, want %v", again, id)
	}
	if after := must(s.Run(ctx, id)); !reflect.DeepEqual(after, got) {
		t.Fatalf("a resend changed the run: %+v", after)
	}

	// The same client run ID on another target is another run.
	run.TargetID = other
	if elsewhere := insertScenario(t, s, run, true); elsewhere == id {
		t.Fatal("runs of two targets share an ID")
	}

	errorID := insertScenario(t, s, scenarioRun(target, probe.StatusError, now), true)
	if got := must(s.Run(ctx, errorID)); got.OverallStatus != "error" || got.ErrorReason != "secret is missing" || got.Results != nil || got.Steps != nil {
		t.Fatalf("error run: %+v", got)
	}
	if runs := must(s.ListRuns(ctx, target)); len(runs) != 2 || runs[0].ErrorReason+runs[1].ErrorReason != "secret is missing" {
		t.Fatalf("ListRuns: %+v", runs)
	}
}

func TestInsertScenarioRunIsAllOrNothing(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	target := scenarioTarget(t, s, "Checkout")
	run := scenarioRun(target, "fail", time.Now().UTC())
	bad := []probe.LayerResult{{Layer: 1, Status: "pass", CheckedAt: run.FinishedAt}, {Layer: 9, Status: "fail", CheckedAt: run.FinishedAt}}
	if _, _, err := s.InsertScenarioRun(ctx, run, bad); err == nil {
		t.Fatal("layer 9 must be rejected")
	}
	if runs := must(s.ListRuns(ctx, target)); len(runs) != 0 {
		t.Fatalf("half a run was stored: %+v", runs)
	}
	insertScenario(t, s, run, true)
}

func TestConcurrentResendsStoreOneRun(t *testing.T) {
	s := openTestStore(t)
	run := scenarioRun(scenarioTarget(t, s, "Checkout"), "fail", time.Now().UTC())
	results := probe.ScenarioLayers(run.Steps, run.FinishedAt)
	var wg sync.WaitGroup
	var createdTimes atomic.Int32
	var ids sync.Map
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, created, err := s.InsertScenarioRun(context.Background(), run, results)
			if err != nil {
				t.Error(err)
			}
			if created {
				createdTimes.Add(1)
			}
			ids.Store(id, true)
		}()
	}
	wg.Wait()
	distinct := 0
	ids.Range(func(any, any) bool { distinct++; return true })
	if createdTimes.Load() != 1 || distinct != 1 {
		t.Fatalf("created %d times with %d IDs", createdTimes.Load(), distinct)
	}
}

func TestHasNewerRun(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	for i, tc := range []struct {
		name string
		add  func(target uuid.UUID)
		want bool
	}{
		{"alone", func(uuid.UUID) {}, false},
		{"older run", func(id uuid.UUID) { insertScenario(t, s, scenarioRun(id, "pass", now.Add(-time.Microsecond)), true) }, false},
		{"newer pass", func(id uuid.UUID) { insertScenario(t, s, scenarioRun(id, "pass", now.Add(time.Microsecond)), true) }, true},
		{"newer fail", func(id uuid.UUID) { insertScenario(t, s, scenarioRun(id, "fail", now.Add(time.Second)), true) }, true},
		// A tie counts as newer: repeating the step could count a failure twice.
		{"same finish time", func(id uuid.UUID) { insertScenario(t, s, scenarioRun(id, "fail", now), true) }, true},
		{"newer error", func(id uuid.UUID) { insertScenario(t, s, scenarioRun(id, "error", now.Add(time.Second)), true) }, false},
		{"running", func(id uuid.UUID) { must(s.StartRun(ctx, id, "manual", now.Add(time.Second))) }, false},
		{"other target", func(uuid.UUID) {
			insertScenario(t, s, scenarioRun(scenarioTarget(t, s, "Other"), "fail", now.Add(time.Second)), true)
		}, false},
	} {
		target := scenarioTarget(t, s, "target "+string(rune('a'+i)))
		id := insertScenario(t, s, scenarioRun(target, "fail", now), true)
		tc.add(target)
		if got := must(s.HasNewerRun(ctx, id)); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestErrorRunsDoNotAffectUptime(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	target := scenarioTarget(t, s, "Checkout")
	now := time.Now().UTC()
	insertScenario(t, s, scenarioRun(target, "pass", now.Add(-20*time.Minute)), true)
	insertScenario(t, s, scenarioRun(target, "fail", now.Add(-10*time.Minute)), true)
	check(t, s.UpsertSLO(ctx, target, 99.5, 24))

	type counts struct {
		stats         []store.TargetWindowStats
		slos          []store.SLOWindow
		total, passed int
		trends, one   []store.TrendPoint
		layers        map[int]int
		evidence      incident.Evidence
	}
	other := scenarioTarget(t, s, "Refund")
	read := func() counts {
		c := counts{
			stats: must(s.WindowStats(ctx, 24)), slos: s.SLOWindows(ctx),
			trends: must(s.Trends(ctx, "hour", 24, "")), one: must(s.Trends(ctx, "hour", 24, target.String())),
			layers: must(s.LayerFailures(ctx, 24, "")), evidence: must(s.AttributionEvidence(ctx, other, now)),
		}
		c.total, c.passed = s.RunCounts(ctx, target, 24)
		return c
	}
	before := read()
	if before.total != 2 || before.passed != 1 || len(before.slos) != 1 || before.slos[0].Total != 2 || sumTotals(before.one) != 2 || before.evidence.OthersFailing != 1 {
		t.Fatalf("before: %+v", before)
	}
	// Three hours ago holds error runs only: that must not become a bucket.
	for _, ago := range []time.Duration{3 * time.Hour, 15 * time.Minute, time.Minute} {
		insertScenario(t, s, scenarioRun(target, probe.StatusError, now.Add(-ago)), true)
	}
	if after := read(); !reflect.DeepEqual(after, before) {
		t.Fatalf("error runs changed the counts:\nbefore %+v\nafter  %+v", before, after)
	}
	passed, failed := 0, 0
	for _, hour := range s.HourlyCounts(ctx, now, 24)[target] {
		passed, failed = passed+hour[0], failed+hour[1]
	}
	if passed != 1 || failed != 1 {
		t.Fatalf("HourlyCounts: %d passed, %d failed", passed, failed)
	}
	if got := s.LatestRuns(ctx)[target]; got.Status != probe.StatusError {
		t.Fatalf("LatestRuns: %+v", got)
	}
}
