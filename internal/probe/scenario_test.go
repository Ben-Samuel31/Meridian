package probe

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestScenarioLayers(t *testing.T) {
	check := func(kind string, passed bool) ScenarioCheck { return ScenarioCheck{Kind: kind, Passed: passed} }
	failed := func(httpStatus int, checks ...ScenarioCheck) ScenarioStep {
		return ScenarioStep{Name: "Create order", Status: StatusFail, DurationMS: 40, HTTPStatus: httpStatus, Checks: checks}
	}
	unreachable := failed(0)
	unreachable.TransportFailed = true
	login := failed(500, check("status", false))
	login.Setup = true
	login.Name = "Log in"

	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		step  ScenarioStep
		layer int
	}{
		{"transport failed", unreachable, 1},
		{"401 without a status check", failed(401), 2},
		{"403 with a failed status check", failed(403, check("status", false)), 2},
		{"401 expected, field wrong", failed(401, check("status", true), check("field_equals", false)), 4},
		{"403 expected, schema wrong", failed(403, check("status_one_of", true), check("matches_json_schema", false)), 3},
		{"token request failed", failed(0, check("oauth_token", false)), 2},
		{"500 with a failed status check", failed(500, check("status", false)), 3},
		{"200 with a failed status_one_of", failed(200, check("status_one_of", false)), 3},
		{"matches_json_schema", failed(200, check("matches_json_schema", false)), 3},
		{"matches_openapi_response", failed(200, check("matches_openapi_response", false)), 3},
		{"schema_shape", failed(200, check("schema_shape", false)), 3},
		{"graphql_no_errors", failed(200, check("graphql_no_errors", false)), 3},
		{"field_equals", failed(200, check("field_equals", false)), 4},
		{"field_equals and status", failed(500, check("field_equals", false), check("status", false)), 3},
		{"unknown check kind", failed(200, check("future_check", false)), 4},
		{"no checks at all", failed(0), 4},
		{"setup step returned 500", login, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A later failure must not change the layer the first one decides.
			later := ScenarioStep{Name: "Later", Status: StatusFail, DurationMS: 2, TransportFailed: true}
			results := ScenarioLayers([]ScenarioStep{{Name: "Earlier", Status: StatusPass, DurationMS: 100}, tc.step, later}, at)
			assertLayers(t, results, tc.layer, at)
			got := results[tc.layer-1]
			if got.LatencyMS != 142 {
				t.Fatalf("latency %d, want the total of 142", got.LatencyMS)
			}
			if !strings.Contains(got.ErrorMessage, tc.step.Name) {
				t.Fatalf("message %q does not name the step", got.ErrorMessage)
			}
		})
	}

	t.Run("no failed step", func(t *testing.T) {
		results := ScenarioLayers([]ScenarioStep{{Name: "A", Status: StatusPass, DurationMS: 100}, {Name: "B", Status: StatusPass, DurationMS: 20}}, at)
		assertLayers(t, results, 0, at)
		if results[3].LatencyMS != 120 {
			t.Fatalf("latency %d, want 120 on layer 4", results[3].LatencyMS)
		}
	})
}

// assertLayers checks for four results in order: pass before the failed layer
// and skip after it. failed is 0 when every layer passes.
func assertLayers(t *testing.T, results []LayerResult, failed int, at time.Time) {
	t.Helper()
	if len(results) != 4 {
		t.Fatalf("%d results, want 4", len(results))
	}
	for i, r := range results {
		want := StatusPass
		if failed > 0 && i+1 == failed {
			want = StatusFail
		} else if failed > 0 && i+1 > failed {
			want = StatusSkip
		}
		if r.Layer != i+1 || r.Status != want || !r.CheckedAt.Equal(at) {
			t.Fatalf("result %d: %+v, want layer %d %s", i, r, i+1, want)
		}
		if want != StatusFail && (r.ErrorMessage != "" || (r.LatencyMS != 0 && r.Layer != 4)) {
			t.Fatalf("only the failed layer carries details: %+v", r)
		}
	}
}

func TestScenarioFailureMessage(t *testing.T) {
	at := time.Now()
	for want, step := range map[string]ScenarioStep{
		`Step "Pay" failed: connection refused`: {Name: "Pay", Status: StatusFail, Message: "connection refused", Checks: []ScenarioCheck{{Kind: "status", Message: "unused"}}},
		`Step "Pay" failed: expected 200`:       {Name: "Pay", Status: StatusFail, Checks: []ScenarioCheck{{Kind: "header", Passed: true, Message: "fine"}, {Kind: "status", Message: "expected 200"}}},
		`Step "Pay" failed`:                     {Name: "Pay", Status: StatusFail},
	} {
		for _, r := range ScenarioLayers([]ScenarioStep{step}, at) {
			if r.Status == StatusFail && r.ErrorMessage != want {
				t.Errorf("message %q, want %q", r.ErrorMessage, want)
			}
		}
	}
}

// scenarioRun returns a one-step run of target with the given outcome.
func scenarioRun(target uuid.UUID, outcome string, finished time.Time) ScenarioRun {
	run := ScenarioRun{ClientRunID: uuid.New(), AgentID: uuid.New(), TargetID: target, StartedAt: finished.Add(-2 * time.Second), FinishedAt: finished, Outcome: outcome}
	switch outcome {
	case StatusError:
		run.ErrorReason = "secret is missing"
	case StatusFail:
		run.Steps = []ScenarioStep{{Name: "Pay", Status: StatusFail, DurationMS: 5, HTTPStatus: 401}}
	default:
		run.Steps = []ScenarioStep{{Name: "Pay", Status: StatusPass, DurationMS: 5, HTTPStatus: 200}}
	}
	return run
}

func record(t *testing.T, svc *Service, run ScenarioRun, wantCreated bool) uuid.UUID {
	t.Helper()
	id, created, err := svc.RecordScenarioRun(context.Background(), run)
	if err != nil || created != wantCreated {
		t.Fatalf("created=%v err=%v, want created=%v", created, err, wantCreated)
	}
	return id
}

func TestRecordScenarioRunOpensAndResolves(t *testing.T) {
	svc, runs, inc, target := setup(nil)
	now := svc.now()
	id := record(t, svc, scenarioRun(target, StatusFail, now.Add(-time.Minute)), true)
	if len(inc.failures) != 1 || inc.failures[0] != 2 || inc.recoveries != 0 {
		t.Fatalf("after a failure: failures %v recoveries %d", inc.failures, inc.recoveries)
	}
	if stored := runs.scenarios[id]; stored.OverallStatus != StatusFail || len(stored.Results) != 4 || stored.Results[1].Status != StatusFail {
		t.Fatalf("stored: %+v", stored)
	}
	record(t, svc, scenarioRun(target, StatusPass, now), true)
	if len(inc.failures) != 1 || inc.recoveries != 1 {
		t.Fatalf("after a pass: failures %v recoveries %d", inc.failures, inc.recoveries)
	}
}

func TestScenarioErrorTouchesNoIncident(t *testing.T) {
	svc, runs, inc, target := setup(nil)
	run := scenarioRun(target, StatusError, svc.now())
	id := record(t, svc, run, true)
	record(t, svc, run, false)
	if len(inc.failures) != 0 || inc.recoveries != 0 {
		t.Fatalf("failures %v recoveries %d", inc.failures, inc.recoveries)
	}
	if stored := runs.scenarios[id]; stored.OverallStatus != StatusError || stored.ErrorReason != "secret is missing" || len(stored.Results) != 0 {
		t.Fatalf("stored: %+v", stored)
	}
}

func TestResendAfterIncidentFailureOpensIt(t *testing.T) {
	for _, outcome := range []string{StatusFail, StatusPass} {
		svc, _, inc, target := setup(nil)
		run := scenarioRun(target, outcome, svc.now())
		inc.err = errors.New("connection reset")
		if _, _, err := svc.RecordScenarioRun(context.Background(), run); err != ErrSaveIncident {
			t.Fatalf("%s: a failed incident step must be reported: %v", outcome, err)
		}
		inc.err, inc.failures, inc.recoveries = nil, nil, 0
		record(t, svc, run, false)
		if len(inc.failures)+inc.recoveries != 1 {
			t.Fatalf("%s: the resend must repeat the incident step: failures %v recoveries %d", outcome, inc.failures, inc.recoveries)
		}
	}
}

func TestLateResendChangesNoIncident(t *testing.T) {
	for _, tc := range []struct{ late, newer string }{{StatusPass, StatusFail}, {StatusFail, StatusFail}, {StatusFail, StatusPass}} {
		svc, _, inc, target := setup(nil)
		a := scenarioRun(target, tc.late, svc.now().Add(-time.Minute))
		record(t, svc, a, true)
		record(t, svc, scenarioRun(target, tc.newer, svc.now()), true)
		failures, recoveries := len(inc.failures), inc.recoveries
		record(t, svc, a, false)
		if len(inc.failures) != failures || inc.recoveries != recoveries {
			t.Fatalf("late %s after a newer %s: failures %v recoveries %d", tc.late, tc.newer, inc.failures, inc.recoveries)
		}
	}
	// A newer error run says nothing about the API, so it blocks no resend.
	svc, _, inc, target := setup(nil)
	a := scenarioRun(target, StatusFail, svc.now().Add(-time.Minute))
	record(t, svc, a, true)
	record(t, svc, scenarioRun(target, StatusError, svc.now()), true)
	inc.done = nil // as if the incident step of a had failed
	record(t, svc, a, false)
	if len(inc.failures) != 2 {
		t.Fatalf("failures %v", inc.failures)
	}
}

func TestOlderRunDeliveredFirstTimeLate(t *testing.T) {
	// A late pass must not resolve the incident a newer failure opened.
	svc, _, inc, target := setup(nil)
	now := svc.now()
	record(t, svc, scenarioRun(target, StatusFail, now), true)
	record(t, svc, scenarioRun(target, StatusPass, now.Add(-time.Second)), true)
	if len(inc.failures) != 1 || inc.recoveries != 0 {
		t.Fatalf("late pass: failures %v recoveries %d", inc.failures, inc.recoveries)
	}
	// A late failure still counts, and the newer one resent does not count again.
	svc, _, inc, target = setup(nil)
	newer := scenarioRun(target, StatusFail, now)
	record(t, svc, newer, true)
	record(t, svc, scenarioRun(target, StatusFail, now.Add(-time.Second)), true)
	record(t, svc, newer, false)
	if len(inc.failures) != 2 {
		t.Fatalf("late failure: failures %v", inc.failures)
	}
	// Nor does a late failure hide behind a newer pass.
	record(t, svc, scenarioRun(target, StatusPass, now.Add(time.Second)), true)
	record(t, svc, scenarioRun(target, StatusFail, now.Add(-2*time.Second)), true)
	if len(inc.failures) != 3 || inc.recoveries != 1 {
		t.Fatalf("late failure after a pass: failures %v recoveries %d", inc.failures, inc.recoveries)
	}
}

func TestScenarioRunCorrectsAnImplausibleStart(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		outcome string
		took    time.Duration // from the reported start to the finish
		stepMS  int
		want    time.Duration
	}{
		{"clock jumped by years", StatusPass, 3 * 365 * 24 * time.Hour, 2000, 2 * time.Second},
		{"just over the margin", StatusFail, 5*time.Minute + 2001*time.Millisecond, 2000, 2 * time.Second},
		{"at the margin", StatusFail, 5*time.Minute + 2*time.Second, 2000, 5*time.Minute + 2*time.Second},
		{"long steps", StatusPass, time.Hour, 3_600_000, time.Hour},
		{"error without steps", StatusError, 24 * time.Hour, 0, 0},
		{"error within the margin", StatusError, time.Second, 0, time.Second},
	} {
		svc, runs, _, target := setup(nil)
		svc.now = func() time.Time { return now }
		run := scenarioRun(target, tc.outcome, now)
		run.StartedAt = now.Add(-tc.took)
		if len(run.Steps) > 0 {
			run.Steps[0].DurationMS = tc.stepMS
		}
		stored := runs.scenarios[record(t, svc, run, true)]
		if got := stored.FinishedAt.Sub(stored.StartedAt); got != tc.want || !stored.FinishedAt.Equal(now) {
			t.Errorf("%s: stored %v long ending %v, want %v", tc.name, got, stored.FinishedAt, tc.want)
		}
	}
}

func TestResendUsesTheStoredRun(t *testing.T) {
	svc, runs, inc, target := setup(nil)
	run := scenarioRun(target, StatusFail, svc.now())
	id := record(t, svc, run, true)
	inc.failures, inc.done = nil, nil // as if its incident step had failed
	changed := scenarioRun(target, StatusPass, svc.now())
	changed.ClientRunID = run.ClientRunID
	if again := record(t, svc, changed, false); again != id {
		t.Fatalf("resend returned %v, want %v", again, id)
	}
	if inc.recoveries != 0 || len(inc.failures) != 1 || runs.scenarios[id].OverallStatus != StatusFail {
		t.Fatalf("failures %v recoveries %d stored %+v", inc.failures, inc.recoveries, runs.scenarios[id])
	}
}

// The fakes are not safe for concurrent use, so this fails under -race when
// runs of one target overlap.
func TestScenarioRunsOfOneTargetDoNotOverlap(t *testing.T) {
	svc, _, inc, target := setup(nil)
	run := scenarioRun(target, StatusFail, svc.now())
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := svc.RecordScenarioRun(context.Background(), run); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(inc.failures) != 1 {
		t.Fatalf("counted %d times", len(inc.failures))
	}
}

func TestResendReportsARunItCannotRead(t *testing.T) {
	svc, runs, _, target := setup(nil)
	run := scenarioRun(target, StatusFail, svc.now())
	id := record(t, svc, run, true)
	stored := runs.scenarios[id]
	stored.Results = nil // as postgres.Store.Run returns when results cannot be loaded
	runs.scenarios[id] = stored
	if _, _, err := svc.RecordScenarioRun(context.Background(), run); err != ErrSaveIncident {
		t.Fatalf("err = %v", err)
	}
}

func TestScenarioRunCorrectsFutureClock(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                  string
		started, finished     time.Time
		wantStart, wantFinish time.Time
	}{
		{"10 minutes ahead", now.Add(10*time.Minute - 2*time.Second), now.Add(10 * time.Minute), now.Add(-2 * time.Second), now},
		{"within a minute", now.Add(58 * time.Second), now.Add(time.Minute), now.Add(58 * time.Second), now.Add(time.Minute)},
		{"in the past", now.Add(-time.Hour), now.Add(-59 * time.Minute), now.Add(-time.Hour), now.Add(-59 * time.Minute)},
		{"clock set back during the run", now.Add(time.Hour), now, now, now},
	} {
		svc, runs, _, target := setup(nil)
		svc.now = func() time.Time { return now }
		run := scenarioRun(target, StatusPass, tc.finished)
		run.StartedAt = tc.started
		stored := runs.scenarios[record(t, svc, run, true)]
		if !stored.StartedAt.Equal(tc.wantStart) || !stored.FinishedAt.Equal(tc.wantFinish) || !stored.Results[0].CheckedAt.Equal(tc.wantFinish) {
			t.Errorf("%s: stored %v to %v, checked %v", tc.name, stored.StartedAt, stored.FinishedAt, stored.Results[0].CheckedAt)
		}
	}
}
