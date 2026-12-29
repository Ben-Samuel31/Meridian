package probe

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeRuns struct {
	targets  map[uuid.UUID]Target
	started  []string
	results  map[uuid.UUID][]LayerResult
	finished map[uuid.UUID]string
	saveErr  error

	scenarios map[uuid.UUID]Run          // stored scenario runs by ID
	clientIDs map[[2]uuid.UUID]uuid.UUID // (target, client run ID) -> run ID
}

func newFakeRuns() *fakeRuns {
	return &fakeRuns{targets: map[uuid.UUID]Target{}, results: map[uuid.UUID][]LayerResult{}, finished: map[uuid.UUID]string{}, scenarios: map[uuid.UUID]Run{}, clientIDs: map[[2]uuid.UUID]uuid.UUID{}}
}

func (f *fakeRuns) Target(_ context.Context, id uuid.UUID) (Target, error) {
	t, ok := f.targets[id]
	if !ok {
		return Target{}, errors.New("no rows")
	}
	return t, nil
}
func (f *fakeRuns) StartRun(_ context.Context, _ uuid.UUID, trigger string, _ time.Time) (uuid.UUID, error) {
	f.started = append(f.started, trigger)
	return uuid.New(), nil
}
func (f *fakeRuns) SaveResult(_ context.Context, runID uuid.UUID, r LayerResult) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.results[runID] = append(f.results[runID], r)
	return nil
}
func (f *fakeRuns) FinishRun(_ context.Context, runID uuid.UUID, _ time.Time, status string) error {
	f.finished[runID] = status
	return nil
}
func (f *fakeRuns) InsertCompletedRun(_ context.Context, _ uuid.UUID, trigger string, _, _ time.Time, status string) (uuid.UUID, error) {
	f.started = append(f.started, trigger)
	id := uuid.New()
	f.finished[id] = status
	return id, nil
}

func (f *fakeRuns) InsertScenarioRun(_ context.Context, in ScenarioRun, results []LayerResult) (uuid.UUID, bool, error) {
	key := [2]uuid.UUID{in.TargetID, in.ClientRunID}
	if id, ok := f.clientIDs[key]; ok {
		return id, false, nil
	}
	id := uuid.New()
	f.clientIDs[key] = id
	f.scenarios[id] = Run{ID: id, TargetID: in.TargetID, OverallStatus: in.Outcome, StartedAt: in.StartedAt, FinishedAt: in.FinishedAt, Results: results, Steps: in.Steps, ErrorReason: in.ErrorReason}
	return id, true, nil
}
func (f *fakeRuns) Run(_ context.Context, id uuid.UUID) (Run, error) {
	return f.scenarios[id], nil
}
func (f *fakeRuns) HasNewerRun(_ context.Context, id uuid.UUID) (bool, error) {
	run := f.scenarios[id]
	for _, other := range f.scenarios {
		if other.ID != id && other.TargetID == run.TargetID && other.OverallStatus != StatusError && !other.FinishedAt.Before(run.FinishedAt) {
			return true, nil
		}
	}
	return false, nil
}

type fakeConfigs map[uuid.UUID]Config

func (f fakeConfigs) Config(_ context.Context, id uuid.UUID) (Config, error) {
	c, ok := f[id]
	if !ok {
		return Config{}, errors.New("no documents")
	}
	return c, nil
}

type fakeIncidents struct {
	failures        []int
	recoveries      int
	alreadyRecorded bool
	err             error
	done            map[uuid.UUID]bool // runs whose step succeeded
}

// first marks a run's step as done and reports whether it was not done before.
func (f *fakeIncidents) first(runID uuid.UUID) bool {
	if f.done[runID] {
		return false
	}
	if f.done == nil {
		f.done = map[uuid.UUID]bool{}
	}
	f.done[runID] = f.err == nil
	return true
}

func (f *fakeIncidents) RecordFailure(_ context.Context, _, runID uuid.UUID, layer int) (uuid.UUID, string, error) {
	if f.first(runID) {
		f.failures = append(f.failures, layer)
	}
	if f.alreadyRecorded {
		return uuid.Nil, "deploy_regression", f.err
	}
	return uuid.New(), "deploy_regression", f.err
}
func (f *fakeIncidents) RecordRecovery(_ context.Context, _, runID uuid.UUID, _ time.Time) error {
	if f.first(runID) {
		f.recoveries++
	}
	return f.err
}

type fakeRunner []LayerResult

func (f fakeRunner) Run(context.Context, Target, Config) ([]LayerResult, bool) {
	failed := false
	for _, r := range f {
		failed = failed || r.Status == StatusFail
	}
	return f, failed
}

func layers(statuses ...string) []LayerResult {
	out := []LayerResult{}
	for i, s := range statuses {
		out = append(out, LayerResult{Layer: i + 1, Status: s})
	}
	return out
}

func setup(runner Runner) (*Service, *fakeRuns, *fakeIncidents, uuid.UUID) {
	id := uuid.New()
	runs := newFakeRuns()
	runs.targets[id] = Target{ID: id, BaseURL: "https://example.com"}
	inc := &fakeIncidents{}
	return NewService(runner, runs, fakeConfigs{id: {}}, inc), runs, inc, id
}

func TestExecuteFailureOpensIncidentForFirstFailedLayer(t *testing.T) {
	svc, runs, inc, id := setup(fakeRunner(layers(StatusPass, StatusFail, StatusSkip, StatusSkip)))
	run, err := svc.Execute(context.Background(), id, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if run.OverallStatus != StatusFail || runs.finished[run.ID] != StatusFail {
		t.Fatalf("status = %q, stored %q", run.OverallStatus, runs.finished[run.ID])
	}
	if len(runs.results[run.ID]) != 4 {
		t.Fatalf("saved %d results, want 4", len(runs.results[run.ID]))
	}
	if len(inc.failures) != 1 || inc.failures[0] != 2 || inc.recoveries != 0 {
		t.Fatalf("incidents: failures %v recoveries %d", inc.failures, inc.recoveries)
	}
	if run.IncidentID == nil || run.Verdict != "deploy_regression" {
		t.Fatalf("run missing incident: %+v", run)
	}
	if runs.started[0] != "manual" {
		t.Fatalf("trigger = %q", runs.started[0])
	}
}

func TestExecuteWithoutAnIncidentIDOmitsIt(t *testing.T) {
	svc, _, inc, id := setup(fakeRunner(layers(StatusFail)))
	inc.alreadyRecorded = true
	run, err := svc.Execute(context.Background(), id, "manual")
	if err != nil || run.IncidentID != nil || run.Verdict != "deploy_regression" {
		t.Fatalf("a nil incident ID must not be reported: %+v %v", run, err)
	}
}

func TestExecutePassResolvesIncidents(t *testing.T) {
	svc, _, inc, id := setup(fakeRunner(layers(StatusPass, StatusPass, StatusPass, StatusPass)))
	run, err := svc.Execute(context.Background(), id, "scheduler")
	if err != nil || run.OverallStatus != StatusPass {
		t.Fatalf("run %+v err %v", run, err)
	}
	if inc.recoveries != 1 || len(inc.failures) != 0 || run.IncidentID != nil {
		t.Fatalf("incidents: failures %v recoveries %d", inc.failures, inc.recoveries)
	}
}

func TestExecuteErrors(t *testing.T) {
	svc, runs, _, id := setup(fakeRunner(layers(StatusPass)))
	if _, err := svc.Execute(context.Background(), uuid.New(), "manual"); err != ErrTargetNotFound {
		t.Fatalf("unknown target: %v", err)
	}
	other := uuid.New()
	runs.targets[other] = Target{ID: other}
	if _, err := svc.Execute(context.Background(), other, "manual"); err != ErrConfigNotFound {
		t.Fatalf("missing config: %v", err)
	}
	runs.saveErr = errors.New("disk full")
	if _, err := svc.Execute(context.Background(), id, "manual"); err == nil || err.Error() != "disk full" {
		t.Fatalf("save error: %v", err)
	}
}

func TestRecordAgentRun(t *testing.T) {
	svc, runs, inc, id := setup(nil)
	agent := uuid.New()
	runID, err := svc.RecordAgentRun(context.Background(), AgentRun{AgentID: agent, TargetID: id, OverallStatus: StatusFail, Results: layers(StatusPass, StatusPass, StatusFail, StatusSkip)})
	if err != nil {
		t.Fatal(err)
	}
	if runs.started[0] != "agent:"+agent.String() || len(runs.results[runID]) != 4 {
		t.Fatalf("trigger %q results %d", runs.started[0], len(runs.results[runID]))
	}
	if len(inc.failures) != 1 || inc.failures[0] != 3 {
		t.Fatalf("failures %v", inc.failures)
	}
	runs.saveErr = errors.New("boom")
	if _, err := svc.RecordAgentRun(context.Background(), AgentRun{AgentID: agent, TargetID: id, OverallStatus: StatusPass, Results: layers(StatusPass)}); err != ErrSaveResult {
		t.Fatalf("save error: %v", err)
	}
}

type spyRunner struct{ calls int }

func (s *spyRunner) Run(context.Context, Target, Config) ([]LayerResult, bool) {
	s.calls++
	return nil, false
}

func TestExecuteRefusesCentralWatchTargets(t *testing.T) {
	runner := &spyRunner{}
	svc, runs, inc, id := setup(runner)
	runs.targets[id] = Target{ID: id, Type: TypeCentralWatch}
	for _, trigger := range []string{"manual", "ci_gate", "scheduler"} {
		if _, err := svc.Execute(context.Background(), id, trigger); err != ErrAgentOnly {
			t.Fatalf("%s: %v", trigger, err)
		}
	}
	if len(runs.started) != 0 || runner.calls != 0 || inc.recoveries != 0 {
		t.Fatalf("started %v, runner calls %d, recoveries %d", runs.started, runner.calls, inc.recoveries)
	}
}
