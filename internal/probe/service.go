package probe

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Errors returned by Service. Their text is what the API reports.
var (
	ErrTargetNotFound = errors.New("target not found")
	ErrConfigNotFound = errors.New("target configuration not found")
	ErrSaveRun        = errors.New("could not record agent run")
	ErrSaveResult     = errors.New("could not record agent result")
	ErrSaveIncident   = errors.New("could not update the incident for this run")
	ErrAgentOnly      = errors.New("this check runs on a CentralWatch agent, so Meridian cannot start it")
)

// RunStore persists targets' probe runs and layer results.
type RunStore interface {
	Target(ctx context.Context, id uuid.UUID) (Target, error)
	StartRun(ctx context.Context, targetID uuid.UUID, trigger string, startedAt time.Time) (uuid.UUID, error)
	SaveResult(ctx context.Context, runID uuid.UUID, r LayerResult) error
	FinishRun(ctx context.Context, runID uuid.UUID, finishedAt time.Time, status string) error
	InsertCompletedRun(ctx context.Context, targetID uuid.UUID, trigger string, startedAt, finishedAt time.Time, status string) (uuid.UUID, error)
	// InsertScenarioRun stores a scenario run with its steps and layer results.
	// When the target already has a run with that ClientRunID it changes
	// nothing and returns the stored run's ID with created false.
	InsertScenarioRun(ctx context.Context, in ScenarioRun, results []LayerResult) (id uuid.UUID, created bool, err error)
	Run(ctx context.Context, id uuid.UUID) (Run, error)
	// HasNewerRun reports whether another pass or fail run of the same target
	// finished at the same time as the given run or later.
	HasNewerRun(ctx context.Context, runID uuid.UUID) (bool, error)
}

// ConfigStore loads a target's probe configuration.
type ConfigStore interface {
	Config(ctx context.Context, targetID uuid.UUID) (Config, error)
}

// Incidents is told about failed and recovered runs (incident.Service).
type Incidents interface {
	RecordFailure(ctx context.Context, targetID, runID uuid.UUID, layer int) (uuid.UUID, string, error)
	RecordRecovery(ctx context.Context, targetID, runID uuid.UUID, at time.Time) error
}

// Runner runs the four probe layers against a target (Engine).
type Runner interface {
	Run(ctx context.Context, t Target, cfg Config) ([]LayerResult, bool)
}

// Service runs probes and records their outcome: the run, its layer results,
// and the incident it opens or resolves. Runs started by the server (manual,
// CI gate, scheduler) and runs reported by private agents go through it.
type Service struct {
	runner    Runner
	runs      RunStore
	configs   ConfigStore
	incidents Incidents
	now       func() time.Time
	// scenarioLocks holds one *sync.Mutex per target. See RecordScenarioRun.
	scenarioLocks sync.Map
}

// NewService wires a Service.
func NewService(runner Runner, runs RunStore, configs ConfigStore, incidents Incidents) *Service {
	return &Service{runner: runner, runs: runs, configs: configs, incidents: incidents, now: func() time.Time { return time.Now().UTC() }}
}

// Execute probes a target now. trigger records who asked ("manual",
// "ci_gate", "scheduler"). A failed layer opens or updates an incident and
// the returned run carries its ID and verdict; a passing run resolves open
// incidents.
func (s *Service) Execute(ctx context.Context, targetID uuid.UUID, trigger string) (Run, error) {
	t, err := s.runs.Target(ctx, targetID)
	if err != nil {
		return Run{}, ErrTargetNotFound
	}
	if t.Type == TypeCentralWatch {
		return Run{}, ErrAgentOnly
	}
	cfg, err := s.configs.Config(ctx, targetID)
	if err != nil {
		return Run{}, ErrConfigNotFound
	}
	started := s.now()
	runID, err := s.runs.StartRun(ctx, targetID, trigger, started)
	if err != nil {
		return Run{}, err
	}
	results, failed := s.runner.Run(ctx, t, cfg)
	for _, r := range results {
		if err = s.runs.SaveResult(ctx, runID, r); err != nil {
			return Run{}, err
		}
	}
	status := StatusPass
	if failed {
		status = StatusFail
	}
	finished := s.now()
	if err = s.runs.FinishRun(ctx, runID, finished, status); err != nil {
		return Run{}, err
	}
	out := Run{ID: runID, TargetID: targetID, OverallStatus: status, StartedAt: started, FinishedAt: finished, Results: results}
	if failed {
		if layer, ok := firstFailedLayer(results); ok {
			iid, verdict, e := s.incidents.RecordFailure(ctx, targetID, runID, layer)
			if e == nil {
				out.Verdict = verdict
				if iid != uuid.Nil {
					out.IncidentID = &iid
				}
			}
		}
	} else {
		_ = s.incidents.RecordRecovery(ctx, targetID, runID, finished)
	}
	return out, nil
}

// AgentRun is a completed run reported by a private agent.
type AgentRun struct {
	AgentID, TargetID     uuid.UUID
	StartedAt, FinishedAt time.Time
	OverallStatus         string
	Results               []LayerResult
}

// RecordAgentRun stores a run a private agent performed and updates
// incidents exactly as Execute does (without returning the verdict). Zero
// timestamps default to now. The caller checks that the agent is assigned to
// the target.
func (s *Service) RecordAgentRun(ctx context.Context, in AgentRun) (uuid.UUID, error) {
	if in.StartedAt.IsZero() {
		in.StartedAt = s.now()
	}
	if in.FinishedAt.IsZero() {
		in.FinishedAt = s.now()
	}
	runID, err := s.runs.InsertCompletedRun(ctx, in.TargetID, "agent:"+in.AgentID.String(), in.StartedAt, in.FinishedAt, in.OverallStatus)
	if err != nil {
		return uuid.Nil, ErrSaveRun
	}
	for _, result := range in.Results {
		if err := s.runs.SaveResult(ctx, runID, result); err != nil {
			return uuid.Nil, ErrSaveResult
		}
	}
	if in.OverallStatus == StatusFail {
		if layer, ok := firstFailedLayer(in.Results); ok {
			_, _, _ = s.incidents.RecordFailure(ctx, in.TargetID, runID, layer)
		}
	} else {
		_ = s.incidents.RecordRecovery(ctx, in.TargetID, runID, in.FinishedAt)
	}
	return runID, nil
}

// maxClockLead is how far ahead of the server an agent's clock may be before
// its timestamps are corrected.
const maxClockLead = time.Minute

// maxStepGap is how much longer than its steps a scenario run may take, for
// waits between them, before its start time is taken to be wrong.
const maxStepGap = 5 * time.Minute

// RecordScenarioRun stores a scenario run and updates incidents. created is
// false when the run was already stored. An error means the agent must resend
// the run: the stored run is then used, and its incident step is repeated
// unless it was done or a newer run has superseded it. The caller checks the
// assignment, the target type and the content.
func (s *Service) RecordScenarioRun(ctx context.Context, in ScenarioRun) (id uuid.UUID, created bool, err error) {
	// A pass that overlaps a newer failure of its target could get through the
	// check below and then resolve that failure's incident.
	// shortcut: one process only, use a database lock if Meridian runs several.
	lock, _ := s.scenarioLocks.LoadOrStore(in.TargetID, &sync.Mutex{})
	lock.(*sync.Mutex).Lock()
	defer lock.(*sync.Mutex).Unlock()

	var inSteps time.Duration
	for _, step := range in.Steps {
		inSteps += time.Duration(step.DurationMS) * time.Millisecond
	}
	took := max(in.FinishedAt.Sub(in.StartedAt), 0)
	if took > inSteps+maxStepGap { // the clock jumped during the run
		took = inSteps
	}
	if now := s.now(); in.FinishedAt.Sub(now) > maxClockLead {
		in.FinishedAt = now
	}
	in.StartedAt = in.FinishedAt.Add(-took)
	var results []LayerResult
	if in.Outcome != StatusError {
		results = ScenarioLayers(in.Steps, in.FinishedAt)
	}
	id, created, err = s.runs.InsertScenarioRun(ctx, in, results)
	if err != nil {
		return uuid.Nil, false, ErrSaveRun
	}
	run := Run{OverallStatus: in.Outcome, FinishedAt: in.FinishedAt, Results: results}
	// A failure delivered late for the first time still counts, so that no
	// outage is hidden.
	if !created || in.Outcome == StatusPass {
		newer, err := s.runs.HasNewerRun(ctx, id)
		if err != nil {
			return id, created, ErrSaveIncident
		}
		if newer {
			return id, created, nil
		}
	}
	if !created {
		if run, err = s.runs.Run(ctx, id); err != nil {
			return id, false, ErrSaveIncident
		}
	}
	switch run.OverallStatus {
	case StatusFail:
		layer, ok := firstFailedLayer(run.Results)
		if !ok { // the stored results could not be read
			return id, created, ErrSaveIncident
		}
		_, _, err = s.incidents.RecordFailure(ctx, in.TargetID, id, layer)
	case StatusPass:
		err = s.incidents.RecordRecovery(ctx, in.TargetID, id, run.FinishedAt)
	}
	if err != nil {
		return id, created, ErrSaveIncident
	}
	return id, created, nil
}

func firstFailedLayer(results []LayerResult) (int, bool) {
	for _, r := range results {
		if r.Status == StatusFail {
			return r.Layer, true
		}
	}
	return 0, false
}
