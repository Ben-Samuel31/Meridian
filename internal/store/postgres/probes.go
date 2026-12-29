package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype/zeronull"

	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/scheduler"
	"github.com/meridian-observability/meridian/internal/store"
)

// This file holds targets, probe runs, response baselines and deployments.

const targetColumns = `id,name,base_url,type,schedule_interval_seconds,created_at,(SELECT a.id FROM agents a WHERE a.id=targets.agent_id AND a.revoked_at IS NULL),unmonitored_since`

func scanTarget(row pgx.Row, t *probe.Target, extra ...any) error {
	return row.Scan(append([]any{&t.ID, &t.Name, &t.BaseURL, &t.Type, &t.ScheduleIntervalSeconds, &t.CreatedAt, &t.AgentID, &t.UnmonitoredSince}, extra...)...)
}

// CreateTarget inserts a target whose name is unique ignoring case and
// surrounding whitespace of stored names; callers pass the name already
// trimmed. A transaction-scoped advisory lock serialises concurrent creates of
// the same name so two requests cannot both pass the existence check. It
// returns store.ErrDuplicateTargetName for a taken name.
func (s *Store) CreateTarget(ctx context.Context, name, baseURL, kind string) (probe.Target, error) {
	var t probe.Target
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return t, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('target-name:' || lower($1)))`, name); err != nil {
		return t, err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM targets WHERE lower(btrim(name)) = lower($1))`, name).Scan(&exists); err != nil {
		return t, err
	}
	if exists {
		return t, store.ErrDuplicateTargetName
	}
	err = scanTarget(tx.QueryRow(ctx, `INSERT INTO targets(name,base_url,type) VALUES($1,$2,$3) RETURNING `+targetColumns, name, baseURL, kind), &t)
	if err == nil {
		err = tx.Commit(ctx)
	}
	return t, err
}

// ListTargets returns all targets, newest first.
func (s *Store) ListTargets(ctx context.Context) ([]probe.Target, error) {
	rows, err := s.pg.Query(ctx, `SELECT `+targetColumns+` FROM targets ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []probe.Target{}
	for rows.Next() {
		var t probe.Target
		_ = scanTarget(rows, &t)
		out = append(out, t)
	}
	return out, nil
}

// Target returns one target.
func (s *Store) Target(ctx context.Context, id uuid.UUID) (probe.Target, error) {
	var t probe.Target
	err := scanTarget(s.pg.QueryRow(ctx, `SELECT `+targetColumns+` FROM targets WHERE id=$1`, id), &t)
	return t, err
}

// DeleteTarget deletes a target and its incidents in one transaction; the
// remaining probe data cascades. deleted is false when the target did not exist.
func (s *Store) DeleteTarget(ctx context.Context, id uuid.UUID) (deleted bool, err error) {
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	// Incidents retain foreign keys to targets and deployment events, so remove
	// them before deleting the target.
	if _, err = tx.Exec(ctx, `DELETE FROM incidents WHERE target_id=$1`, id); err != nil {
		return false, err
	}
	result, err := tx.Exec(ctx, `DELETE FROM targets WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	if result.RowsAffected() == 0 {
		return false, nil
	}
	return true, tx.Commit(ctx)
}

// SetSchedule updates a target's interval, restarts the wait for results, and returns the target and its private agent, if any.
func (s *Store) SetSchedule(ctx context.Context, id uuid.UUID, seconds int) (probe.Target, *uuid.UUID, error) {
	var t probe.Target
	var agentID *uuid.UUID
	err := scanTarget(s.pg.QueryRow(ctx, `UPDATE targets SET schedule_interval_seconds=$1,watched_from=now(),unmonitored_since=CASE WHEN $1>0 THEN unmonitored_since END WHERE id=$2 RETURNING `+targetColumns+`,agent_id`, seconds, id), &t, &agentID)
	return t, agentID, err
}

// PauseTarget sets a target's interval to zero.
func (s *Store) PauseTarget(ctx context.Context, id uuid.UUID) (probe.Target, error) {
	var t probe.Target
	err := scanTarget(s.pg.QueryRow(ctx, `UPDATE targets SET schedule_interval_seconds=0,unmonitored_since=NULL WHERE id=$1 RETURNING `+targetColumns, id), &t)
	return t, err
}

// ScheduledTargets implements scheduler.Source: targets with an interval that
// no private agent is assigned to and that the server is able to probe.
func (s *Store) ScheduledTargets(ctx context.Context) ([]scheduler.Schedule, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,schedule_interval_seconds FROM targets WHERE schedule_interval_seconds > 0 AND agent_id IS NULL AND type <> 'centralwatch'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scheduler.Schedule
	for rows.Next() {
		var id uuid.UUID
		var seconds int
		if err := rows.Scan(&id, &seconds); err != nil {
			return nil, err
		}
		out = append(out, scheduler.Schedule{TargetID: id, Interval: time.Duration(seconds) * time.Second})
	}
	return out, rows.Err()
}

// Baseline implements probe.BaselineStore.
func (s *Store) Baseline(ctx context.Context, targetID uuid.UUID) (map[string]string, bool, error) {
	var stored []byte
	err := s.pg.QueryRow(ctx, `SELECT shape FROM response_baselines WHERE target_id=$1`, targetID).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	shape := map[string]string{}
	if err := json.Unmarshal(stored, &shape); err != nil {
		return nil, false, err
	}
	return shape, true, nil
}

// SaveBaseline implements probe.BaselineStore.
func (s *Store) SaveBaseline(ctx context.Context, targetID uuid.UUID, shape map[string]string) error {
	encoded, _ := json.Marshal(shape)
	_, err := s.pg.Exec(ctx, `INSERT INTO response_baselines(target_id,shape) VALUES($1,$2)`, targetID, encoded)
	return err
}

// StartRun records a run as running.
func (s *Store) StartRun(ctx context.Context, targetID uuid.UUID, trigger string, startedAt time.Time) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `INSERT INTO probe_runs(target_id,triggered_by,started_at,overall_status) VALUES($1,$2,$3,'running') RETURNING id`, targetID, trigger, startedAt).Scan(&id)
	return id, err
}

// InsertCompletedRun records a run that finished elsewhere (a private agent).
func (s *Store) InsertCompletedRun(ctx context.Context, targetID uuid.UUID, trigger string, startedAt, finishedAt time.Time, status string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `WITH heard AS (UPDATE targets SET last_result_at=now() WHERE id=$1) INSERT INTO probe_runs(target_id,triggered_by,started_at,finished_at,overall_status) VALUES($1,$2,$3,$4,$5) RETURNING id`, targetID, trigger, startedAt, finishedAt, status).Scan(&id)
	return id, err
}

// InsertScenarioRun implements probe.RunStore. The run, its steps and its layer
// results are saved in one transaction.
func (s *Store) InsertScenarioRun(ctx context.Context, in probe.ScenarioRun, results []probe.LayerResult) (id uuid.UUID, created bool, err error) {
	var steps any
	if len(in.Steps) > 0 {
		b, err := json.Marshal(in.Steps)
		if err != nil {
			return uuid.Nil, false, err
		}
		steps = string(b)
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return uuid.Nil, false, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `
INSERT INTO probe_runs(target_id,triggered_by,started_at,finished_at,overall_status,client_run_id,steps,error_reason)
VALUES($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''))
ON CONFLICT (target_id, client_run_id) WHERE client_run_id IS NOT NULL DO NOTHING
RETURNING id`, in.TargetID, "agent:"+in.AgentID.String(), in.StartedAt, in.FinishedAt, in.Outcome, in.ClientRunID, steps, in.ErrorReason).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) { // already stored: the first content wins
		err = tx.QueryRow(ctx, `SELECT id FROM probe_runs WHERE target_id=$1 AND client_run_id=$2`, in.TargetID, in.ClientRunID).Scan(&id)
		return id, false, err
	}
	if err != nil {
		return uuid.Nil, false, err
	}
	for _, r := range results {
		if err = saveResult(ctx, tx, id, r); err != nil {
			return uuid.Nil, false, err
		}
	}
	if in.Outcome != probe.StatusError {
		if _, err = tx.Exec(ctx, `UPDATE targets SET last_result_at=now() WHERE id=$1`, in.TargetID); err != nil {
			return uuid.Nil, false, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return uuid.Nil, false, err
	}
	return id, true, nil
}

// HasNewerRun implements probe.RunStore.
func (s *Store) HasNewerRun(ctx context.Context, runID uuid.UUID) (bool, error) {
	var newer bool
	err := s.pg.QueryRow(ctx, `
SELECT EXISTS (
  SELECT 1 FROM probe_runs r JOIN probe_runs n ON n.target_id=r.target_id AND n.id<>r.id
   WHERE r.id=$1 AND n.overall_status IN ('pass','fail') AND n.finished_at >= r.finished_at)`, runID).Scan(&newer)
	return newer, err
}

// SaveResult records one layer result of a run.
func (s *Store) SaveResult(ctx context.Context, runID uuid.UUID, r probe.LayerResult) error {
	return saveResult(ctx, s.pg, runID, r)
}

// execer is a connection pool or a transaction.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func saveResult(ctx context.Context, db execer, runID uuid.UUID, r probe.LayerResult) error {
	var diagnostics any
	if r.Diagnostics != nil {
		b, _ := json.Marshal(r.Diagnostics)
		diagnostics = string(b)
	}
	_, err := db.Exec(ctx, `INSERT INTO probe_results(run_id,layer,status,latency_ms,error_msg,checked_at,diagnostics) VALUES($1,$2,$3,$4,$5,$6,$7)`, runID, r.Layer, r.Status, r.LatencyMS, r.ErrorMessage, r.CheckedAt, diagnostics)
	return err
}

// FinishRun records a run's end and overall status.
func (s *Store) FinishRun(ctx context.Context, runID uuid.UUID, finishedAt time.Time, status string) error {
	_, err := s.pg.Exec(ctx, `UPDATE probe_runs SET finished_at=$1,overall_status=$2 WHERE id=$3`, finishedAt, status, runID)
	return err
}

// ListRuns returns a target's 50 newest runs. Results holds only their failed
// layers, which is what a list shows; Run returns all of them.
func (s *Store) ListRuns(ctx context.Context, targetID uuid.UUID) ([]probe.Run, error) {
	rows, err := s.pg.Query(ctx, `
SELECT r.id,r.target_id,r.overall_status,r.started_at,r.finished_at,COALESCE(r.error_reason,''),
  COALESCE(f.layer,0),COALESCE(f.status,''),COALESCE(f.latency_ms,0),COALESCE(f.error_msg,''),COALESCE(f.checked_at,r.started_at)
  FROM (SELECT * FROM probe_runs WHERE target_id=$1 ORDER BY started_at DESC LIMIT 50) r
  LEFT JOIN probe_results f ON f.run_id=r.id AND f.status='fail'
 ORDER BY r.started_at DESC,r.id,f.layer`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []probe.Run{}
	for rows.Next() {
		var r probe.Run
		var x probe.LayerResult
		_ = rows.Scan(&r.ID, &r.TargetID, &r.OverallStatus, &r.StartedAt, (*zeronull.Timestamptz)(&r.FinishedAt), &r.ErrorReason, &x.Layer, &x.Status, &x.LatencyMS, &x.ErrorMessage, &x.CheckedAt)
		if len(out) == 0 || out[len(out)-1].ID != r.ID {
			out = append(out, r)
		}
		if x.Layer > 0 {
			last := &out[len(out)-1]
			last.Results = append(last.Results, x)
		}
	}
	return out, nil
}

// Run returns a run with its steps and its layer results in layer order.
func (s *Store) Run(ctx context.Context, id uuid.UUID) (probe.Run, error) {
	var r probe.Run
	var steps []byte
	err := s.pg.QueryRow(ctx, `SELECT id,target_id,overall_status,started_at,finished_at,steps,COALESCE(error_reason,'') FROM probe_runs WHERE id=$1`, id).Scan(&r.ID, &r.TargetID, &r.OverallStatus, &r.StartedAt, (*zeronull.Timestamptz)(&r.FinishedAt), &steps, &r.ErrorReason)
	if err != nil {
		return r, err
	}
	if steps != nil {
		if err := json.Unmarshal(steps, &r.Steps); err != nil {
			return r, err
		}
	}
	rows, err := s.pg.Query(ctx, `SELECT layer,status,latency_ms,COALESCE(error_msg,''),checked_at,COALESCE(diagnostics,'{}'::jsonb) FROM probe_results WHERE run_id=$1 ORDER BY layer`, id)
	if err != nil {
		return r, nil
	}
	defer rows.Close()
	for rows.Next() {
		var x probe.LayerResult
		var diagnostics []byte
		_ = rows.Scan(&x.Layer, &x.Status, &x.LatencyMS, &x.ErrorMessage, &x.CheckedAt, &diagnostics)
		if len(diagnostics) > 0 && string(diagnostics) != "null" {
			_ = json.Unmarshal(diagnostics, &x.Diagnostics)
		}
		r.Results = append(r.Results, x)
	}
	return r, nil
}

// RecordDeployment stores a deployment event; a repeated delivery ID is ignored.
func (s *Store) RecordDeployment(ctx context.Context, targetID uuid.UUID, version, deployedBy string, deployedAt time.Time, source, deliveryID string) error {
	_, err := s.pg.Exec(ctx, `INSERT INTO deployment_events(target_id,version,deployed_by,deployed_at,source,delivery_id) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (delivery_id) DO NOTHING`, targetID, version, deployedBy, deployedAt, source, deliveryID)
	return err
}
