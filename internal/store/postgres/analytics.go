package postgres

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/store"
)

// This file holds analytics, SLOs, the overview and operations queries.

// WindowStats returns per-target run counts, uptime, and average run latency
// (sum of layer latencies) for the trailing hours, ordered by target name.
// Error runs say nothing about the API, so every count in this file skips them.
func (s *Store) WindowStats(ctx context.Context, hours int) ([]store.TargetWindowStats, error) {
	rows, err := s.pg.Query(ctx, `SELECT t.id,t.name,COUNT(r.id),COUNT(r.id) FILTER (WHERE r.overall_status='pass'),COUNT(r.id) FILTER (WHERE r.overall_status='fail'),COALESCE(AVG(x.latency),0) FROM targets t LEFT JOIN probe_runs r ON r.target_id=t.id AND r.overall_status <> 'error' AND r.started_at >= now() - ($1 * interval '1 hour') LEFT JOIN LATERAL (SELECT SUM(latency_ms) AS latency FROM probe_results WHERE run_id=r.id) x ON true GROUP BY t.id,t.name ORDER BY t.name`, hours)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.TargetWindowStats{}
	for rows.Next() {
		var st store.TargetWindowStats
		var latency float64
		if err := rows.Scan(&st.ID, &st.Name, &st.Runs, &st.Passed, &st.Failed, &latency); err != nil {
			return nil, err
		}
		if st.Runs > 0 {
			st.UptimePercent = float64(st.Passed) * 100 / float64(st.Runs)
		}
		st.AverageLatencyMS = int(latency)
		out = append(out, st)
	}
	return out, rows.Err()
}

// TargetSummaries returns every target's type, base URL and monitoring state by ID. Errors
// yield an empty map, so the overview still renders.
func (s *Store) TargetSummaries(ctx context.Context) map[uuid.UUID]probe.Target {
	out := map[uuid.UUID]probe.Target{}
	if rows, err := s.pg.Query(ctx, `SELECT id,type,base_url,unmonitored_since FROM targets`); err == nil {
		for rows.Next() {
			var t probe.Target
			if rows.Scan(&t.ID, &t.Type, &t.BaseURL, &t.UnmonitoredSince) == nil {
				out[t.ID] = t
			}
		}
		rows.Close()
	}
	return out
}

// LatestRuns returns each target's most recent finished run, which can be an
// error run: the target is then neither healthy nor failing. Errors yield an
// empty map.
func (s *Store) LatestRuns(ctx context.Context) map[uuid.UUID]store.LatestRun {
	out := map[uuid.UUID]store.LatestRun{}
	if rows, err := s.pg.Query(ctx, `SELECT DISTINCT ON (target_id) target_id,overall_status,started_at FROM probe_runs WHERE overall_status <> 'running' ORDER BY target_id, started_at DESC`); err == nil {
		for rows.Next() {
			var id uuid.UUID
			var l store.LatestRun
			if rows.Scan(&id, &l.Status, &l.At) == nil {
				out[id] = l
			}
		}
		rows.Close()
	}
	return out
}

// HourlyCounts returns, per target, [passed, failed] run counts keyed by
// whole hours before now (0 = the most recent hour), for the last `hours`.
// Errors yield an empty map.
func (s *Store) HourlyCounts(ctx context.Context, now time.Time, hours int) map[uuid.UUID]map[int][2]int {
	out := map[uuid.UUID]map[int][2]int{}
	if rows, err := s.pg.Query(ctx, `SELECT target_id, LEAST(FLOOR(EXTRACT(EPOCH FROM ($1::timestamptz - started_at)) / 3600)::int, $2::int - 1), COUNT(*) FILTER (WHERE overall_status='pass'), COUNT(*) FILTER (WHERE overall_status='fail') FROM probe_runs WHERE started_at > $1::timestamptz - ($2 * interval '1 hour') AND started_at <= $1::timestamptz GROUP BY 1,2`, now, hours); err == nil {
		for rows.Next() {
			var id uuid.UUID
			var ago, pass, fail int
			if rows.Scan(&id, &ago, &pass, &fail) == nil {
				if out[id] == nil {
					out[id] = map[int][2]int{}
				}
				out[id][ago] = [2]int{pass, fail}
			}
		}
		rows.Close()
	}
	return out
}

// SLOWindows returns every configured SLO with its run counts. Errors yield nil.
func (s *Store) SLOWindows(ctx context.Context) []store.SLOWindow {
	var out []store.SLOWindow
	if rows, err := s.pg.Query(ctx, `SELECT s.target_id,s.target_uptime_percent,s.window_hours,x.total,x.passed FROM slo_targets s LEFT JOIN LATERAL (SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE overall_status='pass') AS passed FROM probe_runs r WHERE r.target_id=s.target_id AND r.overall_status <> 'error' AND r.started_at >= now() - (s.window_hours * interval '1 hour')) x ON true`); err == nil {
		for rows.Next() {
			var w store.SLOWindow
			if rows.Scan(&w.TargetID, &w.TargetUptimePercent, &w.WindowHours, &w.Total, &w.Passed) == nil {
				out = append(out, w)
			}
		}
		rows.Close()
	}
	return out
}

// Trends buckets runs by bucket ("hour" or "day") over the trailing hours,
// optionally for one target (targetID "" means all).
func (s *Store) Trends(ctx context.Context, bucket string, hours int, targetID string) ([]store.TrendPoint, error) {
	rows, err := s.pg.Query(ctx, `SELECT date_trunc($1,started_at),COUNT(*),COUNT(*) FILTER (WHERE overall_status='pass'),COALESCE(AVG((SELECT SUM(latency_ms) FROM probe_results WHERE run_id=probe_runs.id)),0),COUNT(*) FILTER (WHERE overall_status='fail') FROM probe_runs WHERE overall_status <> 'error' AND started_at>=now()-($2*interval '1 hour') AND (NULLIF($3,'')::uuid IS NULL OR target_id=NULLIF($3,'')::uuid) GROUP BY 1 ORDER BY 1`, bucket, hours, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.TrendPoint{}
	for rows.Next() {
		var p store.TrendPoint
		_ = rows.Scan(&p.At, &p.Total, &p.Passed, &p.AverageLatencyMS, &p.Failed)
		out = append(out, p)
	}
	return out, nil
}

// LayerFailures counts failed layer results over the trailing hours,
// optionally for one target (targetID "" means all).
func (s *Store) LayerFailures(ctx context.Context, hours int, targetID string) (map[int]int, error) {
	rows, err := s.pg.Query(ctx, `SELECT p.layer,COUNT(*) FROM probe_results p JOIN probe_runs r ON r.id=p.run_id WHERE p.status='fail' AND r.started_at>=now()-($1*interval '1 hour') AND (NULLIF($2,'')::uuid IS NULL OR r.target_id=NULLIF($2,'')::uuid) GROUP BY p.layer ORDER BY p.layer`, hours, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[int]int{1: 0, 2: 0, 3: 0, 4: 0}
	for rows.Next() {
		var layer, count int
		_ = rows.Scan(&layer, &count)
		counts[layer] = count
	}
	return counts, nil
}

// SLO returns a target's objective.
func (s *Store) SLO(ctx context.Context, targetID uuid.UUID) (targetPercent float64, windowHours int, err error) {
	err = s.pg.QueryRow(ctx, `SELECT target_uptime_percent,window_hours FROM slo_targets WHERE target_id=$1`, targetID).Scan(&targetPercent, &windowHours)
	return targetPercent, windowHours, err
}

// RunCounts returns a target's total and passed runs over the trailing hours
// (zero on error).
func (s *Store) RunCounts(ctx context.Context, targetID uuid.UUID, hours int) (total, passed int) {
	_ = s.pg.QueryRow(ctx, `SELECT COUNT(*),COUNT(*) FILTER (WHERE overall_status='pass') FROM probe_runs WHERE target_id=$1 AND overall_status <> 'error' AND started_at >= now() - ($2 * interval '1 hour')`, targetID, hours).Scan(&total, &passed)
	return total, passed
}

// UpsertSLO creates or replaces a target's objective.
func (s *Store) UpsertSLO(ctx context.Context, targetID uuid.UUID, targetPercent float64, windowHours int) error {
	_, err := s.pg.Exec(ctx, `INSERT INTO slo_targets(target_id,target_uptime_percent,window_hours,updated_at) VALUES($1,$2,$3,now()) ON CONFLICT(target_id) DO UPDATE SET target_uptime_percent=EXCLUDED.target_uptime_percent,window_hours=EXCLUDED.window_hours,updated_at=now()`, targetID, targetPercent, windowHours)
	return err
}

// OperationsCounts returns the totals on the operations page (zero on error).
func (s *Store) OperationsCounts(ctx context.Context) store.OperationsCounts {
	var c store.OperationsCounts
	_ = s.pg.QueryRow(ctx, `SELECT count(*) FROM targets`).Scan(&c.Targets)
	_ = s.pg.QueryRow(ctx, `SELECT count(*) FROM alert_rules WHERE enabled=true`).Scan(&c.EnabledAlertRules)
	_ = s.pg.QueryRow(ctx, `SELECT count(*) FROM agents WHERE revoked_at IS NULL`).Scan(&c.ActiveAgents)
	return c
}

// CleanupRetention deletes runs, incidents, workflow runs, audit events,
// sessions and reset tokens older than days, in one transaction.
func (s *Store) CleanupRetention(ctx context.Context, days int) error {
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, query := range []string{
		`DELETE FROM incidents i USING probe_runs r WHERE i.run_id=r.id AND r.started_at < now()-make_interval(days=>$1)`,
		`DELETE FROM probe_runs WHERE started_at < now()-make_interval(days=>$1)`,
		`DELETE FROM transaction_runs WHERE finished_at < now()-make_interval(days=>$1)`,
		`DELETE FROM audit_events WHERE created_at < now()-make_interval(days=>$1)`,
		`DELETE FROM user_sessions WHERE expires_at < now()-make_interval(days=>$1)`,
		`DELETE FROM password_reset_tokens WHERE expires_at < now()-make_interval(days=>$1)`,
	} {
		if _, err = tx.Exec(ctx, query, days); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
