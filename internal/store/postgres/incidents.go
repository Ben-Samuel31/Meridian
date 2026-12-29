package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/incident"
	"github.com/meridian-observability/meridian/internal/store"
)

// This file holds incidents, alert rules and alert deliveries.

// AttributionEvidence implements incident.Store. For each of the target's
// deployments in the lookback before at it reads whether the last finished
// run before the deployment passed, and how many runs passed after it; it
// then counts other targets whose latest run in the simultaneous window
// failed.
func (s *Store) AttributionEvidence(ctx context.Context, targetID uuid.UUID, at time.Time) (incident.Evidence, error) {
	var e incident.Evidence
	rows, err := s.pg.Query(ctx, `
SELECT d.id, d.version, COALESCE(d.deployed_by,''), d.deployed_at,
       (SELECT r.overall_status='pass' FROM probe_runs r
         WHERE r.target_id=d.target_id AND r.overall_status IN ('pass','fail') AND r.started_at < d.deployed_at
         ORDER BY r.started_at DESC LIMIT 1),
       (SELECT COUNT(*) FROM probe_runs r
         WHERE r.target_id=d.target_id AND r.overall_status='pass' AND r.started_at >= d.deployed_at AND r.started_at <= $2::timestamptz)
  FROM deployment_events d
 WHERE d.target_id=$1 AND d.deployed_at <= $2::timestamptz AND d.deployed_at > $2::timestamptz - $3::float8 * interval '1 second'
 ORDER BY d.deployed_at DESC
 LIMIT $4`, targetID, at, incident.DeploymentLookback.Seconds(), incident.MaxDeployments)
	if err != nil {
		return e, err
	}
	defer rows.Close()
	for rows.Next() {
		var d incident.DeploymentEvidence
		if err := rows.Scan(&d.ID, &d.Version, &d.DeployedBy, &d.DeployedAt, &d.HealthyBefore, &d.PassesSince); err != nil {
			return e, err
		}
		e.Deployments = append(e.Deployments, d)
	}
	if err := rows.Err(); err != nil {
		return e, err
	}
	err = s.pg.QueryRow(ctx, `
SELECT COUNT(*) FILTER (WHERE overall_status='fail'), COUNT(*) FROM (
  SELECT DISTINCT ON (target_id) target_id, overall_status FROM probe_runs
   WHERE target_id <> $1 AND overall_status IN ('pass','fail')
     AND finished_at > $2::timestamptz - $3::float8 * interval '1 second' AND finished_at <= $2::timestamptz
   ORDER BY target_id, started_at DESC) latest`, targetID, at, incident.SimultaneousWindow.Seconds()).Scan(&e.OthersFailing, &e.OthersActive)
	return e, err
}

// markRecorded starts a statement that changes incidents for the run in $1. It
// yields no row when the run was already recorded; a concurrent repeat waits
// for the first and then finds none either.
const markRecorded = `
WITH marked AS (
  UPDATE probe_runs SET incident_recorded_at=now()
   WHERE id=$1::uuid AND incident_recorded_at IS NULL RETURNING id)`

// UpsertIncident implements incident.Store.
func (s *Store) UpsertIncident(ctx context.Context, a incident.Attribution) (uuid.UUID, int, bool, error) {
	var id uuid.UUID
	var count int
	err := s.pg.QueryRow(ctx, markRecorded+`
INSERT INTO incidents(target_id,run_id,failed_layer,attributed_to,nearest_deploy_id,deploy_delta_mins,causes)
SELECT $2::uuid,marked.id,$3::int,$4::text,$5::uuid,$6::int,$7::jsonb FROM marked
 WHERE NOT EXISTS (SELECT 1 FROM incidents WHERE run_id=$1::uuid)
ON CONFLICT (target_id, failed_layer) WHERE status IN ('open','acknowledged')
DO UPDATE SET run_id=EXCLUDED.run_id, attributed_to=EXCLUDED.attributed_to,
  nearest_deploy_id=EXCLUDED.nearest_deploy_id, deploy_delta_mins=EXCLUDED.deploy_delta_mins,
  causes=EXCLUDED.causes, last_seen_at=now(), failure_count=incidents.failure_count+1
  WHERE incidents.run_id <> EXCLUDED.run_id
RETURNING id, failure_count`, a.RunID, a.TargetID, a.Layer, a.Class, a.DeployID, a.DeployDeltaMins, causesJSON(a.Causes)).Scan(&id, &count)
	if errors.Is(err, pgx.ErrNoRows) { // this run is already recorded
		err = s.pg.QueryRow(ctx, `SELECT id FROM incidents WHERE run_id=$1`, a.RunID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) { // and a newer run has replaced it since
			return uuid.Nil, 0, false, nil
		}
		return id, 0, false, err
	}
	return id, count, err == nil, err
}

// causesJSON encodes causes for the causes column; nil becomes [].
func causesJSON(causes []incident.Cause) []byte {
	if causes == nil {
		causes = []incident.Cause{}
	}
	b, _ := json.Marshal(causes)
	return b
}

// ResolveOpenIncidents implements incident.Store.
func (s *Store) ResolveOpenIncidents(ctx context.Context, targetID, runID uuid.UUID, at time.Time) error {
	// GREATEST: an agent's clock can be slow.
	_, err := s.pg.Exec(ctx, markRecorded+`
UPDATE incidents SET status='resolved',
  resolved_at=GREATEST(first_seen_at,$3::timestamptz),
  last_seen_at=GREATEST(last_seen_at,$3::timestamptz)
  FROM marked WHERE target_id=$2::uuid AND status IN ('open','acknowledged')`, runID, targetID, at)
	return err
}

// ListIncidents returns up to 100 incidents, unresolved first, most recently seen first.
func (s *Store) ListIncidents(ctx context.Context) ([]store.Incident, error) {
	rows, err := s.pg.Query(ctx, `SELECT i.id,i.target_id,i.run_id,i.failed_layer,i.attributed_to,i.nearest_deploy_id,i.deploy_delta_mins,i.created_at,i.status,i.first_seen_at,i.last_seen_at,i.resolved_at,i.failure_count,i.owner,i.acknowledged_at,i.acknowledgement_note,i.resolution_note,t.name,i.causes FROM incidents i JOIN targets t ON t.id=i.target_id ORDER BY CASE WHEN i.status='resolved' THEN 1 ELSE 0 END,i.last_seen_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Incident{}
	for rows.Next() {
		var x store.Incident
		var causes []byte
		_ = rows.Scan(&x.ID, &x.TargetID, &x.RunID, &x.FailedLayer, &x.AttributedTo, &x.NearestDeployID, &x.DeployDeltaMins, &x.CreatedAt, &x.Status, &x.FirstSeenAt, &x.LastSeenAt, &x.ResolvedAt, &x.FailureCount, &x.Owner, &x.AcknowledgedAt, &x.AcknowledgementNote, &x.ResolutionNote, &x.TargetName, &causes)
		x.Causes = []incident.Cause{}
		_ = json.Unmarshal(causes, &x.Causes)
		out = append(out, x)
	}
	return out, nil
}

// AcknowledgeIncident assigns an owner to an unresolved incident and returns the rows changed.
func (s *Store) AcknowledgeIncident(ctx context.Context, id uuid.UUID, owner, note string) (int64, error) {
	tag, err := s.pg.Exec(ctx, `UPDATE incidents SET status='acknowledged',owner=$1,acknowledged_at=now(),acknowledgement_note=$2 WHERE id=$3 AND status IN ('open','acknowledged')`, owner, note, id)
	return tag.RowsAffected(), err
}

// ResolveIncident resolves an unresolved incident and returns the rows changed.
func (s *Store) ResolveIncident(ctx context.Context, id uuid.UUID, note string) (int64, error) {
	tag, err := s.pg.Exec(ctx, `UPDATE incidents SET status='resolved',resolved_at=now(),resolution_note=$1 WHERE id=$2 AND status IN ('open','acknowledged')`, note, id)
	return tag.RowsAffected(), err
}

// RulesForFailure implements alert.Store.
func (s *Store) RulesForFailure(ctx context.Context, targetID uuid.UUID, count int) ([]alert.Rule, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,name,webhook_url,email_to FROM alert_rules WHERE target_id=$1 AND enabled=true AND min_failure_count=$2`, targetID, count)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []alert.Rule
	for rows.Next() {
		var r alert.Rule
		if rows.Scan(&r.ID, &r.Name, &r.Webhook, &r.EmailTo) != nil {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// Rule implements alert.Store.
func (s *Store) Rule(ctx context.Context, id uuid.UUID) (alert.Rule, error) {
	r := alert.Rule{ID: id}
	err := s.pg.QueryRow(ctx, `SELECT name,webhook_url,email_to FROM alert_rules WHERE id=$1`, id).Scan(&r.Name, &r.Webhook, &r.EmailTo)
	return r, err
}

// RecordDelivery implements alert.Store.
func (s *Store) RecordDelivery(ctx context.Context, d alert.Delivery) {
	_, _ = s.pg.Exec(ctx, `INSERT INTO alert_deliveries(rule_id,incident_id,channel,status,attempt,response_status,error_message) VALUES($1,$2,$3,$4,$5,NULLIF($6,0),NULLIF($7,''))`, d.RuleID, d.IncidentID, d.Channel, d.Status, d.Attempt, d.ResponseStatus, d.Message)
}

// MonitoringChanges implements alert.Store. An agent's target has stopped when
// no pass or fail arrived for three intervals, and at least five minutes. Both
// states change in this statement, so each change is returned once, also with
// several servers.
func (s *Store) MonitoringChanges(ctx context.Context, now, upSince time.Time) ([]alert.MonitoringChange, error) {
	rows, err := s.pg.Query(ctx, `
WITH stopped AS (
  UPDATE targets t SET unmonitored_since=GREATEST(t.watched_from,t.last_result_at)
    FROM agents a
   WHERE a.id=t.agent_id AND t.schedule_interval_seconds > 0 AND t.unmonitored_since IS NULL
     AND GREATEST(t.watched_from,t.last_result_at,$2::timestamptz) < $1::timestamptz - GREATEST(3*t.schedule_interval_seconds,300) * interval '1 second'
  RETURNING t.id,t.name,a.id AS agent_id,a.name AS agent,true AS stopped,
    a.revoked_at IS NULL AND COALESCE(a.last_seen_at > $1::timestamptz - interval '2 minutes',false) AS connected),
resumed AS (
  UPDATE targets t SET unmonitored_since=NULL
    FROM agents a
   WHERE a.id=t.agent_id AND t.last_result_at > t.unmonitored_since
  RETURNING t.id,t.name,a.id,a.name,false,true)
SELECT r.id,r.name,r.webhook_url,r.email_to,c.name,c.agent_id,c.agent,c.stopped,c.connected
  FROM (SELECT * FROM stopped UNION ALL SELECT * FROM resumed) c
  JOIN alert_rules r ON r.target_id=c.id AND r.enabled
 ORDER BY c.name,r.created_at`, now, upSince)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []alert.MonitoringChange
	for rows.Next() {
		var c alert.MonitoringChange
		if err := rows.Scan(&c.Rule.ID, &c.Rule.Name, &c.Rule.Webhook, &c.Rule.EmailTo, &c.Target, &c.AgentID, &c.Agent, &c.Stopped, &c.Connected); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// PlaintextWebhookRules implements alert.Store.
func (s *Store) PlaintextWebhookRules(ctx context.Context) ([]alert.Rule, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,webhook_url FROM alert_rules WHERE webhook_url NOT LIKE 'enc:v1:%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []alert.Rule
	for rows.Next() {
		var r alert.Rule
		if err := rows.Scan(&r.ID, &r.Webhook); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetRuleWebhook implements alert.Store.
func (s *Store) SetRuleWebhook(ctx context.Context, id uuid.UUID, webhook string) error {
	_, err := s.pg.Exec(ctx, `UPDATE alert_rules SET webhook_url=$1 WHERE id=$2`, webhook, id)
	return err
}

// ListAlertRules returns all alert rules, newest first.
func (s *Store) ListAlertRules(ctx context.Context) ([]store.AlertRule, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,target_id,name,min_failure_count,webhook_url,email_to,enabled,created_at FROM alert_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.AlertRule{}
	for rows.Next() {
		var r store.AlertRule
		_ = rows.Scan(&r.ID, &r.TargetID, &r.Name, &r.MinFailureCount, &r.Webhook, &r.EmailTo, &r.Enabled, &r.CreatedAt)
		out = append(out, r)
	}
	return out, nil
}

// CreateAlertRule stores a rule; webhook must already be encrypted.
func (s *Store) CreateAlertRule(ctx context.Context, targetID uuid.UUID, name string, minFailureCount int, webhook, emailTo string, enabled bool) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `INSERT INTO alert_rules(target_id,name,min_failure_count,webhook_url,email_to,enabled) VALUES($1,$2,$3,$4,$5,$6) RETURNING id`, targetID, name, minFailureCount, webhook, emailTo, enabled).Scan(&id)
	return id, err
}

// DeleteAlertRule deletes a rule and returns the rows deleted.
func (s *Store) DeleteAlertRule(ctx context.Context, id uuid.UUID) (int64, error) {
	tag, err := s.pg.Exec(ctx, `DELETE FROM alert_rules WHERE id=$1`, id)
	return tag.RowsAffected(), err
}

// ListAlertDeliveries returns a rule's 100 most recent delivery attempts.
func (s *Store) ListAlertDeliveries(ctx context.Context, ruleID uuid.UUID) ([]store.AlertDelivery, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,incident_id,channel,status,attempt,response_status,error_message,created_at FROM alert_deliveries WHERE rule_id=$1 ORDER BY created_at DESC LIMIT 100`, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.AlertDelivery{}
	for rows.Next() {
		var d store.AlertDelivery
		if rows.Scan(&d.ID, &d.IncidentID, &d.Channel, &d.Status, &d.Attempt, &d.ResponseStatus, &d.ErrorMessage, &d.CreatedAt) == nil {
			out = append(out, d)
		}
	}
	return out, nil
}
