package postgres

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/store"
)

// This file holds private agents and transaction workflows.

// ListAgents returns all agents with their assigned-target counts, newest first.
func (s *Store) ListAgents(ctx context.Context) ([]store.Agent, error) {
	rows, err := s.pg.Query(ctx, `SELECT a.id,a.name,a.last_seen_at,a.revoked_at,a.created_at,COUNT(t.id) FROM agents a LEFT JOIN targets t ON t.agent_id=a.id GROUP BY a.id ORDER BY a.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Agent{}
	for rows.Next() {
		var a store.Agent
		if rows.Scan(&a.ID, &a.Name, &a.LastSeenAt, &a.RevokedAt, &a.CreatedAt, &a.AssignedTargets) == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// CreateAgent stores an agent's key hash; it fails if the name is taken.
func (s *Store) CreateAgent(ctx context.Context, name, keyHash string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `INSERT INTO agents(name,key_hash) VALUES($1,$2) RETURNING id`, name, keyHash).Scan(&id)
	return id, err
}

// RevokeAgent revokes an active agent and returns the rows changed.
func (s *Store) RevokeAgent(ctx context.Context, id uuid.UUID) (int64, error) {
	tag, err := s.pg.Exec(ctx, `UPDATE agents SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	return tag.RowsAffected(), err
}

// AgentActive reports whether an unrevoked agent exists.
func (s *Store) AgentActive(ctx context.Context, id uuid.UUID) (bool, error) {
	var active bool
	err := s.pg.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND revoked_at IS NULL)`, id).Scan(&active)
	return active, err
}

// AssignAgent sets (or with nil, clears) a target's private agent, restarts the
// wait for results, and returns the target's schedule interval in seconds.
func (s *Store) AssignAgent(ctx context.Context, targetID uuid.UUID, agentID *uuid.UUID) (int, error) {
	var interval int
	err := s.pg.QueryRow(ctx, `UPDATE targets SET agent_id=$1::uuid,watched_from=now(),unmonitored_since=CASE WHEN $1::uuid IS NOT NULL THEN unmonitored_since END WHERE id=$2 RETURNING schedule_interval_seconds`, agentID, targetID).Scan(&interval)
	return interval, err
}

// TouchAgent records that an agent was seen.
func (s *Store) TouchAgent(ctx context.Context, id uuid.UUID) {
	_, _ = s.pg.Exec(ctx, `UPDATE agents SET last_seen_at=now() WHERE id=$1`, id)
}

// AgentTargets returns the targets assigned to an agent, ordered by name.
func (s *Store) AgentTargets(ctx context.Context, agentID uuid.UUID) ([]probe.Target, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,name,base_url,type,schedule_interval_seconds FROM targets WHERE agent_id=$1 ORDER BY name`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []probe.Target
	for rows.Next() {
		var t probe.Target
		if rows.Scan(&t.ID, &t.Name, &t.BaseURL, &t.Type, &t.ScheduleIntervalSeconds) == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

// TargetAssignedTo reports whether a target is assigned to an agent.
func (s *Store) TargetAssignedTo(ctx context.Context, targetID, agentID uuid.UUID) (bool, error) {
	var assigned bool
	err := s.pg.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM targets WHERE id=$1 AND agent_id=$2)`, targetID, agentID).Scan(&assigned)
	return assigned, err
}

// ListWorkflows returns all workflows with their target names, newest first.
func (s *Store) ListWorkflows(ctx context.Context) ([]store.Workflow, error) {
	rows, err := s.pg.Query(ctx, `SELECT w.id,w.target_id,w.name,w.steps,w.created_at,t.name FROM transaction_workflows w JOIN targets t ON t.id=w.target_id ORDER BY w.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Workflow{}
	for rows.Next() {
		var w store.Workflow
		if rows.Scan(&w.ID, &w.TargetID, &w.Name, &w.Steps, &w.CreatedAt, &w.TargetName) == nil {
			out = append(out, w)
		}
	}
	return out, nil
}

// CreateWorkflow stores a workflow; steps is its JSON array.
func (s *Store) CreateWorkflow(ctx context.Context, targetID uuid.UUID, name string, steps []byte) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pg.QueryRow(ctx, `INSERT INTO transaction_workflows(target_id,name,steps) VALUES($1,$2,$3) RETURNING id`, targetID, name, steps).Scan(&id)
	return id, err
}

// DeleteWorkflow deletes a workflow and returns the rows deleted.
func (s *Store) DeleteWorkflow(ctx context.Context, id uuid.UUID) (int64, error) {
	tag, err := s.pg.Exec(ctx, `DELETE FROM transaction_workflows WHERE id=$1`, id)
	return tag.RowsAffected(), err
}

// Workflow returns a workflow's target and JSON steps.
func (s *Store) Workflow(ctx context.Context, id uuid.UUID) (targetID uuid.UUID, steps []byte, err error) {
	err = s.pg.QueryRow(ctx, `SELECT target_id,steps FROM transaction_workflows WHERE id=$1`, id).Scan(&targetID, &steps)
	return targetID, steps, err
}

// RecordWorkflowRun stores a workflow run's outcome; failures are ignored.
func (s *Store) RecordWorkflowRun(ctx context.Context, workflowID uuid.UUID, startedAt, finishedAt time.Time, status string, results []byte) {
	_, _ = s.pg.Exec(ctx, `INSERT INTO transaction_runs(workflow_id,started_at,finished_at,status,results) VALUES($1,$2,$3,$4,$5)`, workflowID, startedAt, finishedAt, status, results)
}
