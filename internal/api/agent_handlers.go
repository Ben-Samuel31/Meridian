package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/probe"
)

func (s *Server) listAgents(c *gin.Context) {
	agents, err := s.db.ListAgents(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load agents"})
		return
	}
	out := []gin.H{}
	for _, x := range agents {
		out = append(out, gin.H{"id": x.ID, "name": x.Name, "last_seen_at": x.LastSeenAt, "revoked_at": x.RevokedAt, "created_at": x.CreatedAt, "assigned_targets": x.AssignedTargets})
	}
	c.JSON(200, out)
}

func (s *Server) createAgent(c *gin.Context) {
	var in struct {
		Name string `json:"name"`
	}
	if c.ShouldBindJSON(&in) != nil || strings.TrimSpace(in.Name) == "" {
		c.JSON(400, gin.H{"error": "agent name is required"})
		return
	}
	key, keyHash, err := auth.NewToken(auth.AgentKeyPrefix)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not generate agent key"})
		return
	}
	id, err := s.db.CreateAgent(c, strings.TrimSpace(in.Name), keyHash)
	if err != nil {
		c.JSON(409, gin.H{"error": "agent name is already in use"})
		return
	}
	c.JSON(201, gin.H{"id": id, "name": strings.TrimSpace(in.Name), "agent_key": key})
}

func (s *Server) revokeAgent(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := s.db.RevokeAgent(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not revoke agent"})
		return
	}
	if revoked == 0 {
		c.JSON(404, gin.H{"error": "active agent not found"})
		return
	}
	c.Status(204)
}

func (s *Server) assignAgent(c *gin.Context) {
	targetID, ok := parseID(c)
	if !ok {
		return
	}
	var in struct {
		AgentID string `json:"agent_id"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "agent_id is required; use an empty value to unassign"})
		return
	}
	var agentID *uuid.UUID
	if strings.TrimSpace(in.AgentID) != "" {
		parsed, err := uuid.Parse(in.AgentID)
		if err != nil {
			c.JSON(400, gin.H{"error": "agent_id must be a UUID"})
			return
		}
		if active, err := s.db.AgentActive(c, parsed); err != nil || !active {
			c.JSON(404, gin.H{"error": "active agent not found"})
			return
		}
		agentID = &parsed
	}
	// Read the type first: failing after the write would leave it unscheduled.
	t, err := s.target(c, targetID)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	interval, err := s.db.AssignAgent(c, targetID, agentID)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	if agentID == nil && t.Type != probe.TypeCentralWatch {
		s.scheduler.Upsert(targetID, time.Duration(interval)*time.Second)
	} else {
		s.scheduler.Pause(targetID)
	}
	c.JSON(200, gin.H{"target_id": targetID, "agent_id": agentID})
}

func (s *Server) agentHeartbeat(c *gin.Context) {
	id, _ := uuid.Parse(c.GetString("agent_id"))
	s.db.TouchAgent(c, id)
	c.JSON(200, gin.H{"status": "connected", "agent_id": id})
}

func (s *Server) agentAssignments(c *gin.Context) {
	id, _ := uuid.Parse(c.GetString("agent_id"))
	s.db.TouchAgent(c, id)
	// An agent gets only the types it asks for. Without ?types= it gets the
	// ones meridian-agent can probe.
	kinds := c.Query("types")
	if kinds == "" {
		kinds = "rest,graphql"
	}
	wanted := map[string]bool{}
	for _, kind := range strings.Split(kinds, ",") {
		switch kind {
		case "rest", "graphql", probe.TypeCentralWatch:
			wanted[kind] = true
		case "":
		default:
			c.JSON(400, gin.H{"error": "types must list rest, graphql or centralwatch"})
			return
		}
	}
	targets, err := s.db.AgentTargets(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load assignments"})
		return
	}
	out := []gin.H{}
	for _, t := range targets {
		if !wanted[t.Type] {
			continue
		}
		cfg, err := s.mongo.Config(c, t.ID)
		if err == nil {
			out = append(out, gin.H{"target": t, "config": cfg})
		}
	}
	c.JSON(200, gin.H{"agent_id": id, "assignments": out})
}

func (s *Server) agentRun(c *gin.Context) {
	agentID, _ := uuid.Parse(c.GetString("agent_id"))
	var in struct {
		TargetID      uuid.UUID           `json:"target_id"`
		StartedAt     time.Time           `json:"started_at"`
		FinishedAt    time.Time           `json:"finished_at"`
		OverallStatus string              `json:"overall_status"`
		Results       []probe.LayerResult `json:"results"`
	}
	if c.ShouldBindJSON(&in) != nil || in.TargetID == uuid.Nil || (in.OverallStatus != "pass" && in.OverallStatus != "fail") || len(in.Results) != 4 {
		c.JSON(400, gin.H{"error": "target_id, pass/fail status, and four layer results are required"})
		return
	}
	if assigned, err := s.db.TargetAssignedTo(c, in.TargetID, agentID); err != nil || !assigned {
		c.JSON(403, gin.H{"error": "target is not assigned to this agent"})
		return
	}
	t, err := s.target(c, in.TargetID)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load the target"})
		return
	}
	if t.Type == probe.TypeCentralWatch {
		c.JSON(400, gin.H{"error": "centralwatch targets do not accept layer results"})
		return
	}
	runID, err := s.probes.RecordAgentRun(c, probe.AgentRun{AgentID: agentID, TargetID: in.TargetID, StartedAt: in.StartedAt, FinishedAt: in.FinishedAt, OverallStatus: in.OverallStatus, Results: in.Results})
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	s.db.TouchAgent(c, agentID)
	c.JSON(201, gin.H{"id": runID})
}

// Limits of POST /agent/v1/scenario-runs.
const (
	maxScenarioBody  = 1 << 20
	maxScenarioSteps = 200
	maxScenarioText  = 1000 // characters
)

// scenarioRunBody is the body of POST /agent/v1/scenario-runs. Unknown fields
// are ignored, so newer agents keep working.
type scenarioRunBody struct {
	RunID       uuid.UUID            `json:"run_id"`
	TargetID    uuid.UUID            `json:"target_id"`
	StartedAt   time.Time            `json:"started_at"`
	FinishedAt  time.Time            `json:"finished_at"`
	Outcome     string               `json:"outcome"`
	ErrorReason string               `json:"error_reason"`
	Steps       []probe.ScenarioStep `json:"steps"`
}

// clean removes NUL characters, which PostgreSQL cannot store, and a reason
// that does not belong to the outcome.
func (b *scenarioRunBody) clean() {
	strip := func(texts ...*string) {
		for _, text := range texts {
			*text = strings.ReplaceAll(*text, "\x00", "")
		}
	}
	strip(&b.ErrorReason)
	if b.Outcome != probe.StatusError {
		b.ErrorReason = ""
	}
	for i := range b.Steps {
		step := &b.Steps[i]
		strip(&step.Name, &step.Message)
		for j := range step.Checks {
			strip(&step.Checks[j].Kind, &step.Checks[j].Message)
		}
	}
}

// problem says why the run cannot be accepted, or returns "".
func (b *scenarioRunBody) problem() string {
	if b.RunID == uuid.Nil || b.TargetID == uuid.Nil || b.StartedAt.IsZero() || b.FinishedAt.IsZero() {
		return "run_id, target_id, started_at and finished_at are required"
	}
	if len(b.Steps) > maxScenarioSteps {
		return fmt.Sprintf("a run can have at most %d steps", maxScenarioSteps)
	}
	texts, failed := []string{b.ErrorReason}, false
	for _, step := range b.Steps {
		if step.Status != probe.StatusPass && step.Status != probe.StatusFail {
			return "every step status must be pass or fail"
		}
		if step.DurationMS < 0 || step.DurationMS > math.MaxInt32 {
			return "every duration_ms must be between 0 and 2147483647"
		}
		failed = failed || step.Status == probe.StatusFail
		texts = append(texts, step.Name, step.Message)
		for _, check := range step.Checks {
			texts = append(texts, check.Kind, check.Message)
		}
	}
	for _, text := range texts {
		if utf8.RuneCountInString(text) > maxScenarioText {
			return fmt.Sprintf("step names, check kinds, messages and error_reason can have at most %d characters", maxScenarioText)
		}
	}
	switch b.Outcome {
	case probe.StatusPass:
		if failed || len(b.Steps) == 0 {
			return "a pass needs at least one step and no failed step"
		}
	case probe.StatusFail:
		if !failed {
			return "a fail needs a failed step"
		}
	case probe.StatusError:
		if strings.TrimSpace(b.ErrorReason) == "" {
			return "an error needs an error_reason"
		}
	default:
		return "outcome must be pass, fail or error"
	}
	return ""
}

func (s *Server) agentScenarioRun(c *gin.Context) {
	agentID, _ := uuid.Parse(c.GetString("agent_id"))
	raw, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxScenarioBody))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		c.JSON(413, gin.H{"error": "a scenario run can be at most 1 MB"})
		return
	}
	var in scenarioRunBody
	if err != nil || json.Unmarshal(raw, &in) != nil {
		c.JSON(400, gin.H{"error": "invalid scenario run"})
		return
	}
	in.clean()
	if problem := in.problem(); problem != "" {
		c.JSON(400, gin.H{"error": problem})
		return
	}
	assigned, err := s.db.TargetAssignedTo(c, in.TargetID, agentID)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not check the assignment"})
		return
	}
	if !assigned {
		c.JSON(403, gin.H{"error": "target is not assigned to this agent"})
		return
	}
	t, err := s.target(c, in.TargetID)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load the target"})
		return
	}
	if t.Type != probe.TypeCentralWatch {
		c.JSON(400, gin.H{"error": "only centralwatch targets accept scenario runs"})
		return
	}
	id, created, err := s.probes.RecordScenarioRun(c, probe.ScenarioRun{
		ClientRunID: in.RunID, AgentID: agentID, TargetID: in.TargetID,
		StartedAt: in.StartedAt, FinishedAt: in.FinishedAt,
		Outcome: in.Outcome, ErrorReason: in.ErrorReason, Steps: in.Steps,
	})
	if err != nil { // the agent resends the run
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	s.db.TouchAgent(c, agentID)
	status := 200
	if created {
		status = 201
	}
	c.JSON(status, gin.H{"id": id})
}
