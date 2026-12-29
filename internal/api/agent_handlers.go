package api

import (
	"strings"
	"time"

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
