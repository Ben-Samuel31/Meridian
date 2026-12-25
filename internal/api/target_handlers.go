package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/netguard"
	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/store"
)

func (s *Server) createTarget(c *gin.Context) {
	var in struct {
		Name         string                    `json:"name"`
		BaseURL      string                    `json:"base_url"`
		Type         string                    `json:"type"`
		CentralWatch *probe.CentralWatchConfig `json:"centralwatch"`
	}
	_ = c.ShouldBindJSON(&in)
	in.Name = strings.TrimSpace(in.Name)
	agentOnly := in.Type == probe.TypeCentralWatch
	if in.Name == "" || (in.Type != "rest" && in.Type != "graphql" && !agentOnly) {
		c.JSON(400, gin.H{"error": "name, base_url, and type (rest|graphql|centralwatch) are required"})
		return
	}
	if agentOnly {
		if !completeCentralWatch(in.CentralWatch) {
			c.JSON(400, gin.H{"error": errCentralWatchNames})
			return
		}
		in.BaseURL = "" // the agent's workspace holds the URLs
	} else {
		parsed, err := url.ParseRequestURI(in.BaseURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			c.JSON(400, gin.H{"error": "base_url must be an absolute http(s) URL"})
			return
		}
		if err := netguard.ValidateURL(parsed); err != nil {
			c.JSON(400, gin.H{"error": "base_url is blocked by outbound security policy: " + err.Error()})
			return
		}
	}
	// Target names are unique, ignoring case and surrounding whitespace; the
	// store serialises concurrent creates of the same name.
	t, err := s.db.CreateTarget(c, in.Name, in.BaseURL, in.Type)
	if errors.Is(err, store.ErrDuplicateTargetName) {
		c.JSON(409, gin.H{"error": fmt.Sprintf("A target named %q already exists. Choose a different name.", in.Name), "code": "duplicate_target_name"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if agentOnly {
		// Without its scenario names the target could never run.
		if err := s.mongo.SaveConfig(c, probe.Config{TargetID: t.ID.String(), CentralWatch: in.CentralWatch}); err != nil {
			message := "could not save the scenario: " + err.Error()
			if _, delErr := s.db.DeleteTarget(c, t.ID); delErr != nil {
				message += "; delete the incomplete target by hand: " + delErr.Error()
			}
			c.JSON(500, gin.H{"error": message})
			return
		}
	}
	c.JSON(201, t)
}

const errCentralWatchNames = "centralwatch needs a service, scenario and environment"

// completeCentralWatch trims the three names and reports whether all are set.
func completeCentralWatch(c *probe.CentralWatchConfig) bool {
	if c == nil {
		return false
	}
	c.Service, c.Scenario, c.Environment = strings.TrimSpace(c.Service), strings.TrimSpace(c.Scenario), strings.TrimSpace(c.Environment)
	return c.Service != "" && c.Scenario != "" && c.Environment != ""
}

func (s *Server) listTargets(c *gin.Context) {
	out, err := s.db.ListTargets(c)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, out)
}

func (s *Server) getTarget(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	t, err := s.target(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	cfg, _ := s.mongo.Config(c, id)
	c.JSON(200, gin.H{"target": t, "config": cfg})
}

func (s *Server) deleteTarget(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	deleted, err := s.db.DeleteTarget(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if !deleted {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	s.scheduler.Upsert(id, 0)
	if err = s.mongo.DeleteConfig(c, id); err != nil {
		c.JSON(500, gin.H{"error": "target deleted, but its probe configuration could not be removed: " + err.Error()})
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) target(ctx context.Context, id uuid.UUID) (probe.Target, error) {
	return s.db.Target(ctx, id)
}

func (s *Server) putSchedule(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	var in struct {
		IntervalSeconds int `json:"interval_seconds"`
	}
	if c.ShouldBindJSON(&in) != nil || (in.IntervalSeconds != 0 && in.IntervalSeconds < 30) {
		c.JSON(400, gin.H{"error": "interval_seconds must be 0 (disabled) or at least 30"})
		return
	}
	t, agentID, err := s.db.SetSchedule(c, id, in.IntervalSeconds)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	if agentID == nil && t.Type != probe.TypeCentralWatch {
		s.scheduler.Upsert(t.ID, time.Duration(in.IntervalSeconds)*time.Second)
	} else {
		s.scheduler.Pause(t.ID)
	}
	c.JSON(200, t)
}

func (s *Server) putConfig(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	t, err := s.target(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	var cfg probe.Config
	if c.ShouldBindJSON(&cfg) != nil {
		c.JSON(400, gin.H{"error": "invalid probe configuration"})
		return
	}
	cfg.TargetID = id.String()
	if t.Type == probe.TypeCentralWatch && !completeCentralWatch(cfg.CentralWatch) {
		c.JSON(400, gin.H{"error": errCentralWatchNames})
		return
	}
	if cfg.L1.TimeoutMS == 0 {
		cfg.L1.TimeoutMS = 3000
	}
	if cfg.L3.ExpectedStatus == 0 {
		cfg.L3.ExpectedStatus = 200
	}
	err = s.mongo.SaveConfig(c, cfg)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, cfg)
}

func (s *Server) runProbe(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	out, err := s.probes.Execute(c, id, "manual")
	if err != nil {
		c.JSON(executeStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(201, out)
}

func (s *Server) gate(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c, 30*time.Second)
	defer cancel()
	out, err := s.probes.Execute(ctx, id, "ci_gate")
	if err != nil {
		c.JSON(executeStatus(err), gin.H{"error": err.Error()})
		return
	}
	status := 200
	if out.OverallStatus != "pass" {
		status = 409
	}
	c.JSON(status, out)
}

func executeStatus(err error) int {
	if errors.Is(err, probe.ErrAgentOnly) {
		return 409
	}
	return 400
}

func (s *Server) pauseTarget(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	t, err := s.db.PauseTarget(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	s.scheduler.Pause(id)
	c.JSON(200, t)
}

func (s *Server) listRuns(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	out, err := s.db.ListRuns(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, out)
}

func (s *Server) getRun(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	r, err := s.db.Run(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "run not found"})
		return
	}
	c.JSON(200, r)
}

func (s *Server) deploymentWebhook(c *gin.Context) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}
	sig := strings.TrimPrefix(c.GetHeader("X-Meridian-Signature"), "sha256=")
	mac := hmac.New(sha256.New, []byte(s.cfg.WebhookSecret))
	mac.Write(body)
	if !hmac.Equal([]byte(sig), []byte(hex.EncodeToString(mac.Sum(nil)))) {
		c.JSON(401, gin.H{"error": "invalid webhook signature"})
		return
	}
	var in struct {
		TargetID   string    `json:"target_id"`
		Version    string    `json:"version"`
		DeployedBy string    `json:"deployed_by"`
		Source     string    `json:"source"`
		DeliveryID string    `json:"delivery_id"`
		DeployedAt time.Time `json:"deployed_at"`
	}
	if json.Unmarshal(body, &in) != nil {
		c.JSON(400, gin.H{"error": "invalid deployment payload"})
		return
	}
	tid, err := uuid.Parse(in.TargetID)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid target_id"})
		return
	}
	if in.Version == "" || in.DeliveryID == "" {
		c.JSON(400, gin.H{"error": "version and delivery_id are required"})
		return
	}
	if in.DeployedAt.IsZero() {
		in.DeployedAt = time.Now().UTC()
	}
	if in.Source == "" {
		in.Source = "github"
	}
	if err = s.db.RecordDeployment(c, tid, in.Version, in.DeployedBy, in.DeployedAt, in.Source, in.DeliveryID); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(202, gin.H{"status": "accepted"})
}
