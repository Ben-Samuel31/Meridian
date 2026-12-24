package api

import (
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/netguard"
)

func (s *Server) listIncidents(c *gin.Context) {
	incidents, err := s.db.ListIncidents(c)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, x := range incidents {
		out = append(out, gin.H{"id": x.ID, "target_id": x.TargetID, "target_name": x.TargetName, "run_id": x.RunID, "failed_layer": x.FailedLayer, "attributed_to": x.AttributedTo, "nearest_deploy_id": x.NearestDeployID, "deploy_delta_mins": x.DeployDeltaMins, "created_at": x.CreatedAt, "status": x.Status, "first_seen_at": x.FirstSeenAt, "last_seen_at": x.LastSeenAt, "resolved_at": x.ResolvedAt, "failure_count": x.FailureCount, "owner": x.Owner, "acknowledged_at": x.AcknowledgedAt, "acknowledgement_note": x.AcknowledgementNote, "resolution_note": x.ResolutionNote, "causes": x.Causes})
	}
	c.JSON(200, out)
}

func (s *Server) acknowledgeIncident(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	var in struct {
		Owner string `json:"owner"`
		Note  string `json:"note"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "invalid acknowledgement"})
		return
	}
	if strings.TrimSpace(in.Owner) == "" {
		c.JSON(400, gin.H{"error": "owner is required"})
		return
	}
	changed, err := s.db.AcknowledgeIncident(c, id, strings.TrimSpace(in.Owner), strings.TrimSpace(in.Note))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if changed == 0 {
		c.JSON(409, gin.H{"error": "incident is already resolved or was not found"})
		return
	}
	c.JSON(200, gin.H{"status": "acknowledged", "id": id})
}

func (s *Server) resolveIncident(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "invalid resolution"})
		return
	}
	changed, err := s.db.ResolveIncident(c, id, strings.TrimSpace(in.Note))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if changed == 0 {
		c.JSON(409, gin.H{"error": "incident is already resolved or was not found"})
		return
	}
	c.JSON(200, gin.H{"status": "resolved", "id": id})
}

func (s *Server) listAlertRules(c *gin.Context) {
	rules, err := s.db.ListAlertRules(c)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, r := range rules {
		hint := "configured"
		if plain, err := s.webhooks.Decrypt(r.Webhook); err == nil {
			hint = alert.Hint(plain)
		}
		out = append(out, gin.H{"id": r.ID, "target_id": r.TargetID, "name": r.Name, "min_failure_count": r.MinFailureCount, "webhook_configured": r.Webhook != "", "webhook_hint": hint, "email_to": r.EmailTo, "enabled": r.Enabled, "created_at": r.CreatedAt})
	}
	c.JSON(200, out)
}

func (s *Server) listAlertDeliveries(c *gin.Context) {
	ruleID, ok := parseID(c)
	if !ok {
		return
	}
	deliveries, err := s.db.ListAlertDeliveries(c, ruleID)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load alert deliveries"})
		return
	}
	out := []gin.H{}
	for _, d := range deliveries {
		out = append(out, gin.H{"id": d.ID, "incident_id": d.IncidentID, "channel": d.Channel, "status": d.Status, "attempt": d.Attempt, "response_status": d.ResponseStatus, "error_message": d.ErrorMessage, "created_at": d.CreatedAt})
	}
	c.JSON(200, out)
}

func (s *Server) testAlertRule(c *gin.Context) {
	ruleID, ok := parseID(c)
	if !ok {
		return
	}
	switch err := s.alerts.SendTest(c, ruleID); err {
	case nil:
		c.JSON(202, gin.H{"status": "test delivery queued"})
	case alert.ErrRuleNotFound:
		c.JSON(404, gin.H{"error": err.Error()})
	default:
		c.JSON(500, gin.H{"error": err.Error()})
	}
}

func (s *Server) createAlertRule(c *gin.Context) {
	var in struct {
		TargetID, Name, WebhookURL, EmailTo string `json:"-"`
		MinFailureCount                     int    `json:"min_failure_count"`
		Enabled                             bool   `json:"enabled"`
	}
	var raw map[string]any
	if c.ShouldBindJSON(&raw) != nil {
		c.JSON(400, gin.H{"error": "invalid alert rule"})
		return
	}
	in.TargetID, _ = raw["target_id"].(string)
	in.Name, _ = raw["name"].(string)
	in.WebhookURL, _ = raw["webhook_url"].(string)
	in.EmailTo, _ = raw["email_to"].(string)
	if n, ok := raw["min_failure_count"].(float64); ok {
		in.MinFailureCount = int(n)
	}
	if v, ok := raw["enabled"].(bool); ok {
		in.Enabled = v
	} else {
		in.Enabled = true
	}
	targetID, err := uuid.Parse(in.TargetID)
	webhook, parseErr := url.ParseRequestURI(in.WebhookURL)
	if err != nil || parseErr != nil || webhook.Scheme != "https" || webhook.Host == "" || strings.TrimSpace(in.Name) == "" || in.MinFailureCount < 1 {
		c.JSON(400, gin.H{"error": "name, target_id, HTTPS webhook_url, and a positive failure threshold are required"})
		return
	}
	if err := netguard.ValidateURL(webhook); err != nil {
		c.JSON(400, gin.H{"error": "webhook_url is blocked by outbound security policy: " + err.Error()})
		return
	}
	encryptedWebhook, err := s.webhooks.Encrypt(in.WebhookURL)
	if err != nil {
		c.JSON(503, gin.H{"error": "secure alert storage is unavailable; configure ALERT_WEBHOOK_ENCRYPTION_KEY"})
		return
	}
	id, err := s.db.CreateAlertRule(c, targetID, strings.TrimSpace(in.Name), in.MinFailureCount, encryptedWebhook, strings.TrimSpace(in.EmailTo), in.Enabled)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(201, gin.H{"id": id})
}

func (s *Server) deleteAlertRule(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	deleted, err := s.db.DeleteAlertRule(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if deleted == 0 {
		c.JSON(404, gin.H{"error": "alert rule not found"})
		return
	}
	c.Status(204)
}
