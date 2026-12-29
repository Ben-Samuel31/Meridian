// Package api is Meridian's HTTP API: routing, authentication middleware and
// the handlers. Persistence and the other services are reached through the
// interfaces in store.go so handlers can be tested with fakes.
package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/config"
)

// Deps are the services a Server uses.
type Deps struct {
	Config    config.Config
	Store     Store
	Configs   ConfigStore
	Scheduler Scheduler
	Probes    Prober
	Auth      *auth.Service
	OIDC      *auth.OIDC
	Alerts    AlertTester
	Webhooks  alert.WebhookCipher
	Mailer    Mailer
	// Client makes outbound requests for transaction workflows. It must be
	// SSRF-guarded (netguard.NewHTTPClient).
	Client *http.Client
}

// Server serves the API.
type Server struct {
	db        Store
	cfg       config.Config
	client    *http.Client
	mongo     ConfigStore
	scheduler Scheduler
	probes    Prober
	authn     *auth.Service
	oidc      *auth.OIDC
	alerts    AlertTester
	webhooks  alert.WebhookCipher
	mailer    Mailer

	retentionMu      sync.RWMutex
	lastRetentionAt  time.Time
	lastRetentionErr string
}

// New returns a Server.
func New(d Deps) *Server {
	return &Server{db: d.Store, cfg: d.Config, client: d.Client, mongo: d.Configs, scheduler: d.Scheduler, probes: d.Probes, authn: d.Auth, oidc: d.OIDC, alerts: d.Alerts, webhooks: d.Webhooks, mailer: d.Mailer}
}

// Handler returns the HTTP handler with every route.
func (s *Server) Handler() http.Handler { return s.router() }

func (s *Server) router() *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery(), cors(s.cfg.CORSOrigins))
	r.GET("/healthz", func(c *gin.Context) { c.JSON(200, gin.H{"status": "ok"}) })
	r.GET("/readyz", func(c *gin.Context) {
		if err := s.db.Ping(c); err != nil {
			c.JSON(503, gin.H{"status": "unready"})
			return
		}
		c.JSON(200, gin.H{"status": "ready"})
	})
	r.GET("/metrics", func(c *gin.Context) {
		c.Header("Content-Type", "text/plain; version=0.0.4")
		c.String(200, "meridian_up 1\n")
	})
	r.POST("/auth/login", s.login)
	r.GET("/auth/oidc/config", s.oidcConfig)
	r.GET("/auth/oidc/login", s.oidcLogin)
	r.GET("/auth/oidc/callback", s.oidcCallback)
	r.POST("/auth/mfa/verify", s.verifyMFAChallenge)
	r.POST("/auth/password-reset/request", s.requestPasswordReset)
	r.POST("/auth/password-reset/confirm", s.confirmPasswordReset)
	r.POST("/webhooks/deployments", s.deploymentWebhook)
	agent := r.Group("/agent/v1")
	agent.Use(s.agentAuth())
	agent.POST("/heartbeat", s.agentHeartbeat)
	agent.GET("/assignments", s.agentAssignments)
	agent.POST("/runs", s.agentRun)
	agent.POST("/scenario-runs", s.agentScenarioRun)
	api := r.Group("/")
	api.Use(s.auth())
	api.GET("/auth/me", s.me)
	api.POST("/auth/mfa/setup", s.mfaSetup)
	api.GET("/auth/mfa/status", s.mfaStatus)
	api.POST("/auth/mfa/confirm", s.mfaConfirm)
	api.POST("/auth/mfa/disable", s.mfaDisable)
	api.POST("/auth/logout", s.logout)
	api.GET("/auth/sessions", s.listSessions)
	api.DELETE("/auth/sessions/:id", s.revokeSession)
	api.POST("/users/:id/sessions/revoke", s.requireRoles("admin"), s.audit("user.sessions_revoked", "user", "Revoked all active user sessions"), s.revokeUserSessions)
	api.GET("/audit-events", s.requireRoles("admin"), s.listAuditEvents)
	api.GET("/operations/status", s.requireRoles("admin"), s.operationsStatus)
	api.POST("/operations/retention/run", s.requireRoles("admin"), s.audit("operations.retention_run", "operations", "Ran data retention cleanup"), s.runRetentionNow)
	api.GET("/users", s.requireRoles("admin"), s.listUsers)
	api.POST("/users", s.requireRoles("admin"), s.audit("user.created", "user", "Created a user"), s.createUser)
	api.DELETE("/users/:id", s.requireRoles("admin"), s.audit("user.deleted", "user", "Deleted a user"), s.deleteUser)
	api.GET("/api-tokens", s.requireRoles("admin"), s.listAPITokens)
	api.POST("/api-tokens", s.requireRoles("admin"), s.audit("api_token.created", "api_token", "Created an integration token"), s.createAPIToken)
	api.POST("/api-tokens/:id/revoke", s.requireRoles("admin"), s.audit("api_token.revoked", "api_token", "Revoked an integration token"), s.revokeAPIToken)
	api.GET("/agents", s.requireRoles("admin"), s.listAgents)
	api.POST("/agents", s.requireRoles("admin"), s.audit("agent.created", "agent", "Created a private-network agent"), s.createAgent)
	api.DELETE("/agents/:id", s.requireRoles("admin"), s.audit("agent.revoked", "agent", "Revoked a private-network agent"), s.revokeAgent)
	api.PUT("/targets/:id/agent", s.requireRoles("admin"), s.audit("target.agent_assigned", "target", "Updated private-agent assignment"), s.assignAgent)
	api.GET("/workflows", s.listWorkflows)
	api.POST("/workflows", s.requireRoles("admin"), s.audit("workflow.created", "workflow", "Created a transaction workflow"), s.createWorkflow)
	api.DELETE("/workflows/:id", s.requireRoles("admin"), s.audit("workflow.deleted", "workflow", "Deleted a transaction workflow"), s.deleteWorkflow)
	api.POST("/workflows/:id/run", s.requireRoles("admin", "operator"), s.runWorkflow)
	api.POST("/targets", s.requireRoles("admin"), s.audit("target.created", "target", "Created a target"), s.createTarget)
	api.GET("/targets", s.listTargets)
	api.GET("/targets/:id", s.getTarget)
	api.DELETE("/targets/:id", s.requireRoles("admin"), s.audit("target.deleted", "target", "Deleted a target"), s.deleteTarget)
	api.PUT("/targets/:id/config", s.requireRoles("admin"), s.audit("target.config_updated", "target", "Updated probe configuration"), s.putConfig)
	api.PUT("/targets/:id/schedule", s.requireRoles("admin"), s.audit("target.schedule_updated", "target", "Updated probe schedule"), s.putSchedule)
	api.POST("/targets/:id/pause", s.requireRoles("admin"), s.audit("target.paused", "target", "Paused scheduled probes"), s.pauseTarget)
	api.POST("/targets/:id/probe", s.requireProbeScope("probes:run"), s.audit("target.probe_started", "target", "Started a probe"), s.runProbe)
	api.POST("/targets/:id/gate", s.requireProbeScope("gates:run"), s.audit("target.gate_started", "target", "Started a release gate"), s.gate)
	api.GET("/targets/:id/runs", s.listRuns)
	api.GET("/runs/:id", s.getRun)
	api.GET("/incidents", s.listIncidents)
	api.POST("/incidents/:id/acknowledge", s.requireRoles("admin", "operator"), s.audit("incident.acknowledged", "incident", "Acknowledged an incident"), s.acknowledgeIncident)
	api.POST("/incidents/:id/resolve", s.requireRoles("admin", "operator"), s.audit("incident.resolved", "incident", "Resolved an incident"), s.resolveIncident)
	api.GET("/alert-rules", s.listAlertRules)
	api.GET("/alert-rules/:id/deliveries", s.requireRoles("admin"), s.listAlertDeliveries)
	api.POST("/alert-rules/:id/test", s.requireRoles("admin"), s.audit("alert_rule.tested", "alert_rule", "Sent an alert test"), s.testAlertRule)
	api.GET("/overview", s.overview)
	api.GET("/analytics", s.analytics)
	api.GET("/analytics/trends", s.analyticsTrends)
	api.GET("/analytics/layers", s.analyticsLayers)
	api.GET("/targets/:id/slo", s.getSLO)
	api.PUT("/targets/:id/slo", s.requireRoles("admin"), s.audit("target.slo_updated", "target", "Updated a service-level objective"), s.putSLO)
	api.POST("/alert-rules", s.requireRoles("admin"), s.audit("alert_rule.created", "alert_rule", "Created an alert rule"), s.createAlertRule)
	api.DELETE("/alert-rules/:id", s.requireRoles("admin"), s.audit("alert_rule.deleted", "alert_rule", "Deleted an alert rule"), s.deleteAlertRule)
	return r
}

func (s *Server) me(c *gin.Context) {
	c.JSON(200, gin.H{"id": c.GetString("actor_id"), "email": c.GetString("actor_email"), "role": c.GetString("actor_role")})
}

// RunRetention deletes data older than the retention period now and then
// daily until ctx ends.
func (s *Server) RunRetention(ctx context.Context) {
	s.cleanupRetention(ctx)
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.cleanupRetention(ctx)
		}
	}
}

func (s *Server) cleanupRetention(ctx context.Context) error {
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	err := s.db.CleanupRetention(ctx, s.cfg.RetentionDays)
	s.lastRetentionAt = time.Now().UTC()
	if err != nil {
		s.lastRetentionErr = err.Error()
	} else {
		s.lastRetentionErr = ""
	}
	return err
}

func (s *Server) runRetentionNow(c *gin.Context) {
	if err := s.cleanupRetention(c); err != nil {
		c.JSON(500, gin.H{"error": "retention cleanup failed"})
		return
	}
	c.JSON(200, gin.H{"status": "retention cleanup completed", "retention_days": s.cfg.RetentionDays})
}

func (s *Server) operationsStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c, 2*time.Second)
	defer cancel()
	database := "healthy"
	if s.db.Ping(ctx) != nil {
		database = "unhealthy"
	}
	mongoStatus := "healthy"
	if s.mongo.Ping(ctx) != nil {
		mongoStatus = "unhealthy"
	}
	scheduled, running := s.scheduler.Stats()
	counts := s.db.OperationsCounts(c)
	targets, alerts, agents := counts.Targets, counts.EnabledAlertRules, counts.ActiveAgents
	s.retentionMu.RLock()
	lastAt, lastErr := s.lastRetentionAt, s.lastRetentionErr
	s.retentionMu.RUnlock()
	state := "healthy"
	if database != "healthy" || mongoStatus != "healthy" {
		state = "degraded"
	}
	c.JSON(200, gin.H{"status": state, "database": database, "mongo": mongoStatus, "scheduler": gin.H{"scheduled_targets": scheduled, "active_probes": running}, "alerts": gin.H{"enabled_rules": alerts, "smtp_configured": s.cfg.SMTPHost != "" && s.cfg.SMTPFrom != ""}, "agents": gin.H{"active": agents}, "targets": targets, "retention": gin.H{"days": s.cfg.RetentionDays, "last_run_at": lastAt, "last_error": lastErr}})
}

func parseID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid UUID"})
		return uuid.Nil, false
	}
	return id, true
}
