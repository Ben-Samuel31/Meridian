package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/auth"
	"github.com/meridian-observability/meridian/internal/config"
	"github.com/meridian-observability/meridian/internal/incident"
	"github.com/meridian-observability/meridian/internal/netguard"
	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/scheduler"
	"github.com/meridian-observability/meridian/internal/store"
	mongostore "github.com/meridian-observability/meridian/internal/store/mongo"
	"github.com/meridian-observability/meridian/internal/store/postgres"
)

type App struct {
	db               *postgres.Store
	cfg              config.Config
	client           *http.Client
	mongo            *mongostore.Store
	scheduler        *scheduler.Scheduler
	engine           *probe.Engine
	authn            *auth.Service
	oidc             *auth.OIDC
	alerts           *alert.Dispatcher
	webhooks         alert.WebhookCipher
	mailer           *alert.Mailer
	incidents        *incident.Service
	retentionMu      sync.RWMutex
	lastRetentionAt  time.Time
	lastRetentionErr string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := config.Load()
	db, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		panic(err)
	}
	if err = db.Migrate(ctx); err != nil {
		panic(err)
	}
	if err = db.SeedAdmin(ctx, cfg.AdminEmail, cfg.AdminPassword); err != nil {
		panic(err)
	}
	mongo, err := mongostore.Connect(cfg.MongoURL, cfg.MongoDatabase)
	if err != nil {
		panic(err)
	}
	app := &App{db: db, mongo: mongo, cfg: cfg, client: netguard.NewHTTPClient()}
	app.engine = probe.NewEngine(app.client, db)
	app.authn = auth.NewService(db, auth.NewSigner(cfg.JWTSecret), cfg.MFAEncryptionKey, cfg.SessionHours)
	app.oidc = auth.NewOIDC(auth.OIDCConfig{AuthURL: cfg.OIDCAuthURL, TokenURL: cfg.OIDCTokenURL, UserInfoURL: cfg.OIDCUserInfoURL, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret, RedirectURL: cfg.OIDCRedirectURL}, app.client)
	app.webhooks = alert.NewWebhookCipher(cfg.AlertWebhookEncryptionKey)
	app.mailer = alert.NewMailer(alert.SMTPConfig{Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, From: cfg.SMTPFrom})
	app.alerts = alert.NewDispatcher(db, app.client, app.webhooks, app.mailer)
	app.incidents = incident.NewService(db, app.alerts)
	if err := app.alerts.EncryptPlaintextWebhooks(ctx); err != nil {
		panic(err)
	}
	app.scheduler = scheduler.New(ctx, func(ctx context.Context, targetID uuid.UUID) { _, _ = app.execute(ctx, targetID, "scheduler") })
	if err := app.scheduler.Start(db); err != nil {
		panic(err)
	}
	go app.runRetention(ctx)
	r := app.router()
	server := &http.Server{Addr: ":" + cfg.Port, Handler: r}
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			panic(err)
		}
	}()
	<-ctx.Done()
	app.scheduler.Stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdownCtx)
}

func (a *App) router() *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery(), cors(a.cfg.CORSOrigins))
	r.GET("/healthz", func(c *gin.Context) { c.JSON(200, gin.H{"status": "ok"}) })
	r.GET("/readyz", func(c *gin.Context) {
		if err := a.db.Ping(c); err != nil {
			c.JSON(503, gin.H{"status": "unready"})
			return
		}
		c.JSON(200, gin.H{"status": "ready"})
	})
	r.GET("/metrics", func(c *gin.Context) {
		c.Header("Content-Type", "text/plain; version=0.0.4")
		c.String(200, "meridian_up 1\n")
	})
	r.POST("/auth/login", a.login)
	r.GET("/auth/oidc/config", a.oidcConfig)
	r.GET("/auth/oidc/login", a.oidcLogin)
	r.GET("/auth/oidc/callback", a.oidcCallback)
	r.POST("/auth/mfa/verify", a.verifyMFAChallenge)
	r.POST("/auth/password-reset/request", a.requestPasswordReset)
	r.POST("/auth/password-reset/confirm", a.confirmPasswordReset)
	r.POST("/webhooks/deployments", a.deploymentWebhook)
	agent := r.Group("/agent/v1")
	agent.Use(a.agentAuth())
	agent.POST("/heartbeat", a.agentHeartbeat)
	agent.GET("/assignments", a.agentAssignments)
	agent.POST("/runs", a.agentRun)
	api := r.Group("/")
	api.Use(a.auth())
	api.GET("/auth/me", a.me)
	api.POST("/auth/mfa/setup", a.mfaSetup)
	api.GET("/auth/mfa/status", a.mfaStatus)
	api.POST("/auth/mfa/confirm", a.mfaConfirm)
	api.POST("/auth/mfa/disable", a.mfaDisable)
	api.POST("/auth/logout", a.logout)
	api.GET("/auth/sessions", a.listSessions)
	api.DELETE("/auth/sessions/:id", a.revokeSession)
	api.POST("/users/:id/sessions/revoke", a.requireRoles("admin"), a.audit("user.sessions_revoked", "user", "Revoked all active user sessions"), a.revokeUserSessions)
	api.GET("/audit-events", a.requireRoles("admin"), a.listAuditEvents)
	api.GET("/operations/status", a.requireRoles("admin"), a.operationsStatus)
	api.POST("/operations/retention/run", a.requireRoles("admin"), a.audit("operations.retention_run", "operations", "Ran data retention cleanup"), a.runRetentionNow)
	api.GET("/users", a.requireRoles("admin"), a.listUsers)
	api.POST("/users", a.requireRoles("admin"), a.audit("user.created", "user", "Created a user"), a.createUser)
	api.DELETE("/users/:id", a.requireRoles("admin"), a.audit("user.deleted", "user", "Deleted a user"), a.deleteUser)
	api.GET("/api-tokens", a.requireRoles("admin"), a.listAPITokens)
	api.POST("/api-tokens", a.requireRoles("admin"), a.audit("api_token.created", "api_token", "Created an integration token"), a.createAPIToken)
	api.POST("/api-tokens/:id/revoke", a.requireRoles("admin"), a.audit("api_token.revoked", "api_token", "Revoked an integration token"), a.revokeAPIToken)
	api.GET("/agents", a.requireRoles("admin"), a.listAgents)
	api.POST("/agents", a.requireRoles("admin"), a.audit("agent.created", "agent", "Created a private-network agent"), a.createAgent)
	api.DELETE("/agents/:id", a.requireRoles("admin"), a.audit("agent.revoked", "agent", "Revoked a private-network agent"), a.revokeAgent)
	api.PUT("/targets/:id/agent", a.requireRoles("admin"), a.audit("target.agent_assigned", "target", "Updated private-agent assignment"), a.assignAgent)
	api.GET("/workflows", a.listWorkflows)
	api.POST("/workflows", a.requireRoles("admin"), a.audit("workflow.created", "workflow", "Created a transaction workflow"), a.createWorkflow)
	api.DELETE("/workflows/:id", a.requireRoles("admin"), a.audit("workflow.deleted", "workflow", "Deleted a transaction workflow"), a.deleteWorkflow)
	api.POST("/workflows/:id/run", a.requireRoles("admin", "operator"), a.runWorkflow)
	api.POST("/targets", a.requireRoles("admin"), a.audit("target.created", "target", "Created a target"), a.createTarget)
	api.GET("/targets", a.listTargets)
	api.GET("/targets/:id", a.getTarget)
	api.DELETE("/targets/:id", a.requireRoles("admin"), a.audit("target.deleted", "target", "Deleted a target"), a.deleteTarget)
	api.PUT("/targets/:id/config", a.requireRoles("admin"), a.audit("target.config_updated", "target", "Updated probe configuration"), a.putConfig)
	api.PUT("/targets/:id/schedule", a.requireRoles("admin"), a.audit("target.schedule_updated", "target", "Updated probe schedule"), a.putSchedule)
	api.POST("/targets/:id/pause", a.requireRoles("admin"), a.audit("target.paused", "target", "Paused scheduled probes"), a.pauseTarget)
	api.POST("/targets/:id/probe", a.requireProbeScope("probes:run"), a.audit("target.probe_started", "target", "Started a probe"), a.runProbe)
	api.POST("/targets/:id/gate", a.requireProbeScope("gates:run"), a.audit("target.gate_started", "target", "Started a release gate"), a.gate)
	api.GET("/targets/:id/runs", a.listRuns)
	api.GET("/runs/:id", a.getRun)
	api.GET("/incidents", a.listIncidents)
	api.POST("/incidents/:id/acknowledge", a.requireRoles("admin", "operator"), a.audit("incident.acknowledged", "incident", "Acknowledged an incident"), a.acknowledgeIncident)
	api.POST("/incidents/:id/resolve", a.requireRoles("admin", "operator"), a.audit("incident.resolved", "incident", "Resolved an incident"), a.resolveIncident)
	api.GET("/alert-rules", a.listAlertRules)
	api.GET("/alert-rules/:id/deliveries", a.requireRoles("admin"), a.listAlertDeliveries)
	api.POST("/alert-rules/:id/test", a.requireRoles("admin"), a.audit("alert_rule.tested", "alert_rule", "Sent an alert test"), a.testAlertRule)
	api.GET("/overview", a.overview)
	api.GET("/analytics", a.analytics)
	api.GET("/analytics/trends", a.analyticsTrends)
	api.GET("/analytics/layers", a.analyticsLayers)
	api.GET("/targets/:id/slo", a.getSLO)
	api.PUT("/targets/:id/slo", a.requireRoles("admin"), a.audit("target.slo_updated", "target", "Updated a service-level objective"), a.putSLO)
	api.POST("/alert-rules", a.requireRoles("admin"), a.audit("alert_rule.created", "alert_rule", "Created an alert rule"), a.createAlertRule)
	api.DELETE("/alert-rules/:id", a.requireRoles("admin"), a.audit("alert_rule.deleted", "alert_rule", "Deleted an alert rule"), a.deleteAlertRule)
	return r
}

// originAllowed reports whether origin exactly matches one entry in the
// comma-separated allowlist. An empty origin (non-browser request) never matches.
func originAllowed(origin, allowlist string) bool {
	if origin == "" {
		return false
	}
	for _, value := range strings.Split(allowlist, ",") {
		if strings.TrimRight(strings.TrimSpace(value), "/") == origin {
			return true
		}
	}
	return false
}

func cors(allowlist string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Vary", "Origin")
		if origin := c.GetHeader("Origin"); originAllowed(origin, allowlist) {
			c.Header("Access-Control-Allow-Origin", origin)
		}
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		if c.Request.Method == http.MethodOptions {
			c.Status(204)
			c.Abort()
			return
		}
		c.Next()
	}
}

func (a *App) auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		actor, err := a.authn.Authenticate(c, c.GetHeader("Authorization"))
		if err != nil {
			c.JSON(401, gin.H{"error": err.Error()})
			c.Abort()
			return
		}
		c.Set("actor_email", actor.Email)
		c.Set("actor_role", actor.Role)
		c.Set("actor_id", actor.ID)
		if actor.Role == auth.RoleIntegration {
			c.Set("token_scopes", actor.Scopes)
			if actor.TargetID != "" {
				c.Set("token_target_id", actor.TargetID)
			}
			if c.Request.Method != http.MethodPost || (!strings.HasSuffix(c.Request.URL.Path, "/probe") && !strings.HasSuffix(c.Request.URL.Path, "/gate")) {
				c.JSON(403, gin.H{"error": "API tokens can only be used for their scoped probe or release-gate action"})
				c.Abort()
				return
			}
		} else {
			c.Set("session_id", actor.SessionID)
		}
		c.Next()
	}
}
func (a *App) agentAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		id, err := a.authn.AuthenticateAgent(c, c.GetHeader("X-Meridian-Agent-Key"))
		if err != nil {
			c.JSON(401, gin.H{"error": err.Error()})
			c.Abort()
			return
		}
		c.Set("agent_id", id.String())
		c.Next()
	}
}

func (a *App) requireProbeScope(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("actor_role") != "integration" {
			role := c.GetString("actor_role")
			if role != "admin" && role != "operator" {
				c.JSON(403, gin.H{"error": "your role does not have permission for this action"})
				c.Abort()
				return
			}
			c.Next()
			return
		}
		scopes, _ := c.Get("token_scopes")
		allowed := false
		for _, value := range scopes.([]string) {
			if value == scope {
				allowed = true
			}
		}
		if !allowed {
			c.JSON(403, gin.H{"error": "API token does not include the required scope"})
			c.Abort()
			return
		}
		if scopedTarget := c.GetString("token_target_id"); scopedTarget != "" && scopedTarget != c.Param("id") {
			c.JSON(403, gin.H{"error": "API token is not allowed for this target"})
			c.Abort()
			return
		}
		c.Next()
	}
}

func (a *App) requireRoles(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		role, _ := c.Get("actor_role")
		for _, allowed := range roles {
			if role == allowed {
				c.Next()
				return
			}
		}
		c.JSON(403, gin.H{"error": "your role does not have permission for this action"})
		c.Abort()
	}
}

func (a *App) audit(action, resourceType, summary string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if c.Writer.Status() < 200 || c.Writer.Status() >= 300 {
			return
		}
		email, _ := c.Get("actor_email")
		rawID, _ := c.Get("actor_id")
		resourceID := c.Param("id")
		a.db.RecordAudit(c, fmt.Sprint(rawID), fmt.Sprint(email), action, resourceType, resourceID, summary)
	}
}

func (a *App) me(c *gin.Context) {
	c.JSON(200, gin.H{"id": c.GetString("actor_id"), "email": c.GetString("actor_email"), "role": c.GetString("actor_role")})
}

func (a *App) runRetention(ctx context.Context) {
	a.cleanupRetention(ctx)
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.cleanupRetention(ctx)
		}
	}
}
func (a *App) cleanupRetention(ctx context.Context) error {
	a.retentionMu.Lock()
	defer a.retentionMu.Unlock()
	err := a.db.CleanupRetention(ctx, a.cfg.RetentionDays)
	a.lastRetentionAt = time.Now().UTC()
	if err != nil {
		a.lastRetentionErr = err.Error()
	} else {
		a.lastRetentionErr = ""
	}
	return err
}
func (a *App) runRetentionNow(c *gin.Context) {
	if err := a.cleanupRetention(c); err != nil {
		c.JSON(500, gin.H{"error": "retention cleanup failed"})
		return
	}
	c.JSON(200, gin.H{"status": "retention cleanup completed", "retention_days": a.cfg.RetentionDays})
}
func (a *App) operationsStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c, 2*time.Second)
	defer cancel()
	database := "healthy"
	if a.db.Ping(ctx) != nil {
		database = "unhealthy"
	}
	mongoStatus := "healthy"
	if a.mongo.Ping(ctx) != nil {
		mongoStatus = "unhealthy"
	}
	scheduled, running := a.scheduler.Stats()
	counts := a.db.OperationsCounts(c)
	targets, alerts, agents := counts.Targets, counts.EnabledAlertRules, counts.ActiveAgents
	a.retentionMu.RLock()
	lastAt, lastErr := a.lastRetentionAt, a.lastRetentionErr
	a.retentionMu.RUnlock()
	state := "healthy"
	if database != "healthy" || mongoStatus != "healthy" {
		state = "degraded"
	}
	c.JSON(200, gin.H{"status": state, "database": database, "mongo": mongoStatus, "scheduler": gin.H{"scheduled_targets": scheduled, "active_probes": running}, "alerts": gin.H{"enabled_rules": alerts, "smtp_configured": a.cfg.SMTPHost != "" && a.cfg.SMTPFrom != ""}, "agents": gin.H{"active": agents}, "targets": targets, "retention": gin.H{"days": a.cfg.RetentionDays, "last_run_at": lastAt, "last_error": lastErr}})
}

func (a *App) oidcConfig(c *gin.Context) { c.JSON(200, gin.H{"enabled": a.oidc.Enabled()}) }
func (a *App) oidcLogin(c *gin.Context) {
	if !a.oidc.Enabled() {
		c.JSON(404, gin.H{"error": "SSO is not configured"})
		return
	}
	state, err := auth.NewState()
	if err != nil {
		c.JSON(500, gin.H{"error": "could not start SSO"})
		return
	}
	c.SetCookie("meridian_oidc_state", state, 300, "/auth/oidc", "", false, true)
	target, err := a.oidc.AuthCodeURL(state)
	if err != nil {
		c.JSON(500, gin.H{"error": "SSO configuration is invalid"})
		return
	}
	c.Redirect(http.StatusFound, target)
}
func (a *App) oidcCallback(c *gin.Context) {
	stateCookie, err := c.Cookie("meridian_oidc_state")
	if err != nil || stateCookie == "" || !hmac.Equal([]byte(stateCookie), []byte(c.Query("state"))) {
		c.Redirect(http.StatusFound, a.cfg.DashboardURL+"/?sso_error=state")
		return
	}
	c.SetCookie("meridian_oidc_state", "", -1, "/auth/oidc", "", false, true)
	if c.Query("error") != "" || c.Query("code") == "" {
		c.Redirect(http.StatusFound, a.cfg.DashboardURL+"/?sso_error=cancelled")
		return
	}
	email, failure := a.oidc.Identity(c, c.Query("code"))
	if failure != "" {
		c.Redirect(http.StatusFound, a.cfg.DashboardURL+"/?sso_error="+failure)
		return
	}
	userID, role, err := a.db.UserByEmail(c, email)
	if err != nil {
		if !a.cfg.OIDCAutoProvision {
			c.Redirect(http.StatusFound, a.cfg.DashboardURL+"/?sso_error=access")
			return
		}
		role = a.cfg.OIDCDefaultRole
		if role != "admin" && role != "operator" && role != "viewer" {
			role = "viewer"
		}
		random := make([]byte, 32)
		_, _ = io.ReadFull(rand.Reader, random)
		hash, _ := bcrypt.GenerateFromPassword(random, bcrypt.DefaultCost)
		if userID, err = a.db.CreateUser(c, email, string(hash), role); err != nil {
			c.Redirect(http.StatusFound, a.cfg.DashboardURL+"/?sso_error=access")
			return
		}
	}
	signed, _, err := a.authn.StartSession(c, userID, email, role)
	if err != nil {
		c.Redirect(http.StatusFound, a.cfg.DashboardURL+"/?sso_error=session")
		return
	}
	c.Redirect(http.StatusFound, a.cfg.DashboardURL+"/?sso_token="+url.QueryEscape(signed))
}

func (a *App) listAuditEvents(c *gin.Context) {
	events, err := a.db.ListAuditEvents(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load audit history"})
		return
	}
	out := []gin.H{}
	for _, e := range events {
		out = append(out, gin.H{"id": e.ID, "actor_email": e.ActorEmail, "action": e.Action, "resource_type": e.ResourceType, "resource_id": e.ResourceID, "summary": e.Summary, "created_at": e.CreatedAt})
	}
	c.JSON(200, out)
}

func (a *App) createUser(c *gin.Context) {
	var in struct{ Email, Password, Role string }
	if c.ShouldBindJSON(&in) != nil || strings.TrimSpace(in.Email) == "" || len(in.Password) < 12 || (in.Role != "admin" && in.Role != "operator" && in.Role != "viewer") {
		c.JSON(400, gin.H{"error": "email, a password of at least 12 characters, and role admin, operator, or viewer are required"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create user"})
		return
	}
	id, err := a.db.CreateUser(c, strings.TrimSpace(in.Email), string(hash), in.Role)
	if err != nil {
		c.JSON(409, gin.H{"error": "a user with that email already exists"})
		return
	}
	c.JSON(201, gin.H{"id": id, "email": strings.TrimSpace(in.Email), "role": in.Role})
}
func (a *App) listUsers(c *gin.Context) {
	users, err := a.db.ListUsers(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load users"})
		return
	}
	out := []gin.H{}
	for _, u := range users {
		out = append(out, gin.H{"id": u.ID, "email": u.Email, "role": u.Role, "created_at": u.CreatedAt})
	}
	c.JSON(200, out)
}
func (a *App) deleteUser(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	actorID, err := uuid.Parse(c.GetString("actor_id"))
	if err != nil {
		c.JSON(401, gin.H{"error": "unauthorized"})
		return
	}
	deleted, err := a.db.DeleteUser(c, id, actorID)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not delete user"})
		return
	}
	if deleted == 0 {
		c.JSON(400, gin.H{"error": "you cannot delete your own account, or the user no longer exists"})
		return
	}
	c.Status(204)
}
func (a *App) listAPITokens(c *gin.Context) {
	tokens, err := a.db.ListAPITokens(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load API tokens"})
		return
	}
	out := []gin.H{}
	for _, t := range tokens {
		out = append(out, gin.H{"id": t.ID, "name": t.Name, "target_id": t.TargetID, "scopes": t.Scopes, "expires_at": t.ExpiresAt, "revoked_at": t.RevokedAt, "last_used_at": t.LastUsedAt, "created_at": t.CreatedAt})
	}
	c.JSON(200, out)
}
func (a *App) listAgents(c *gin.Context) {
	agents, err := a.db.ListAgents(c)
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
func (a *App) createAgent(c *gin.Context) {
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
	id, err := a.db.CreateAgent(c, strings.TrimSpace(in.Name), keyHash)
	if err != nil {
		c.JSON(409, gin.H{"error": "agent name is already in use"})
		return
	}
	c.JSON(201, gin.H{"id": id, "name": strings.TrimSpace(in.Name), "agent_key": key})
}
func (a *App) revokeAgent(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := a.db.RevokeAgent(c, id)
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
func (a *App) assignAgent(c *gin.Context) {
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
		if active, err := a.db.AgentActive(c, parsed); err != nil || !active {
			c.JSON(404, gin.H{"error": "active agent not found"})
			return
		}
		agentID = &parsed
	}
	interval, err := a.db.AssignAgent(c, targetID, agentID)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	if agentID != nil {
		a.scheduler.Pause(targetID)
	} else {
		a.scheduler.Upsert(targetID, time.Duration(interval)*time.Second)
	}
	c.JSON(200, gin.H{"target_id": targetID, "agent_id": agentID})
}
func (a *App) agentHeartbeat(c *gin.Context) {
	id, _ := uuid.Parse(c.GetString("agent_id"))
	a.db.TouchAgent(c, id)
	c.JSON(200, gin.H{"status": "connected", "agent_id": id})
}
func (a *App) agentAssignments(c *gin.Context) {
	id, _ := uuid.Parse(c.GetString("agent_id"))
	a.db.TouchAgent(c, id)
	targets, err := a.db.AgentTargets(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load assignments"})
		return
	}
	out := []gin.H{}
	for _, t := range targets {
		cfg, err := a.mongo.Config(c, t.ID)
		if err == nil {
			out = append(out, gin.H{"target": t, "config": cfg})
		}
	}
	c.JSON(200, gin.H{"agent_id": id, "assignments": out})
}
func (a *App) agentRun(c *gin.Context) {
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
	if assigned, err := a.db.TargetAssignedTo(c, in.TargetID, agentID); err != nil || !assigned {
		c.JSON(403, gin.H{"error": "target is not assigned to this agent"})
		return
	}
	if in.StartedAt.IsZero() {
		in.StartedAt = time.Now().UTC()
	}
	if in.FinishedAt.IsZero() {
		in.FinishedAt = time.Now().UTC()
	}
	runID, err := a.db.InsertCompletedRun(c, in.TargetID, "agent:"+agentID.String(), in.StartedAt, in.FinishedAt, in.OverallStatus)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not record agent run"})
		return
	}
	for _, result := range in.Results {
		if err := a.db.SaveResult(c, runID, result); err != nil {
			c.JSON(500, gin.H{"error": "could not record agent result"})
			return
		}
	}
	if in.OverallStatus == "fail" {
		for _, result := range in.Results {
			if result.Status == "fail" {
				_, _, _ = a.incidents.RecordFailure(c, in.TargetID, runID, result.Layer)
				break
			}
		}
	} else {
		a.incidents.RecordRecovery(c, in.TargetID, in.FinishedAt)
	}
	a.db.TouchAgent(c, agentID)
	c.JSON(201, gin.H{"id": runID})
}

type WorkflowStep struct {
	Name           string `json:"name"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	Body           string `json:"body"`
	SaveAs         string `json:"save_as"`
	ExpectedStatus int    `json:"expected_status"`
}

func (a *App) listWorkflows(c *gin.Context) {
	workflows, err := a.db.ListWorkflows(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load workflows"})
		return
	}
	out := []gin.H{}
	for _, w := range workflows {
		out = append(out, gin.H{"id": w.ID, "target_id": w.TargetID, "target_name": w.TargetName, "name": w.Name, "steps": json.RawMessage(w.Steps), "created_at": w.CreatedAt})
	}
	c.JSON(200, out)
}
func (a *App) createWorkflow(c *gin.Context) {
	var in struct {
		TargetID string         `json:"target_id"`
		Name     string         `json:"name"`
		Steps    []WorkflowStep `json:"steps"`
	}
	if c.ShouldBindJSON(&in) != nil || strings.TrimSpace(in.Name) == "" || len(in.Steps) == 0 {
		c.JSON(400, gin.H{"error": "target_id, name, and at least one step are required"})
		return
	}
	tid, err := uuid.Parse(in.TargetID)
	if err != nil {
		c.JSON(400, gin.H{"error": "target_id must be a UUID"})
		return
	}
	for _, s := range in.Steps {
		if s.Path == "" {
			c.JSON(400, gin.H{"error": "every workflow step needs a path"})
			return
		}
	}
	steps, _ := json.Marshal(in.Steps)
	id, err := a.db.CreateWorkflow(c, tid, strings.TrimSpace(in.Name), steps)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not save workflow"})
		return
	}
	c.JSON(201, gin.H{"id": id})
}
func (a *App) deleteWorkflow(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	deleted, err := a.db.DeleteWorkflow(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not delete workflow"})
		return
	}
	if deleted == 0 {
		c.JSON(404, gin.H{"error": "workflow not found"})
		return
	}
	c.Status(204)
}
func (a *App) runWorkflow(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	tid, raw, err := a.db.Workflow(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "workflow not found"})
		return
	}
	var steps []WorkflowStep
	if json.Unmarshal(raw, &steps) != nil {
		c.JSON(500, gin.H{"error": "workflow is invalid"})
		return
	}
	t, err := a.target(c, tid)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	started := time.Now().UTC()
	vars := map[string]string{}
	results := []gin.H{}
	status := "pass"
	for i, s := range steps {
		method := s.Method
		if method == "" {
			method = "GET"
		}
		path := replaceVars(s.Path, vars)
		endpoint := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
		req, err := http.NewRequestWithContext(c, method, endpoint, strings.NewReader(replaceVars(s.Body, vars)))
		if err != nil {
			status = "fail"
			results = append(results, gin.H{"step": i + 1, "name": s.Name, "status": "fail", "error": err.Error()})
			break
		}
		if s.Body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := a.client.Do(req)
		if err != nil {
			status = "fail"
			results = append(results, gin.H{"step": i + 1, "name": s.Name, "status": "fail", "error": err.Error()})
			break
		}
		var data map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&data)
		resp.Body.Close()
		expected := s.ExpectedStatus
		if expected == 0 {
			expected = 200
		}
		if resp.StatusCode != expected {
			status = "fail"
			results = append(results, gin.H{"step": i + 1, "name": s.Name, "status": "fail", "expected_status": expected, "actual_status": resp.StatusCode})
			break
		}
		if s.SaveAs != "" {
			for k, v := range data {
				vars[s.SaveAs+"."+k] = fmt.Sprint(v)
			}
		}
		results = append(results, gin.H{"step": i + 1, "name": s.Name, "status": "pass", "status_code": resp.StatusCode})
	}
	finished := time.Now().UTC()
	encoded, _ := json.Marshal(results)
	a.db.RecordWorkflowRun(c, id, started, finished, status, encoded)
	c.JSON(201, gin.H{"workflow_id": id, "status": status, "started_at": started, "finished_at": finished, "results": results})
}
func replaceVars(value string, vars map[string]string) string {
	for key, item := range vars {
		value = strings.ReplaceAll(value, "{{"+key+"}}", item)
	}
	return value
}
func (a *App) createAPIToken(c *gin.Context) {
	var in struct {
		Name, TargetID, ExpiresAt string   `json:"-"`
		Scopes                    []string `json:"scopes"`
	}
	var raw map[string]any
	if c.ShouldBindJSON(&raw) != nil {
		c.JSON(400, gin.H{"error": "invalid API token"})
		return
	}
	in.Name, _ = raw["name"].(string)
	in.TargetID, _ = raw["target_id"].(string)
	in.ExpiresAt, _ = raw["expires_at"].(string)
	if values, ok := raw["scopes"].([]any); ok {
		for _, v := range values {
			if value, ok := v.(string); ok {
				in.Scopes = append(in.Scopes, value)
			}
		}
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Scopes) == 0 {
		c.JSON(400, gin.H{"error": "name and at least one scope are required"})
		return
	}
	allowed := map[string]bool{"probes:run": true, "gates:run": true}
	for _, scope := range in.Scopes {
		if !allowed[scope] {
			c.JSON(400, gin.H{"error": "unsupported token scope"})
			return
		}
	}
	var targetID *uuid.UUID
	if strings.TrimSpace(in.TargetID) != "" {
		parsed, err := uuid.Parse(in.TargetID)
		if err != nil {
			c.JSON(400, gin.H{"error": "target_id must be a UUID"})
			return
		}
		targetID = &parsed
	}
	var expiresAt *time.Time
	if strings.TrimSpace(in.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, in.ExpiresAt)
		if err != nil || !parsed.After(time.Now()) {
			c.JSON(400, gin.H{"error": "expires_at must be a future ISO timestamp"})
			return
		}
		expiresAt = &parsed
	}
	plain, tokenHash, err := auth.NewToken(auth.APITokenPrefix)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not generate API token"})
		return
	}
	id, err := a.db.CreateAPIToken(c, strings.TrimSpace(in.Name), tokenHash, targetID, in.Scopes, expiresAt, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create API token"})
		return
	}
	c.JSON(201, gin.H{"id": id, "name": strings.TrimSpace(in.Name), "token": plain, "scopes": in.Scopes, "target_id": targetID, "expires_at": expiresAt})
}
func (a *App) revokeAPIToken(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := a.db.RevokeAPIToken(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not revoke API token"})
		return
	}
	if revoked == 0 {
		c.JSON(404, gin.H{"error": "active API token not found"})
		return
	}
	c.JSON(200, gin.H{"status": "revoked"})
}
func (a *App) login(c *gin.Context) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "email and password are required"})
		return
	}
	user, err := a.db.CredentialsByEmail(c, in.Email)
	userID, role := user.ID, user.Role
	if err != nil || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(in.Password)) != nil {
		c.JSON(401, gin.H{"error": "invalid credentials"})
		return
	}
	if user.MFAEnabled {
		c.JSON(200, gin.H{"mfa_required": true, "challenge": a.authn.Signer().MFAChallenge(userID)})
		return
	}
	signed, expiresAt, err := a.authn.StartSession(c, userID, in.Email, role)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create session"})
		return
	}
	c.JSON(200, gin.H{"token": signed, "expires_at": expiresAt, "user": gin.H{"id": userID, "email": in.Email, "role": role}})
}

func (a *App) verifyMFAChallenge(c *gin.Context) {
	var in struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "challenge and authentication code are required"})
		return
	}
	userID, err := a.authn.Signer().ParseMFAChallenge(in.Challenge)
	if err != nil || !a.authn.VerifyMFA(c, userID, in.Code) {
		c.JSON(401, gin.H{"error": "invalid or expired authentication code"})
		return
	}
	email, role, err := a.db.UserEmailRole(c, userID)
	if err != nil {
		c.JSON(401, gin.H{"error": "invalid authentication challenge"})
		return
	}
	signed, expiresAt, err := a.authn.StartSession(c, userID, email, role)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create session"})
		return
	}
	c.JSON(200, gin.H{"token": signed, "expires_at": expiresAt, "user": gin.H{"id": userID, "email": email, "role": role}})
}

func (a *App) mfaSetup(c *gin.Context) {
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		c.JSON(500, gin.H{"error": "could not create MFA secret"})
		return
	}
	encrypted, err := auth.EncryptMFASecret(a.authn.MFAKey(), secret)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not protect MFA secret"})
		return
	}
	if err = a.db.StartMFASetup(c, c.GetString("actor_id"), encrypted); err != nil {
		c.JSON(500, gin.H{"error": "could not save MFA setup"})
		return
	}
	label := url.QueryEscape("Meridian:" + c.GetString("actor_email"))
	c.JSON(200, gin.H{"secret": secret, "otpauth_url": "otpauth://totp/" + label + "?secret=" + secret + "&issuer=Meridian&algorithm=SHA1&digits=6&period=30"})
}

func (a *App) mfaStatus(c *gin.Context) {
	enabled, err := a.db.MFAEnabled(c, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load MFA status"})
		return
	}
	c.JSON(200, gin.H{"enabled": enabled})
}

func (a *App) mfaConfirm(c *gin.Context) {
	var in struct {
		Code string `json:"code"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "authentication code is required"})
		return
	}
	userID, _ := uuid.Parse(c.GetString("actor_id"))
	encrypted, err := a.db.MFASecret(c, userID)
	if err != nil {
		c.JSON(400, gin.H{"error": "start MFA setup first"})
		return
	}
	secret, err := auth.DecryptMFASecret(a.authn.MFAKey(), encrypted)
	if err != nil || !auth.ValidTOTP(secret, in.Code) {
		c.JSON(400, gin.H{"error": "invalid authentication code"})
		return
	}
	codes := []string{}
	hashes := []string{}
	for i := 0; i < 10; i++ {
		code, err := auth.NewRecoveryCode()
		if err != nil {
			c.JSON(500, gin.H{"error": "could not enable MFA"})
			return
		}
		codes = append(codes, code)
		hashes = append(hashes, auth.HashToken(code))
	}
	if err = a.db.EnableMFA(c, userID, hashes); err != nil {
		c.JSON(500, gin.H{"error": "could not enable MFA"})
		return
	}
	c.JSON(200, gin.H{"status": "MFA enabled", "recovery_codes": codes})
}

func (a *App) mfaDisable(c *gin.Context) {
	var in struct {
		Code string `json:"code"`
	}
	if c.ShouldBindJSON(&in) != nil {
		c.JSON(400, gin.H{"error": "authentication code is required"})
		return
	}
	userID, _ := uuid.Parse(c.GetString("actor_id"))
	if !a.authn.VerifyMFA(c, userID, in.Code) {
		c.JSON(401, gin.H{"error": "invalid authentication code"})
		return
	}
	if err := a.db.DisableMFA(c, userID); err != nil {
		c.JSON(500, gin.H{"error": "could not disable MFA"})
		return
	}
	c.JSON(200, gin.H{"status": "MFA disabled"})
}

func (a *App) requestPasswordReset(c *gin.Context) {
	var in struct {
		Email string `json:"email"`
	}
	if c.ShouldBindJSON(&in) != nil || strings.TrimSpace(in.Email) == "" {
		c.JSON(400, gin.H{"error": "email is required"})
		return
	}
	if !a.mailer.Configured() {
		c.JSON(503, gin.H{"error": "password reset email is not configured"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	userID, err := a.db.UserIDByEmail(c, email)
	if err == nil {
		plain, tokenHash, err := auth.NewToken(auth.ResetTokenPrefix)
		if err != nil {
			c.JSON(500, gin.H{"error": "could not create password reset"})
			return
		}
		if err = a.db.CreatePasswordReset(c, userID, tokenHash); err != nil {
			c.JSON(500, gin.H{"error": "could not create password reset"})
			return
		}
		resetURL := a.cfg.DashboardURL + "/?reset_token=" + url.QueryEscape(plain)
		if err = a.mailer.Send([]string{email}, "Meridian password reset", "A password reset was requested for your Meridian account.\n\nSet a new password within 30 minutes:\n"+resetURL+"\n\nIf you did not request this, you can ignore this email."); err != nil {
			c.JSON(502, gin.H{"error": "could not deliver password reset email"})
			return
		}
	}
	// Always use the same success response after SMTP is confirmed, preventing account enumeration.
	c.JSON(202, gin.H{"status": "If an account exists for that email, a reset link has been sent."})
}

func (a *App) confirmPasswordReset(c *gin.Context) {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if c.ShouldBindJSON(&in) != nil || !strings.HasPrefix(in.Token, auth.ResetTokenPrefix) || len(in.Password) < 12 {
		c.JSON(400, gin.H{"error": "a valid reset token and a password of at least 12 characters are required"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not update password"})
		return
	}
	err = a.db.ResetPassword(c, auth.HashToken(in.Token), string(hash))
	if errors.Is(err, store.ErrResetTokenInvalid) {
		c.JSON(400, gin.H{"error": "reset link is invalid or expired"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "could not update password"})
		return
	}
	c.JSON(200, gin.H{"status": "password updated; please sign in"})
}

func (a *App) logout(c *gin.Context) {
	sessionID, err := uuid.Parse(c.GetString("session_id"))
	if err != nil {
		c.JSON(401, gin.H{"error": "unauthorized"})
		return
	}
	if _, err = a.db.RevokeSession(c, sessionID, c.GetString("actor_id")); err != nil {
		c.JSON(500, gin.H{"error": "could not end session"})
		return
	}
	c.JSON(200, gin.H{"status": "signed out"})
}

func (a *App) listSessions(c *gin.Context) {
	sessions, err := a.db.ListSessions(c, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load sessions"})
		return
	}
	items := []gin.H{}
	for _, s := range sessions {
		items = append(items, gin.H{"id": s.ID, "created_at": s.CreatedAt, "expires_at": s.ExpiresAt, "last_seen_at": s.LastSeenAt, "revoked_at": s.RevokedAt, "current": s.ID.String() == c.GetString("session_id")})
	}
	c.JSON(200, items)
}

func (a *App) revokeSession(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := a.db.RevokeSession(c, id, c.GetString("actor_id"))
	if err != nil {
		c.JSON(500, gin.H{"error": "could not revoke session"})
		return
	}
	if revoked == 0 {
		c.JSON(404, gin.H{"error": "active session not found"})
		return
	}
	c.JSON(200, gin.H{"status": "revoked"})
}

func (a *App) revokeUserSessions(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	revoked, err := a.db.RevokeUserSessions(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not revoke user sessions"})
		return
	}
	c.JSON(200, gin.H{"revoked": revoked})
}

func parseID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid UUID"})
		return uuid.Nil, false
	}
	return id, true
}
func (a *App) createTarget(c *gin.Context) {
	var in struct {
		Name    string `json:"name"`
		BaseURL string `json:"base_url"`
		Type    string `json:"type"`
	}
	_ = c.ShouldBindJSON(&in)
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || (in.Type != "rest" && in.Type != "graphql") {
		c.JSON(400, gin.H{"error": "name, base_url, and type (rest|graphql) are required"})
		return
	}
	parsed, err := url.ParseRequestURI(in.BaseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		c.JSON(400, gin.H{"error": "base_url must be an absolute http(s) URL"})
		return
	}
	if err := netguard.ValidateURL(parsed); err != nil {
		c.JSON(400, gin.H{"error": "base_url is blocked by outbound security policy: " + err.Error()})
		return
	}
	// Target names are unique, ignoring case and surrounding whitespace; the
	// store serialises concurrent creates of the same name.
	t, err := a.db.CreateTarget(c, in.Name, in.BaseURL, in.Type)
	if errors.Is(err, store.ErrDuplicateTargetName) {
		c.JSON(409, gin.H{"error": fmt.Sprintf("A target named %q already exists. Choose a different name.", in.Name), "code": "duplicate_target_name"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(201, t)
}
func (a *App) listTargets(c *gin.Context) {
	out, err := a.db.ListTargets(c)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, out)
}
func (a *App) getTarget(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	t, err := a.target(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	cfg, _ := a.mongo.Config(c, id)
	c.JSON(200, gin.H{"target": t, "config": cfg})
}
func (a *App) deleteTarget(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	deleted, err := a.db.DeleteTarget(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if !deleted {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	a.scheduler.Upsert(id, 0)
	if err = a.mongo.DeleteConfig(c, id); err != nil {
		c.JSON(500, gin.H{"error": "target deleted, but its probe configuration could not be removed: " + err.Error()})
		return
	}
	c.Status(http.StatusNoContent)
}
func (a *App) target(ctx context.Context, id uuid.UUID) (probe.Target, error) {
	return a.db.Target(ctx, id)
}
func (a *App) putSchedule(c *gin.Context) {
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
	t, agentID, err := a.db.SetSchedule(c, id, in.IntervalSeconds)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	if agentID == nil {
		a.scheduler.Upsert(t.ID, time.Duration(in.IntervalSeconds)*time.Second)
	} else {
		a.scheduler.Pause(t.ID)
	}
	c.JSON(200, t)
}
func (a *App) putConfig(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	if _, err := a.target(c, id); err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	var cfg probe.Config
	if c.ShouldBindJSON(&cfg) != nil {
		c.JSON(400, gin.H{"error": "invalid probe configuration"})
		return
	}
	cfg.TargetID = id.String()
	if cfg.L1.TimeoutMS == 0 {
		cfg.L1.TimeoutMS = 3000
	}
	if cfg.L3.ExpectedStatus == 0 {
		cfg.L3.ExpectedStatus = 200
	}
	err := a.mongo.SaveConfig(c, cfg)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, cfg)
}
func (a *App) runProbe(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	out, err := a.execute(c, id, "manual")
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	c.JSON(201, out)
}
func (a *App) gate(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c, 30*time.Second)
	defer cancel()
	out, err := a.execute(ctx, id, "ci_gate")
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	status := 200
	if out.OverallStatus != "pass" {
		status = 409
	}
	c.JSON(status, out)
}

func (a *App) execute(ctx context.Context, targetID uuid.UUID, trigger string) (probe.Run, error) {
	t, err := a.target(ctx, targetID)
	if err != nil {
		return probe.Run{}, errors.New("target not found")
	}
	cfg, err := a.mongo.Config(ctx, targetID)
	if err != nil {
		return probe.Run{}, errors.New("target configuration not found")
	}
	started := time.Now().UTC()
	runID, err := a.db.StartRun(ctx, targetID, trigger, started)
	if err != nil {
		return probe.Run{}, err
	}
	results, failed := a.engine.Run(ctx, t, cfg)
	for _, r := range results {
		if err = a.db.SaveResult(ctx, runID, r); err != nil {
			return probe.Run{}, err
		}
	}
	status := "pass"
	if failed {
		status = "fail"
	}
	finished := time.Now().UTC()
	if err = a.db.FinishRun(ctx, runID, finished, status); err != nil {
		return probe.Run{}, err
	}
	out := probe.Run{ID: runID, TargetID: targetID, OverallStatus: status, StartedAt: started, FinishedAt: finished, Results: results}
	if failed {
		for _, r := range results {
			if r.Status == "fail" {
				iid, verdict, e := a.incidents.RecordFailure(ctx, targetID, runID, r.Layer)
				if e == nil {
					out.IncidentID = &iid
					out.Verdict = verdict
				}
				break
			}
		}
	} else {
		a.incidents.RecordRecovery(ctx, targetID, finished)
	}
	return out, nil
}
func (a *App) pauseTarget(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	t, err := a.db.PauseTarget(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	a.scheduler.Pause(id)
	c.JSON(200, t)
}
func (a *App) listRuns(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	out, err := a.db.ListRuns(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, out)
}
func (a *App) getRun(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	r, err := a.db.Run(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "run not found"})
		return
	}
	c.JSON(200, r)
}
func (a *App) listIncidents(c *gin.Context) {
	incidents, err := a.db.ListIncidents(c)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, x := range incidents {
		out = append(out, gin.H{"id": x.ID, "target_id": x.TargetID, "target_name": x.TargetName, "run_id": x.RunID, "failed_layer": x.FailedLayer, "attributed_to": x.AttributedTo, "nearest_deploy_id": x.NearestDeployID, "deploy_delta_mins": x.DeployDeltaMins, "created_at": x.CreatedAt, "status": x.Status, "first_seen_at": x.FirstSeenAt, "last_seen_at": x.LastSeenAt, "resolved_at": x.ResolvedAt, "failure_count": x.FailureCount, "owner": x.Owner, "acknowledged_at": x.AcknowledgedAt, "acknowledgement_note": x.AcknowledgementNote, "resolution_note": x.ResolutionNote})
	}
	c.JSON(200, out)
}
func (a *App) acknowledgeIncident(c *gin.Context) {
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
	changed, err := a.db.AcknowledgeIncident(c, id, strings.TrimSpace(in.Owner), strings.TrimSpace(in.Note))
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
func (a *App) resolveIncident(c *gin.Context) {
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
	changed, err := a.db.ResolveIncident(c, id, strings.TrimSpace(in.Note))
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
func (a *App) listAlertRules(c *gin.Context) {
	rules, err := a.db.ListAlertRules(c)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, r := range rules {
		hint := "configured"
		if plain, err := a.webhooks.Decrypt(r.Webhook); err == nil {
			hint = alert.Hint(plain)
		}
		out = append(out, gin.H{"id": r.ID, "target_id": r.TargetID, "name": r.Name, "min_failure_count": r.MinFailureCount, "webhook_configured": r.Webhook != "", "webhook_hint": hint, "email_to": r.EmailTo, "enabled": r.Enabled, "created_at": r.CreatedAt})
	}
	c.JSON(200, out)
}
func (a *App) listAlertDeliveries(c *gin.Context) {
	ruleID, ok := parseID(c)
	if !ok {
		return
	}
	deliveries, err := a.db.ListAlertDeliveries(c, ruleID)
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
func (a *App) testAlertRule(c *gin.Context) {
	ruleID, ok := parseID(c)
	if !ok {
		return
	}
	switch err := a.alerts.SendTest(c, ruleID); err {
	case nil:
		c.JSON(202, gin.H{"status": "test delivery queued"})
	case alert.ErrRuleNotFound:
		c.JSON(404, gin.H{"error": err.Error()})
	default:
		c.JSON(500, gin.H{"error": err.Error()})
	}
}

func (a *App) analytics(c *gin.Context) {
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24"))
	if hours != 24 && hours != 168 && hours != 720 {
		c.JSON(400, gin.H{"error": "hours must be 24, 168, or 720"})
		return
	}
	stats, err := a.db.WindowStats(c, hours)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, s := range stats {
		out = append(out, gin.H{"target_id": s.ID, "target_name": s.Name, "runs": s.Runs, "passed": s.Passed, "failed": s.Failed, "uptime_percent": s.UptimePercent, "average_latency_ms": s.AverageLatencyMS})
	}
	c.JSON(200, gin.H{"hours": hours, "targets": out})
}

// sloState computes the error budget for a target given its run counts in the
// SLO window. allowed is the number of failed runs the objective tolerates;
// remaining goes negative once the budget is spent.
func sloState(total, passed int, target float64) (allowed, remaining float64, state string) {
	failed := total - passed
	allowed = float64(total) * (100 - target) / 100
	remaining = allowed - float64(failed)
	switch {
	case total == 0:
		state = "no_data"
	case remaining < 0:
		state = "breached"
	case allowed > 0 && remaining/allowed < 0.2:
		state = "at_risk"
	default:
		state = "on_track"
	}
	return allowed, remaining, state
}

const overviewBucketCount = 24

type overviewBucket struct {
	At     time.Time `json:"at"`
	Passed int       `json:"passed"`
	Failed int       `json:"failed"`
}

// fillBuckets expands sparse counts keyed by "hours ago" (0 = the most recent
// hour) into exactly overviewBucketCount rolling one-hour buckets, oldest first.
func fillBuckets(counts map[int][2]int, now time.Time) []overviewBucket {
	out := make([]overviewBucket, overviewBucketCount)
	for i := range out {
		ago := overviewBucketCount - 1 - i
		c := counts[ago]
		out[i] = overviewBucket{At: now.Add(-time.Duration(ago+1) * time.Hour), Passed: c[0], Failed: c[1]}
	}
	return out
}

// overview returns a fleet-wide 24h health snapshot for the dashboard landing page.
func (a *App) overview(c *gin.Context) {
	const hours = overviewBucketCount
	now := time.Now().UTC()
	stats, err := a.db.WindowStats(c, hours)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	meta := a.db.TargetSummaries(c)
	latestByTarget := a.db.LatestRuns(c)
	buckets := a.db.HourlyCounts(c, now, hours)
	slos := map[uuid.UUID]gin.H{}
	for _, w := range a.db.SLOWindows(c) {
		_, _, state := sloState(w.Total, w.Passed, w.TargetUptimePercent)
		slos[w.TargetID] = gin.H{"target_uptime_percent": w.TargetUptimePercent, "window_hours": w.WindowHours, "state": state}
	}

	var passing, failing, noData, runs, failedRuns, sloBreached, sloAtRisk int
	var latencyWeighted float64
	out := []gin.H{}
	for _, s := range stats {
		l, seen := latestByTarget[s.ID]
		status := "unknown"
		var lastChecked *time.Time
		if seen {
			status = l.Status
			at := l.At
			lastChecked = &at
		}
		switch status {
		case "pass":
			passing++
		case "fail":
			failing++
		default:
			noData++
		}
		runs += s.Runs
		failedRuns += s.Failed
		latencyWeighted += float64(s.AverageLatencyMS) * float64(s.Runs)
		var slo any
		if v, ok := slos[s.ID]; ok {
			slo = v
			switch v["state"] {
			case "breached":
				sloBreached++
			case "at_risk":
				sloAtRisk++
			}
		}
		m := meta[s.ID]
		out = append(out, gin.H{"id": s.ID, "name": s.Name, "type": m.Type, "base_url": m.BaseURL, "latest_status": status, "last_checked_at": lastChecked, "runs": s.Runs, "uptime_percent": s.UptimePercent, "average_latency_ms": s.AverageLatencyMS, "slo": slo, "buckets": fillBuckets(buckets[s.ID], now)})
	}
	uptime, avgLatency := float64(0), 0
	if runs > 0 {
		uptime = float64(runs-failedRuns) * 100 / float64(runs)
		avgLatency = int(latencyWeighted / float64(runs))
	}
	c.JSON(200, gin.H{"generated_at": now, "window_hours": hours, "totals": gin.H{"targets": len(stats), "passing": passing, "failing": failing, "no_data": noData, "runs": runs, "failed_runs": failedRuns, "uptime_percent": uptime, "average_latency_ms": avgLatency, "slo_breached": sloBreached, "slo_at_risk": sloAtRisk}, "targets": out})
}
func (a *App) analyticsTrends(c *gin.Context) {
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24"))
	if hours != 24 && hours != 168 && hours != 720 {
		c.JSON(400, gin.H{"error": "hours must be 24, 168, or 720"})
		return
	}
	bucket := "hour"
	if hours >= 168 {
		bucket = "day"
	}
	targetID := c.Query("target_id")
	if targetID != "" {
		if _, err := uuid.Parse(targetID); err != nil {
			c.JSON(400, gin.H{"error": "target_id must be a UUID"})
			return
		}
	}
	points, err := a.db.Trends(c, bucket, hours, targetID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, p := range points {
		out = append(out, gin.H{"at": p.At, "uptime_percent": float64(p.Passed) * 100 / float64(p.Total), "average_latency_ms": int(p.AverageLatencyMS), "failed": p.Failed})
	}
	c.JSON(200, gin.H{"hours": hours, "target_id": targetID, "points": out})
}
func (a *App) analyticsLayers(c *gin.Context) {
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24"))
	if hours != 24 && hours != 168 && hours != 720 {
		c.JSON(400, gin.H{"error": "hours must be 24, 168, or 720"})
		return
	}
	targetID := c.Query("target_id")
	if targetID != "" {
		if _, err := uuid.Parse(targetID); err != nil {
			c.JSON(400, gin.H{"error": "target_id must be a UUID"})
			return
		}
	}
	counts, err := a.db.LayerFailures(c, hours, targetID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	names := map[int]string{1: "L1 Connectivity", 2: "L2 Authentication", 3: "L3 Contract", 4: "L4 Data"}
	out := []gin.H{}
	for layer := 1; layer <= 4; layer++ {
		out = append(out, gin.H{"layer": layer, "name": names[layer], "failures": counts[layer]})
	}
	c.JSON(200, gin.H{"hours": hours, "target_id": targetID, "layers": out})
}
func (a *App) getSLO(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	target, window, err := a.db.SLO(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "SLO not configured"})
		return
	}
	total, passed := a.db.RunCounts(c, id, window)
	failed := total - passed
	actual := float64(0)
	if total > 0 {
		actual = float64(passed) * 100 / float64(total)
	}
	allowed, remaining, state := sloState(total, passed, target)
	c.JSON(200, gin.H{"target_id": id, "target_uptime_percent": target, "window_hours": window, "actual_uptime_percent": actual, "runs": total, "failed_runs": failed, "error_budget_allowed": allowed, "error_budget_remaining": remaining, "state": state})
}
func (a *App) putSLO(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	var in struct {
		TargetUptimePercent float64 `json:"target_uptime_percent"`
		WindowHours         int     `json:"window_hours"`
	}
	if c.ShouldBindJSON(&in) != nil || in.TargetUptimePercent <= 0 || in.TargetUptimePercent >= 100 || (in.WindowHours != 24 && in.WindowHours != 168 && in.WindowHours != 720) {
		c.JSON(400, gin.H{"error": "target_uptime_percent must be between 0 and 100; window_hours must be 24, 168, or 720"})
		return
	}
	if _, err := a.target(c, id); err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	err := a.db.UpsertSLO(c, id, in.TargetUptimePercent, in.WindowHours)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"target_id": id, "target_uptime_percent": in.TargetUptimePercent, "window_hours": in.WindowHours})
}
func (a *App) createAlertRule(c *gin.Context) {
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
	encryptedWebhook, err := a.webhooks.Encrypt(in.WebhookURL)
	if err != nil {
		c.JSON(503, gin.H{"error": "secure alert storage is unavailable; configure ALERT_WEBHOOK_ENCRYPTION_KEY"})
		return
	}
	id, err := a.db.CreateAlertRule(c, targetID, strings.TrimSpace(in.Name), in.MinFailureCount, encryptedWebhook, strings.TrimSpace(in.EmailTo), in.Enabled)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(201, gin.H{"id": id})
}
func (a *App) deleteAlertRule(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	deleted, err := a.db.DeleteAlertRule(c, id)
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

func (a *App) deploymentWebhook(c *gin.Context) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}
	sig := strings.TrimPrefix(c.GetHeader("X-Meridian-Signature"), "sha256=")
	mac := hmac.New(sha256.New, []byte(a.cfg.WebhookSecret))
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
	if err = a.db.RecordDeployment(c, tid, in.Version, in.DeployedBy, in.DeployedAt, in.Source, in.DeliveryID); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(202, gin.H{"status": "accepted"})
}
