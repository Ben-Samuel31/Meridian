package api

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/probe"
	"github.com/meridian-observability/meridian/internal/store"
)

// Store is the persistence the API needs. postgres.Store implements it;
// handler tests use an in-memory fake.
type Store interface {
	// Health and operations
	Ping(ctx context.Context) error
	OperationsCounts(ctx context.Context) store.OperationsCounts
	CleanupRetention(ctx context.Context, days int) error
	RecordAudit(ctx context.Context, actorID, actorEmail, action, resourceType, resourceID, summary string)
	ListAuditEvents(ctx context.Context) ([]store.AuditEvent, error)
	// Users, sessions, MFA and password reset
	CredentialsByEmail(ctx context.Context, email string) (store.Credentials, error)
	UserByEmail(ctx context.Context, email string) (id uuid.UUID, role string, err error)
	UserIDByEmail(ctx context.Context, email string) (uuid.UUID, error)
	UserEmailRole(ctx context.Context, id uuid.UUID) (email, role string, err error)
	CreateUser(ctx context.Context, email, passwordHash, role string) (uuid.UUID, error)
	ListUsers(ctx context.Context) ([]store.User, error)
	DeleteUser(ctx context.Context, id, actorID uuid.UUID) (int64, error)
	ListSessions(ctx context.Context, userID string) ([]store.Session, error)
	RevokeSession(ctx context.Context, sessionID uuid.UUID, userID string) (int64, error)
	RevokeUserSessions(ctx context.Context, userID uuid.UUID) (int64, error)
	StartMFASetup(ctx context.Context, userID, encryptedSecret string) error
	MFAEnabled(ctx context.Context, userID string) (bool, error)
	MFASecret(ctx context.Context, userID uuid.UUID) (string, error)
	EnableMFA(ctx context.Context, userID uuid.UUID, codeHashes []string) error
	DisableMFA(ctx context.Context, userID uuid.UUID) error
	CreatePasswordReset(ctx context.Context, userID uuid.UUID, tokenHash string) error
	ResetPassword(ctx context.Context, tokenHash, passwordHash string) error
	// Integration tokens
	ListAPITokens(ctx context.Context) ([]store.APIToken, error)
	CreateAPIToken(ctx context.Context, name, tokenHash string, targetID *uuid.UUID, scopes []string, expiresAt *time.Time, createdBy string) (uuid.UUID, error)
	RevokeAPIToken(ctx context.Context, id uuid.UUID) (int64, error)
	// Targets, runs and deployments
	CreateTarget(ctx context.Context, name, baseURL, kind string) (probe.Target, error)
	ListTargets(ctx context.Context) ([]probe.Target, error)
	Target(ctx context.Context, id uuid.UUID) (probe.Target, error)
	DeleteTarget(ctx context.Context, id uuid.UUID) (deleted bool, err error)
	SetSchedule(ctx context.Context, id uuid.UUID, seconds int) (probe.Target, *uuid.UUID, error)
	PauseTarget(ctx context.Context, id uuid.UUID) (probe.Target, error)
	ListRuns(ctx context.Context, targetID uuid.UUID) ([]probe.Run, error)
	Run(ctx context.Context, id uuid.UUID) (probe.Run, error)
	RecordDeployment(ctx context.Context, targetID uuid.UUID, version, deployedBy string, deployedAt time.Time, source, deliveryID string) error
	// Private agents
	ListAgents(ctx context.Context) ([]store.Agent, error)
	CreateAgent(ctx context.Context, name, keyHash string) (uuid.UUID, error)
	RevokeAgent(ctx context.Context, id uuid.UUID) (int64, error)
	AgentActive(ctx context.Context, id uuid.UUID) (bool, error)
	AssignAgent(ctx context.Context, targetID uuid.UUID, agentID *uuid.UUID) (int, error)
	TouchAgent(ctx context.Context, id uuid.UUID)
	AgentTargets(ctx context.Context, agentID uuid.UUID) ([]probe.Target, error)
	TargetAssignedTo(ctx context.Context, targetID, agentID uuid.UUID) (bool, error)
	// Transaction workflows
	ListWorkflows(ctx context.Context) ([]store.Workflow, error)
	CreateWorkflow(ctx context.Context, targetID uuid.UUID, name string, steps []byte) (uuid.UUID, error)
	DeleteWorkflow(ctx context.Context, id uuid.UUID) (int64, error)
	Workflow(ctx context.Context, id uuid.UUID) (targetID uuid.UUID, steps []byte, err error)
	RecordWorkflowRun(ctx context.Context, workflowID uuid.UUID, startedAt, finishedAt time.Time, status string, results []byte)
	// Incidents and alert rules
	ListIncidents(ctx context.Context) ([]store.Incident, error)
	AcknowledgeIncident(ctx context.Context, id uuid.UUID, owner, note string) (int64, error)
	ResolveIncident(ctx context.Context, id uuid.UUID, note string) (int64, error)
	ListAlertRules(ctx context.Context) ([]store.AlertRule, error)
	CreateAlertRule(ctx context.Context, targetID uuid.UUID, name string, minFailureCount int, webhook, emailTo string, enabled bool) (uuid.UUID, error)
	DeleteAlertRule(ctx context.Context, id uuid.UUID) (int64, error)
	ListAlertDeliveries(ctx context.Context, ruleID uuid.UUID) ([]store.AlertDelivery, error)
	// Analytics and SLOs
	WindowStats(ctx context.Context, hours int) ([]store.TargetWindowStats, error)
	TargetSummaries(ctx context.Context) map[uuid.UUID]probe.Target
	LatestRuns(ctx context.Context) map[uuid.UUID]store.LatestRun
	HourlyCounts(ctx context.Context, now time.Time, hours int) map[uuid.UUID]map[int][2]int
	SLOWindows(ctx context.Context) []store.SLOWindow
	Trends(ctx context.Context, bucket string, hours int, targetID string) ([]store.TrendPoint, error)
	LayerFailures(ctx context.Context, hours int, targetID string) (map[int]int, error)
	SLO(ctx context.Context, targetID uuid.UUID) (targetPercent float64, windowHours int, err error)
	RunCounts(ctx context.Context, targetID uuid.UUID, hours int) (total, passed int)
	UpsertSLO(ctx context.Context, targetID uuid.UUID, targetPercent float64, windowHours int) error
}

// ConfigStore holds probe configurations (MongoDB).
type ConfigStore interface {
	Ping(ctx context.Context) error
	Config(ctx context.Context, targetID uuid.UUID) (probe.Config, error)
	SaveConfig(ctx context.Context, cfg probe.Config) error
	DeleteConfig(ctx context.Context, targetID uuid.UUID) error
}

// Scheduler is the in-process probe scheduler.
type Scheduler interface {
	Upsert(targetID uuid.UUID, interval time.Duration)
	Pause(targetID uuid.UUID)
	Stats() (scheduled, running int)
}

// Prober runs probes and records agent runs (probe.Service).
type Prober interface {
	Execute(ctx context.Context, targetID uuid.UUID, trigger string) (probe.Run, error)
	RecordAgentRun(ctx context.Context, in probe.AgentRun) (uuid.UUID, error)
	RecordScenarioRun(ctx context.Context, in probe.ScenarioRun) (id uuid.UUID, created bool, err error)
}

// AlertTester sends a test notification for an alert rule (alert.Dispatcher).
type AlertTester interface {
	SendTest(ctx context.Context, ruleID uuid.UUID) error
}

// Mailer sends email (alert.Mailer).
type Mailer interface {
	Configured() bool
	Send(to []string, subject, body string) error
}
