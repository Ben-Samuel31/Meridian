// Package store holds the record types the API reads from persistent storage.
// Implementations live in the postgres and mongo sub-packages; consumers
// declare the small interfaces they need.
package store

import (
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/incident"
)

// Sentinel errors that the API maps to specific responses.
var (
	ErrDuplicateTargetName = errors.New("duplicate target name")
	ErrResetTokenInvalid   = errors.New("reset link is invalid or expired")
)

// Credentials are what login needs to check a password.
type Credentials struct {
	ID           uuid.UUID
	PasswordHash string
	Role         string
	MFAEnabled   bool
}

// User is a dashboard account.
type User struct {
	ID        uuid.UUID
	Email     string
	Role      string
	CreatedAt time.Time
}

// Session is one sign-in of a user.
type Session struct {
	ID                               uuid.UUID
	CreatedAt, ExpiresAt, LastSeenAt time.Time
	RevokedAt                        *time.Time
}

// AuditEvent is one entry of the admin audit history.
type AuditEvent struct {
	ID                                        uuid.UUID
	ActorEmail, Action, ResourceType, Summary string
	ResourceID                                *string
	CreatedAt                                 time.Time
}

// APIToken is an integration token as listed to administrators (never the secret).
type APIToken struct {
	ID                               uuid.UUID
	Name                             string
	TargetID                         *uuid.UUID
	Scopes                           []string
	ExpiresAt, RevokedAt, LastUsedAt *time.Time
	CreatedAt                        time.Time
}

// Agent is a private-network probe agent.
type Agent struct {
	ID                    uuid.UUID
	Name                  string
	LastSeenAt, RevokedAt *time.Time
	CreatedAt             time.Time
	AssignedTargets       int
}

// Workflow is a stored transaction workflow; Steps is the raw JSON array.
type Workflow struct {
	ID, TargetID     uuid.UUID
	TargetName, Name string
	Steps            []byte
	CreatedAt        time.Time
}

// Incident is one row of the incident list.
type Incident struct {
	ID, TargetID, RunID                        uuid.UUID
	TargetName                                 string
	FailedLayer, DeployDeltaMins, FailureCount int
	AttributedTo, Status                       string
	NearestDeployID                            *uuid.UUID
	CreatedAt, FirstSeenAt, LastSeenAt         time.Time
	ResolvedAt, AcknowledgedAt                 *time.Time
	Owner, AcknowledgementNote, ResolutionNote *string
	// Causes are the ranked likely causes; empty for incidents recorded
	// before attribution scoring existed.
	Causes []incident.Cause
}

// AlertRule is an alert rule as listed; Webhook is the stored (encrypted) value.
type AlertRule struct {
	ID, TargetID    uuid.UUID
	Name, Webhook   string
	EmailTo         *string
	MinFailureCount int
	Enabled         bool
	CreatedAt       time.Time
}

// AlertDelivery is one recorded delivery attempt.
type AlertDelivery struct {
	ID             uuid.UUID
	IncidentID     *uuid.UUID
	Channel        string
	Status         string
	Attempt        int
	ResponseStatus *int
	ErrorMessage   *string
	CreatedAt      time.Time
}

// TargetWindowStats is one target's probe totals over a trailing window.
type TargetWindowStats struct {
	ID               uuid.UUID
	Name             string
	Runs             int
	Passed           int
	Failed           int
	UptimePercent    float64
	AverageLatencyMS int
}

// LatestRun is the status and start time of a target's most recent finished run.
type LatestRun struct {
	Status string
	At     time.Time
}

// SLOWindow is a target's objective with its run counts over the SLO window.
type SLOWindow struct {
	TargetID            uuid.UUID
	TargetUptimePercent float64
	WindowHours         int
	Total, Passed       int
}

// TrendPoint is one time bucket of the analytics trend.
type TrendPoint struct {
	At               time.Time
	Total, Passed    int
	Failed           int
	AverageLatencyMS float64
}

// OperationsCounts are the totals shown on the operations page.
type OperationsCounts struct {
	Targets, EnabledAlertRules, ActiveAgents int
}
