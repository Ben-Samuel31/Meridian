// Package probe runs Meridian's four-layer API checks: L1 connectivity, L2
// authentication, L3 contract and L4 data assertions.
package probe

import (
	"time"

	"github.com/google/uuid"
)

// Layer statuses.
const (
	StatusPass = "pass"
	StatusFail = "fail"
	StatusSkip = "skip"
)

// StatusError marks a run whose agent could not run the scenario. It says
// nothing about the API, so it never counts as a pass or a failure.
const StatusError = "error"

// TypeCentralWatch marks a target that only a CentralWatch agent on the
// customer's side can run. It has no base URL.
const TypeCentralWatch = "centralwatch"

// Target is a monitored API.
type Target struct {
	ID                      uuid.UUID `json:"id"`
	Name                    string    `json:"name"`
	BaseURL                 string    `json:"base_url"`
	Type                    string    `json:"type"`
	ScheduleIntervalSeconds int       `json:"schedule_interval_seconds"`
	CreatedAt               time.Time `json:"created_at"`
	// AgentID is the assigned agent, omitted once that agent is revoked.
	AgentID *uuid.UUID `json:"agent_id,omitempty"`
	// UnmonitoredSince is the last sign of life when the agent has stopped
	// sending results.
	UnmonitoredSince *time.Time `json:"unmonitored_since,omitempty"`
}

// Config is a target's probe configuration. It is stored in MongoDB, so it
// carries both bson and json tags.
type Config struct {
	TargetID string `bson:"target_id" json:"target_id"`
	L1       struct {
		TimeoutMS int `bson:"timeout_ms" json:"timeout_ms"`
	} `bson:"l1" json:"l1"`
	L2 AuthConfig     `bson:"l2" json:"l2"`
	L3 ContractConfig `bson:"l3" json:"l3"`
	L4 struct {
		Assertions []Assertion `bson:"assertions" json:"assertions"`
	} `bson:"l4" json:"l4"`
	CentralWatch *CentralWatchConfig `bson:"centralwatch,omitempty" json:"centralwatch,omitempty"`
}

// CentralWatchConfig names the scenario a CentralWatch agent runs.
type CentralWatchConfig struct {
	Service     string `bson:"service" json:"service"`
	Scenario    string `bson:"scenario" json:"scenario"`
	Environment string `bson:"environment" json:"environment"`
}

// AuthConfig configures the L2 authentication check.
type AuthConfig struct {
	AuthType       string `bson:"auth_type" json:"auth_type"`
	TokenEnvVar    string `bson:"token_env_var" json:"token_env_var"`
	HeaderName     string `bson:"header_name" json:"header_name"`
	ExpectedStatus int    `bson:"expected_status" json:"expected_status"`
}

// ContractConfig configures the L3 contract check.
type ContractConfig struct {
	Type           string         `bson:"type" json:"type"`
	Method         string         `bson:"method" json:"method"`
	Path           string         `bson:"path" json:"path"`
	Query          string         `bson:"query" json:"query"`
	ExpectedStatus int            `bson:"expected_status" json:"expected_status"`
	ExpectedShape  map[string]any `bson:"expected_shape" json:"expected_shape"`
}

// Assertion is one L4 data rule on a dotted JSON path.
type Assertion struct {
	Field string `bson:"field" json:"field"`
	Rule  string `bson:"rule" json:"rule"`
	Value any    `bson:"value,omitempty" json:"value,omitempty"`
}

// LayerResult is the outcome of one layer of one run.
type LayerResult struct {
	Layer        int          `json:"layer"`
	Status       string       `json:"status"`
	LatencyMS    int          `json:"latency_ms"`
	ErrorMessage string       `json:"error_message,omitempty"`
	Diagnostics  *Diagnostics `json:"diagnostics,omitempty"`
	CheckedAt    time.Time    `json:"checked_at"`
}

// Diagnostics explains a contract failure or a change from the stored response baseline.
type Diagnostics struct {
	ExpectedStatus   int              `json:"expected_status,omitempty"`
	ActualStatus     int              `json:"actual_status,omitempty"`
	ExpectedShape    map[string]any   `json:"expected_shape,omitempty"`
	ResponsePreview  any              `json:"response_preview,omitempty"`
	BaselineCaptured bool             `json:"baseline_captured,omitempty"`
	BaselineChanges  []BaselineChange `json:"baseline_changes,omitempty"`
}

// BaselineChange is one difference between a response and its stored baseline shape.
type BaselineChange struct {
	Path   string `json:"path"`
	Change string `json:"change"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Run is a probe run and, when it is complete, its layer results.
type Run struct {
	ID            uuid.UUID     `json:"id"`
	TargetID      uuid.UUID     `json:"target_id"`
	OverallStatus string        `json:"overall_status"`
	StartedAt     time.Time     `json:"started_at"`
	FinishedAt    time.Time     `json:"finished_at,omitzero"` // zero while running
	Results       []LayerResult `json:"results"`
	IncidentID    *uuid.UUID    `json:"incident_id,omitempty"`
	Verdict       string        `json:"verdict,omitempty"`
	// Steps and ErrorReason are set only for runs of CentralWatch targets.
	Steps       []ScenarioStep `json:"steps,omitempty"`
	ErrorReason string         `json:"error_reason,omitempty"`
}
