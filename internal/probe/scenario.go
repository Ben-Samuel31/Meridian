package probe

import (
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
)

// ScenarioCheck is one expectation of a scenario step.
type ScenarioCheck struct {
	Kind    string `json:"kind"`
	Passed  bool   `json:"passed"`
	Message string `json:"message,omitempty"`
}

// ScenarioStep is the outcome of one step of a scenario run.
type ScenarioStep struct {
	Name            string          `json:"name"`
	Setup           bool            `json:"setup"`
	Status          string          `json:"status"`
	DurationMS      int             `json:"duration_ms"`
	HTTPStatus      int             `json:"http_status,omitempty"`
	TransportFailed bool            `json:"transport_failed"`
	Message         string          `json:"message,omitempty"`
	Checks          []ScenarioCheck `json:"checks"`
}

// ScenarioRun is a completed scenario run reported by a CentralWatch agent.
// ClientRunID is the agent's own ID for the run, unique per target. Outcome is
// StatusPass, StatusFail or StatusError; ErrorReason is set only for the last.
type ScenarioRun struct {
	ClientRunID, AgentID, TargetID uuid.UUID
	StartedAt, FinishedAt          time.Time
	Outcome, ErrorReason           string
	Steps                          []ScenarioStep
}

// ScenarioLayers turns scenario steps into the four layer results that every
// other run has. The first failed step decides the failed layer (see
// docs/ATTRIBUTION.md). The run's total duration is on the failed layer, or on
// layer 4 when all pass.
func ScenarioLayers(steps []ScenarioStep, at time.Time) []LayerResult {
	total, failedLayer, message := 0, 0, ""
	for _, step := range steps {
		total += step.DurationMS
		if failedLayer == 0 && step.Status == StatusFail {
			failedLayer, message = step.layer(), step.failure()
		}
	}
	out := make([]LayerResult, 4)
	for i := range out {
		r := LayerResult{Layer: i + 1, Status: StatusPass, CheckedAt: at}
		switch {
		case r.Layer == failedLayer:
			r.Status, r.ErrorMessage = StatusFail, message
		case failedLayer > 0 && r.Layer > failedLayer:
			r.Status = StatusSkip
		}
		if r.Layer == failedLayer || (failedLayer == 0 && r.Layer == 4) {
			r.LatencyMS = min(total, math.MaxInt32) // the column is a 32-bit integer
		}
		out[i] = r
	}
	return out
}

// layer returns the layer a failed step belongs to; the first rule that
// matches wins.
func (s ScenarioStep) layer() int {
	statusPassed, tokenFailed, contractFailed := false, false, false
	for _, c := range s.Checks {
		switch c.Kind {
		case "status", "status_one_of":
			statusPassed = statusPassed || c.Passed
			contractFailed = contractFailed || !c.Passed
		case "matches_json_schema", "matches_openapi_response", "schema_shape", "graphql_no_errors":
			contractFailed = contractFailed || !c.Passed
		case "oauth_token":
			tokenFailed = tokenFailed || !c.Passed
		}
	}
	// A step that expects a 401 and gets it is not an authentication failure.
	unauthorized := (s.HTTPStatus == 401 || s.HTTPStatus == 403) && !statusPassed
	switch {
	case s.TransportFailed:
		return 1
	case unauthorized || tokenFailed:
		return 2
	case contractFailed:
		return 3
	}
	return 4
}

// failure describes a failed step: its own message, or its first failed check's.
func (s ScenarioStep) failure() string {
	message := s.Message
	for _, c := range s.Checks {
		if message == "" && !c.Passed {
			message = c.Message
		}
	}
	if message == "" {
		return fmt.Sprintf("Step %q failed", s.Name)
	}
	return fmt.Sprintf("Step %q failed: %s", s.Name, message)
}
