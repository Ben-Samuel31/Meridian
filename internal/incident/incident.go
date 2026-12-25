// Package incident turns failed probe runs into incidents, ranks the likely
// causes of each failure (see attribution.go and docs/ATTRIBUTION.md), and
// triggers alerts.
package incident

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Classes maps a failed layer to the incident's attribution.
var Classes = map[int]string{1: "network", 2: "auth", 3: "contract", 4: "data"}

// Attribution is what an incident records about a failure.
type Attribution struct {
	TargetID, RunID uuid.UUID
	Layer           int
	Class           string
	// DeployID and DeployDeltaMins name the best-supported deployment, when
	// one reaches medium confidence.
	DeployID        *uuid.UUID
	DeployDeltaMins int
	// Causes are the ranked likely causes.
	Causes []Cause
}

// Store is the persistence the service needs.
type Store interface {
	// AttributionEvidence returns the target's deployments in the
	// DeploymentLookback before at (newest first, at most MaxDeployments),
	// and how many other targets are failing at at.
	AttributionEvidence(ctx context.Context, targetID uuid.UUID, at time.Time) (Evidence, error)
	// UpsertIncident adds the failed run to the unresolved (open or
	// acknowledged) incident for the target and layer, or opens one.
	// failureCount is this failure's own number on the incident. When the run
	// was already recorded, recorded is false, failureCount is 0 and id is
	// uuid.Nil if another run has replaced it on the incident meanwhile.
	UpsertIncident(ctx context.Context, a Attribution) (id uuid.UUID, failureCount int, recorded bool, err error)
	// ResolveOpenIncidents resolves every open or acknowledged incident of a
	// target after its passing run runID. Repeating a run changes nothing.
	ResolveOpenIncidents(ctx context.Context, targetID, runID uuid.UUID, at time.Time) error
}

// Notifier sends alerts for an incident.
type Notifier interface {
	Dispatch(ctx context.Context, incidentID, targetID uuid.UUID, failureCount int)
}

// Service records failures and recoveries.
type Service struct {
	store    Store
	notifier Notifier
	now      func() time.Time
}

// NewService returns an incident service.
func NewService(store Store, notifier Notifier) *Service {
	return &Service{store: store, notifier: notifier, now: time.Now}
}

// RecordFailure opens a new incident, or adds to the unresolved one for the
// same target and layer. Alerts are only sent for a newly recorded failure,
// so repeating a run sends none. The returned ID can be uuid.Nil for such a
// repeat.
func (s *Service) RecordFailure(ctx context.Context, targetID, runID uuid.UUID, layer int) (uuid.UUID, string, error) {
	a := s.Attribute(ctx, targetID, layer)
	a.RunID = runID
	id, count, recorded, err := s.store.UpsertIncident(ctx, a)
	if recorded {
		s.notifier.Dispatch(ctx, id, targetID, count)
	}
	return id, Summary(layer, a.Causes), err
}

// RecordRecovery resolves the target's open incidents after the passing run
// runID. Repeating a run changes nothing.
func (s *Service) RecordRecovery(ctx context.Context, targetID, runID uuid.UUID, at time.Time) error {
	return s.store.ResolveOpenIncidents(ctx, targetID, runID, at)
}

// Attribute ranks the likely causes of a failure of targetID at layer.
// When the history cannot be loaded the failure is still attributed, from
// the failed layer alone.
func (s *Service) Attribute(ctx context.Context, targetID uuid.UUID, layer int) Attribution {
	at := s.now()
	e, err := s.store.AttributionEvidence(ctx, targetID, at)
	if err != nil {
		e = Evidence{Unavailable: true}
	}
	e.Layer, e.At = layer, at
	a := Attribution{TargetID: targetID, Layer: layer, Class: Classes[layer], Causes: Score(e)}
	best := -1
	for i, c := range a.Causes {
		if c.Kind == KindDeployment && c.Confidence >= MediumConfidence && (best < 0 || c.Confidence > a.Causes[best].Confidence) {
			best = i
		}
	}
	if best >= 0 {
		a.DeployID, a.DeployDeltaMins = a.Causes[best].DeploymentID, *a.Causes[best].MinutesBefore
	}
	return a
}
