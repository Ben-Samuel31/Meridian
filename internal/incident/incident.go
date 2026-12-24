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
	// TouchOpenIncident updates the open incident for the target and layer, if
	// any, with the new run and attribution, and increments its failure count. It returns the
	// number of incidents updated.
	TouchOpenIncident(ctx context.Context, a Attribution) (int64, error)
	// LatestOpenIncident returns the most recently seen open incident for the target and layer.
	LatestOpenIncident(ctx context.Context, targetID uuid.UUID, layer int) (uuid.UUID, error)
	CreateIncident(ctx context.Context, a Attribution) (uuid.UUID, error)
	// ResolveOpenIncidents resolves every open or acknowledged incident of a target.
	ResolveOpenIncidents(ctx context.Context, targetID uuid.UUID, at time.Time)
}

// Notifier sends alerts for an incident.
type Notifier interface {
	Dispatch(ctx context.Context, incidentID uuid.UUID)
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

// RecordFailure opens a new incident, or adds to the open one for the same
// target and layer, then dispatches alerts. Alerts are only sent when the
// incident was recorded successfully.
func (s *Service) RecordFailure(ctx context.Context, targetID, runID uuid.UUID, layer int) (uuid.UUID, string, error) {
	id, verdict, err := s.attribute(ctx, targetID, runID, layer)
	if err == nil {
		s.notifier.Dispatch(ctx, id)
	}
	return id, verdict, err
}

// RecordRecovery resolves the target's open incidents after a passing run.
func (s *Service) RecordRecovery(ctx context.Context, targetID uuid.UUID, at time.Time) {
	s.store.ResolveOpenIncidents(ctx, targetID, at)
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

func (s *Service) attribute(ctx context.Context, targetID, runID uuid.UUID, layer int) (uuid.UUID, string, error) {
	a := s.Attribute(ctx, targetID, layer)
	a.RunID = runID
	verdict := Summary(layer, a.Causes)
	updated, err := s.store.TouchOpenIncident(ctx, a)
	if err != nil {
		return uuid.Nil, verdict, err
	}
	if updated > 0 {
		id, err := s.store.LatestOpenIncident(ctx, targetID, layer)
		return id, verdict, err
	}
	id, err := s.store.CreateIncident(ctx, a)
	return id, verdict, err
}
