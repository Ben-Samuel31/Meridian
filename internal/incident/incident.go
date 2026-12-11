// Package incident turns failed probe runs into incidents, attributes each
// failure to the failing layer and to any deployment in the preceding 30
// minutes, and triggers alerts.
package incident

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Classes maps a failed layer to the incident's attribution.
var Classes = map[int]string{1: "network", 2: "auth", 3: "contract", 4: "data"}

// Deployment is the most recent deployment of a target.
type Deployment struct {
	ID         uuid.UUID
	DeployedAt time.Time
}

// Attribution is what an incident records about a failure.
type Attribution struct {
	TargetID, RunID uuid.UUID
	Layer           int
	Class           string
	DeployID        *uuid.UUID
	DeployDeltaMins int
}

// Store is the persistence the service needs.
type Store interface {
	// RecentDeployment returns the latest deployment of targetID in the last
	// 30 minutes, or an error when there is none.
	RecentDeployment(ctx context.Context, targetID uuid.UUID) (Deployment, error)
	// TouchOpenIncident updates the open incident for the target and layer, if
	// any, with the new run, and increments its failure count. It returns the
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

// Verdict is the one-line explanation shown with a failed run.
func Verdict(class string, deploy *Deployment, deltaMins int) string {
	if deploy == nil {
		return fmt.Sprintf("%s failure; no deployment in the last 30 minutes", class)
	}
	return fmt.Sprintf("%s failure correlated with deployment %s (%d minutes ago)", class, deploy.ID.String(), deltaMins)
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

func (s *Service) attribute(ctx context.Context, targetID, runID uuid.UUID, layer int) (uuid.UUID, string, error) {
	a := Attribution{TargetID: targetID, RunID: runID, Layer: layer, Class: Classes[layer]}
	var deploy *Deployment
	if d, err := s.store.RecentDeployment(ctx, targetID); err == nil {
		deploy = &d
		a.DeployID = &d.ID
		a.DeployDeltaMins = int(s.now().Sub(d.DeployedAt).Minutes())
	}
	verdict := Verdict(a.Class, deploy, a.DeployDeltaMins)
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
