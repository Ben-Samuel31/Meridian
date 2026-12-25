package incident

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeStore struct {
	evidence    Evidence
	evidenceErr error
	evidenceAt  time.Time
	open        map[[2]any]uuid.UUID // (target, layer) -> incident
	counts      map[uuid.UUID]int
	runs        map[uuid.UUID]uuid.UUID // run -> incident
	created     []Attribution
	upsertErr   error
	resolved    []uuid.UUID
	resolveErr  error
}

func (f *fakeStore) AttributionEvidence(_ context.Context, _ uuid.UUID, at time.Time) (Evidence, error) {
	f.evidenceAt = at
	return f.evidence, f.evidenceErr
}
func (f *fakeStore) UpsertIncident(_ context.Context, a Attribution) (uuid.UUID, int, bool, error) {
	if f.upsertErr != nil {
		return uuid.Nil, 0, false, f.upsertErr
	}
	if id, ok := f.runs[a.RunID]; ok {
		return id, 0, false, nil
	}
	id, ok := f.open[[2]any{a.TargetID, a.Layer}]
	if !ok {
		id = uuid.New()
		f.open[[2]any{a.TargetID, a.Layer}] = id
		f.created = append(f.created, a)
	}
	f.counts[id]++
	f.runs[a.RunID] = id
	return id, f.counts[id], true, nil
}
func (f *fakeStore) ResolveOpenIncidents(_ context.Context, target, _ uuid.UUID, _ time.Time) error {
	f.resolved = append(f.resolved, target)
	return f.resolveErr
}

type dispatch struct {
	incident, target uuid.UUID
	count            int
}

type fakeNotifier struct{ dispatched []dispatch }

func (n *fakeNotifier) Dispatch(_ context.Context, incidentID, targetID uuid.UUID, failureCount int) {
	n.dispatched = append(n.dispatched, dispatch{incidentID, targetID, failureCount})
}

func newFixture() (*Service, *fakeStore, *fakeNotifier) {
	store := &fakeStore{open: map[[2]any]uuid.UUID{}, counts: map[uuid.UUID]int{}, runs: map[uuid.UUID]uuid.UUID{}}
	notifier := &fakeNotifier{}
	return NewService(store, notifier), store, notifier
}

func TestFailuresOpenThenGrowOneIncidentPerLayer(t *testing.T) {
	svc, store, notifier := newFixture()
	target := uuid.New()
	first, verdict, err := svc.RecordFailure(context.Background(), target, uuid.New(), 3)
	if err != nil || !strings.HasPrefix(verdict, "contract failure. Most likely cause: Response contract broken (medium confidence, 50%).") {
		t.Fatalf("got %q %v", verdict, err)
	}
	second, _, _ := svc.RecordFailure(context.Background(), target, uuid.New(), 3)
	if second != first || store.counts[first] != 2 || len(store.created) != 1 {
		t.Fatalf("repeat failures must reuse the open incident: %v %v %+v", first, second, store.counts)
	}
	other, _, _ := svc.RecordFailure(context.Background(), target, uuid.New(), 1)
	if other == first {
		t.Fatal("a different layer must open a different incident")
	}
	if len(notifier.dispatched) != 3 {
		t.Fatalf("every recorded failure must dispatch alerts, got %d", len(notifier.dispatched))
	}
}

func TestFailureIsAttributedToARecentDeployment(t *testing.T) {
	svc, store, _ := newFixture()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	healthy := true
	deploy := DeploymentEvidence{ID: uuid.New(), Version: "v7", DeployedBy: "ci", DeployedAt: now.Add(-7*time.Minute - 30*time.Second), HealthyBefore: &healthy}
	store.evidence = Evidence{Deployments: []DeploymentEvidence{deploy}}
	_, verdict, err := svc.RecordFailure(context.Background(), uuid.New(), uuid.New(), 2)
	if err != nil || !strings.HasPrefix(verdict, "auth failure. Most likely cause: Deployment v7 (high confidence, 80%).") {
		t.Fatalf("verdict %q (%v)", verdict, err)
	}
	if !store.evidenceAt.Equal(now) {
		t.Fatalf("evidence is loaded for the failure time, got %v", store.evidenceAt)
	}
	a := store.created[0]
	if a.Class != "auth" || a.DeployID == nil || *a.DeployID != deploy.ID || a.DeployDeltaMins != 7 || len(a.Causes) != 2 || a.Causes[0].Kind != KindDeployment {
		t.Fatalf("attribution %+v", a)
	}
}

func TestWeakDeploymentIsNotRecordedAsTheNearestDeployment(t *testing.T) {
	svc, store, _ := newFixture()
	now := time.Now()
	svc.now = func() time.Time { return now }
	// Ten hours earlier, and the target passed checks since: low confidence.
	store.evidence = Evidence{Deployments: []DeploymentEvidence{{ID: uuid.New(), Version: "v1", DeployedAt: now.Add(-10 * time.Hour), PassesSince: 5}}}
	_, _, _ = svc.RecordFailure(context.Background(), uuid.New(), uuid.New(), 3)
	a := store.created[0]
	if a.DeployID != nil || a.DeployDeltaMins != 0 || a.Causes[0].Kind != KindTarget {
		t.Fatalf("a low-confidence deployment must not be named as the cause: %+v", a)
	}
}

func TestMissingHistoryStillRecordsTheIncident(t *testing.T) {
	svc, store, notifier := newFixture()
	store.evidenceErr = errors.New("db timeout")
	id, verdict, err := svc.RecordFailure(context.Background(), uuid.New(), uuid.New(), 1)
	if err != nil || id == uuid.Nil || len(notifier.dispatched) != 1 {
		t.Fatalf("the incident must still be recorded and alerted: %v %v", id, err)
	}
	if c := store.created[0].Causes; len(c) != 1 || c[0].Level != "low" || !strings.Contains(c[0].Reason, "could not load") || !strings.Contains(verdict, "Target unreachable") {
		t.Fatalf("causes %+v, verdict %q", c, verdict)
	}
}

func TestStoreErrorsSuppressAlerts(t *testing.T) {
	svc, store, notifier := newFixture()
	store.upsertErr = errors.New("db down")
	if _, _, err := svc.RecordFailure(context.Background(), uuid.New(), uuid.New(), 4); err == nil {
		t.Fatal("expected the store error")
	}
	if len(notifier.dispatched) != 0 {
		t.Fatal("no alert may be sent for an incident that was not recorded")
	}
}

func TestRecoveryResolvesTarget(t *testing.T) {
	svc, store, _ := newFixture()
	target := uuid.New()
	if err := svc.RecordRecovery(context.Background(), target, uuid.New(), time.Now()); err != nil || len(store.resolved) != 1 || store.resolved[0] != target {
		t.Fatalf("resolved %v, err %v", store.resolved, err)
	}
	store.resolveErr = errors.New("connection reset")
	if err := svc.RecordRecovery(context.Background(), target, uuid.New(), time.Now()); err != store.resolveErr {
		t.Fatalf("a failed recovery must be reported: %v", err)
	}
}

func TestRepeatedRunDoesNotAlertTwice(t *testing.T) {
	svc, _, notifier := newFixture()
	target, run := uuid.New(), uuid.New()
	first, _, _ := svc.RecordFailure(context.Background(), target, run, 3)
	second, _, err := svc.RecordFailure(context.Background(), target, run, 3)
	if err != nil || second != first || len(notifier.dispatched) != 1 {
		t.Fatalf("a repeated run must not alert again: %v %v %v %d", first, second, err, len(notifier.dispatched))
	}
}

func TestAlertUsesTheCountTheStoreReturned(t *testing.T) {
	svc, store, notifier := newFixture()
	target, id := uuid.New(), uuid.New()
	store.open[[2]any{target, 3}], store.counts[id] = id, 6
	if _, _, err := svc.RecordFailure(context.Background(), target, uuid.New(), 3); err != nil {
		t.Fatal(err)
	}
	if want := (dispatch{id, target, 7}); len(notifier.dispatched) != 1 || notifier.dispatched[0] != want {
		t.Fatalf("dispatched %+v, want %+v", notifier.dispatched, want)
	}
}
