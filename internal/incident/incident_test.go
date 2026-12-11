package incident

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeStore struct {
	deploy   *Deployment
	open     map[[2]any]uuid.UUID // (target, layer) -> incident
	counts   map[uuid.UUID]int
	created  []Attribution
	touchErr error
	resolved []uuid.UUID
}

func (f *fakeStore) RecentDeployment(context.Context, uuid.UUID) (Deployment, error) {
	if f.deploy == nil {
		return Deployment{}, errors.New("no rows")
	}
	return *f.deploy, nil
}
func (f *fakeStore) TouchOpenIncident(_ context.Context, a Attribution) (int64, error) {
	if f.touchErr != nil {
		return 0, f.touchErr
	}
	id, ok := f.open[[2]any{a.TargetID, a.Layer}]
	if !ok {
		return 0, nil
	}
	f.counts[id]++
	return 1, nil
}
func (f *fakeStore) LatestOpenIncident(_ context.Context, target uuid.UUID, layer int) (uuid.UUID, error) {
	return f.open[[2]any{target, layer}], nil
}
func (f *fakeStore) CreateIncident(_ context.Context, a Attribution) (uuid.UUID, error) {
	id := uuid.New()
	f.open[[2]any{a.TargetID, a.Layer}] = id
	f.counts[id] = 1
	f.created = append(f.created, a)
	return id, nil
}
func (f *fakeStore) ResolveOpenIncidents(_ context.Context, target uuid.UUID, _ time.Time) {
	f.resolved = append(f.resolved, target)
}

type fakeNotifier struct{ dispatched []uuid.UUID }

func (n *fakeNotifier) Dispatch(_ context.Context, id uuid.UUID) {
	n.dispatched = append(n.dispatched, id)
}

func newFixture() (*Service, *fakeStore, *fakeNotifier) {
	store := &fakeStore{open: map[[2]any]uuid.UUID{}, counts: map[uuid.UUID]int{}}
	notifier := &fakeNotifier{}
	return NewService(store, notifier), store, notifier
}

func TestFailuresOpenThenGrowOneIncidentPerLayer(t *testing.T) {
	svc, store, notifier := newFixture()
	target := uuid.New()
	first, verdict, err := svc.RecordFailure(context.Background(), target, uuid.New(), 3)
	if err != nil || verdict != "contract failure; no deployment in the last 30 minutes" {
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
	deploy := Deployment{ID: uuid.New(), DeployedAt: now.Add(-7*time.Minute - 30*time.Second)}
	store.deploy = &deploy
	_, verdict, err := svc.RecordFailure(context.Background(), uuid.New(), uuid.New(), 2)
	want := "auth failure correlated with deployment " + deploy.ID.String() + " (7 minutes ago)"
	if err != nil || verdict != want {
		t.Fatalf("verdict %q, want %q (%v)", verdict, want, err)
	}
	if a := store.created[0]; a.Class != "auth" || *a.DeployID != deploy.ID || a.DeployDeltaMins != 7 {
		t.Fatalf("attribution %+v", a)
	}
}

func TestStoreErrorsSuppressAlerts(t *testing.T) {
	svc, store, notifier := newFixture()
	store.touchErr = errors.New("db down")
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
	svc.RecordRecovery(context.Background(), target, time.Now())
	if len(store.resolved) != 1 || store.resolved[0] != target {
		t.Fatalf("resolved %v", store.resolved)
	}
}
