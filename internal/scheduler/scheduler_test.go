package scheduler

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

type staticSource struct {
	schedules []Schedule
	err       error
}

func (s staticSource) ScheduledTargets(context.Context) ([]Schedule, error) {
	return s.schedules, s.err
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStartSchedulesAndRuns(t *testing.T) {
	var runs atomic.Int32
	target := uuid.New()
	s := New(context.Background(), func(_ context.Context, id uuid.UUID) {
		if id == target {
			runs.Add(1)
		}
	})
	defer s.Stop()
	if err := s.Start(staticSource{schedules: []Schedule{{TargetID: target, Interval: 10 * time.Millisecond}}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return runs.Load() >= 2 })
	if scheduled, _ := s.Stats(); scheduled != 1 {
		t.Fatalf("scheduled = %d", scheduled)
	}
	if err := New(context.Background(), nil).Start(staticSource{err: errors.New("db down")}); err == nil {
		t.Fatal("source errors must be returned")
	}
}

func TestRunsOfOneTargetNeverOverlap(t *testing.T) {
	var active, maxActive, runs atomic.Int32
	release := make(chan struct{})
	s := New(context.Background(), func(ctx context.Context, _ uuid.UUID) {
		n := active.Add(1)
		if n > maxActive.Load() {
			maxActive.Store(n)
		}
		runs.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		active.Add(-1)
	})
	defer s.Stop()
	target := uuid.New()
	s.Upsert(target, 5*time.Millisecond)
	waitFor(t, func() bool { _, running := s.Stats(); return running == 1 })
	time.Sleep(30 * time.Millisecond) // several ticks pass while the run is blocked
	if runs.Load() != 1 || maxActive.Load() != 1 {
		t.Fatalf("runs=%d maxActive=%d, want one non-overlapping run", runs.Load(), maxActive.Load())
	}
	close(release)
}

func TestPauseCancelsTheActiveRun(t *testing.T) {
	cancelled := make(chan struct{})
	var once sync.Once
	s := New(context.Background(), func(ctx context.Context, _ uuid.UUID) {
		<-ctx.Done()
		// The loop may tick once more with an already-cancelled context.
		once.Do(func() { close(cancelled) })
	})
	defer s.Stop()
	target := uuid.New()
	s.Upsert(target, 5*time.Millisecond)
	waitFor(t, func() bool { _, running := s.Stats(); return running == 1 })
	s.Pause(target)
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("pause must cancel the run in progress")
	}
	if scheduled, _ := s.Stats(); scheduled != 0 {
		t.Fatalf("scheduled = %d after pause", scheduled)
	}
}

func TestUpsertZeroRemovesAndStopClears(t *testing.T) {
	s := New(context.Background(), func(context.Context, uuid.UUID) {})
	a, b := uuid.New(), uuid.New()
	s.Upsert(a, time.Hour)
	s.Upsert(b, time.Hour)
	s.Upsert(a, time.Hour) // replacing keeps one job per target
	if scheduled, _ := s.Stats(); scheduled != 2 {
		t.Fatalf("scheduled = %d", scheduled)
	}
	s.Upsert(a, 0)
	if scheduled, _ := s.Stats(); scheduled != 1 {
		t.Fatalf("scheduled = %d after removing one", scheduled)
	}
	s.Stop()
	if scheduled, _ := s.Stats(); scheduled != 0 {
		t.Fatalf("scheduled = %d after stop", scheduled)
	}
}
