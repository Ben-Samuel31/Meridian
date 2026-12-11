// Package scheduler runs recurring probes: one ticker per target, never more
// than one run of a target at a time, and each run bounded to 30 seconds.
package scheduler

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
)

// RunFunc probes one target. The scheduler ignores its outcome; the run
// itself records results, incidents and alerts.
type RunFunc func(ctx context.Context, targetID uuid.UUID)

// Schedule is one target's recurring interval.
type Schedule struct {
	TargetID uuid.UUID
	Interval time.Duration
}

// Source lists the schedules to start with: targets with an interval that are
// not assigned to a private agent.
type Source interface {
	ScheduledTargets(ctx context.Context) ([]Schedule, error)
}

// RunTimeout bounds every scheduled run.
const RunTimeout = 30 * time.Second

type job struct {
	cancel       context.CancelFunc
	activeCancel context.CancelFunc
	mu           sync.Mutex
	running      bool
}

// Scheduler owns the recurring probe goroutines.
type Scheduler struct {
	run    RunFunc
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	jobs   map[uuid.UUID]*job
}

// New returns a scheduler whose jobs stop when parent is cancelled.
func New(parent context.Context, run RunFunc) *Scheduler {
	ctx, cancel := context.WithCancel(parent)
	return &Scheduler{run: run, ctx: ctx, cancel: cancel, jobs: map[uuid.UUID]*job{}}
}

// Start schedules every target the source lists.
func (s *Scheduler) Start(source Source) error {
	schedules, err := source.ScheduledTargets(s.ctx)
	if err != nil {
		return err
	}
	for _, sc := range schedules {
		s.Upsert(sc.TargetID, sc.Interval)
	}
	return nil
}

// Upsert replaces a target's schedule. An interval of zero or less removes it
// (a run already in progress finishes).
func (s *Scheduler) Upsert(targetID uuid.UUID, interval time.Duration) {
	s.mu.Lock()
	if existing := s.jobs[targetID]; existing != nil {
		existing.cancel()
		delete(s.jobs, targetID)
	}
	if interval <= 0 {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	j := &job{cancel: cancel}
	s.jobs[targetID] = j
	s.mu.Unlock()
	go s.loop(ctx, targetID, interval, j)
}

func (s *Scheduler) loop(ctx context.Context, targetID uuid.UUID, interval time.Duration, j *job) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runOnce(ctx, targetID, j)
		}
	}
}

// runOnce skips the tick if the previous run of the target is still going.
func (s *Scheduler) runOnce(parent context.Context, targetID uuid.UUID, j *job) {
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		return
	}
	j.running = true
	ctx, cancel := context.WithTimeout(parent, RunTimeout)
	j.activeCancel = cancel
	j.mu.Unlock()
	defer func() {
		cancel()
		j.mu.Lock()
		j.running = false
		j.activeCancel = nil
		j.mu.Unlock()
	}()
	s.run(ctx, targetID)
}

// Pause removes a target's schedule and cancels a run in progress.
func (s *Scheduler) Pause(targetID uuid.UUID) {
	s.mu.Lock()
	j := s.jobs[targetID]
	if j != nil {
		j.cancel()
		delete(s.jobs, targetID)
	}
	s.mu.Unlock()
	if j != nil {
		j.mu.Lock()
		if j.activeCancel != nil {
			j.activeCancel()
		}
		j.mu.Unlock()
	}
}

// Stop cancels every schedule.
func (s *Scheduler) Stop() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		j.cancel()
	}
	s.jobs = map[uuid.UUID]*job{}
}

// Stats returns the number of scheduled targets and of runs in progress.
func (s *Scheduler) Stats() (scheduled, running int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		j.mu.Lock()
		if j.running {
			running++
		}
		j.mu.Unlock()
	}
	return len(s.jobs), running
}
