package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/alert"
	"github.com/meridian-observability/meridian/internal/probe"
)

// at runs the check as if d had passed since now.
func (s *Store) at(d time.Duration) []alert.MonitoringChange {
	return must(s.MonitoringChanges(context.Background(), time.Now().Add(d), time.Time{}))
}

func watchedTarget(t *testing.T, s *Store, agent uuid.UUID, name string, interval int) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id := scenarioTarget(t, s, name)
	_, _, err := s.SetSchedule(ctx, id, interval)
	check(t, err)
	must(s.AssignAgent(ctx, id, &agent))
	must(s.CreateAlertRule(ctx, id, name+" rule", 3, "enc:v1:x", "", true))
	return id
}

func TestMonitoringStopsAndResumes(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := must(s.CreateAgent(ctx, "Office", "h"))
	id := watchedTarget(t, s, agent, "Checkout", 60)
	must(s.CreateAlertRule(ctx, id, "off", 1, "enc:v1:y", "", false))
	insertScenario(t, s, scenarioRun(id, probe.StatusPass, time.Now()), true)

	if got := s.at(4 * time.Minute); len(got) != 0 {
		t.Fatalf("five minutes is the minimum: %+v", got)
	}
	// Neither an agent that cannot run the check nor a probe by the server counts.
	insertScenario(t, s, scenarioRun(id, probe.StatusError, time.Now()), true)
	must(s.StartRun(ctx, id, "manual", time.Now()))
	got := s.at(6 * time.Minute)
	if len(got) != 1 || !got[0].Stopped || got[0].Connected || got[0].Target != "Checkout" || got[0].Agent != "Office" || got[0].AgentID != agent || got[0].Rule.Name != "Checkout rule" || got[0].Rule.Webhook != "enc:v1:x" {
		t.Fatalf("stopped: %+v", got)
	}
	target := must(s.Target(ctx, id))
	if target.UnmonitoredSince == nil || time.Since(*target.UnmonitoredSince) > time.Minute {
		t.Fatalf("since the last result: %+v", target)
	}
	if summary := s.TargetSummaries(ctx)[id]; summary.UnmonitoredSince == nil {
		t.Fatalf("summary: %+v", summary)
	}

	// A restart runs the migrations again and must not repeat the alert.
	check(t, s.Migrate(ctx))
	if got := s.at(time.Hour); len(got) != 0 {
		t.Fatalf("alerted twice: %+v", got)
	}

	insertScenario(t, s, scenarioRun(id, probe.StatusFail, time.Now()), true)
	if got := s.at(0); len(got) != 1 || got[0].Stopped || got[0].Target != "Checkout" {
		t.Fatalf("a failing check is monitored too: %+v", got)
	}
	if target := must(s.Target(ctx, id)); target.UnmonitoredSince != nil {
		t.Fatalf("resumed: %+v", target)
	}
}

func TestMonitoringWaitsForThreeIntervalsAndTheServer(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := must(s.CreateAgent(ctx, "Office", "h"))
	watchedTarget(t, s, agent, "Hourly", 3600)
	if got := s.at(179 * time.Minute); len(got) != 0 {
		t.Fatalf("too early: %+v", got)
	}
	// Meridian itself was down until two minutes ago, so nothing could arrive.
	now := time.Now().Add(4 * time.Hour)
	if got := must(s.MonitoringChanges(ctx, now, now.Add(-2*time.Minute))); len(got) != 0 {
		t.Fatalf("blamed for the server's own downtime: %+v", got)
	}
	if got := s.at(181 * time.Minute); len(got) != 1 {
		t.Fatalf("a target that never had a result: %+v", got)
	}
}

func TestMonitoringFollowsAssignments(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := must(s.CreateAgent(ctx, "Office", "h"))
	id := watchedTarget(t, s, agent, "Checkout", 60)

	// Pausing or unassigning is deliberate: nothing stops and nothing resumes.
	must(s.PauseTarget(ctx, id))
	if got := s.at(time.Hour); len(got) != 0 {
		t.Fatalf("paused: %+v", got)
	}
	for _, off := range []func(){
		func() { must(s.PauseTarget(ctx, id)) },
		func() { _, _, err := s.SetSchedule(ctx, id, 0); check(t, err) },
		func() { must(s.AssignAgent(ctx, id, nil)) },
	} {
		_, _, err := s.SetSchedule(ctx, id, 60)
		check(t, err)
		must(s.AssignAgent(ctx, id, &agent))
		if got := s.at(time.Hour); len(got) != 1 {
			t.Fatalf("stopped: %+v", got)
		}
		off()
		if target := must(s.Target(ctx, id)); target.UnmonitoredSince != nil {
			t.Fatalf("switched off: %+v", target)
		}
		if got := s.at(time.Hour); len(got) != 0 {
			t.Fatalf("switched off: %+v", got)
		}
	}

	// A new agent has not proved anything until its first result.
	_, _, err := s.SetSchedule(ctx, id, 60)
	check(t, err)
	must(s.AssignAgent(ctx, id, &agent))
	s.at(time.Hour)
	other := must(s.CreateAgent(ctx, "Cloud", "h2"))
	must(s.AssignAgent(ctx, id, &other))
	if got := s.at(0); len(got) != 0 {
		t.Fatalf("resumed without a result: %+v", got)
	}
	must(s.InsertCompletedRun(ctx, id, "agent:"+other.String(), time.Now(), time.Now(), "pass"))
	if got := s.at(0); len(got) != 1 || got[0].Stopped || got[0].Agent != "Cloud" {
		t.Fatalf("resumed: %+v", got)
	}

	// A revoked agent leaves its targets unmonitored. Until then it is connected.
	s.TouchAgent(ctx, other)
	if got := s.at(time.Hour); len(got) != 1 || got[0].Connected {
		t.Fatalf("last seen an hour ago: %+v", got)
	}
	must(s.InsertCompletedRun(ctx, id, "agent:"+other.String(), time.Now(), time.Now(), "pass"))
	s.at(0)
	_, err = s.pg.Exec(ctx, `UPDATE targets SET watched_from=now()-interval '1 hour', last_result_at=now()-interval '1 hour'`)
	check(t, err)
	if got := s.at(0); len(got) != 1 || !got[0].Connected {
		t.Fatalf("connected but silent: %+v", got)
	}
	_, err = s.pg.Exec(ctx, `UPDATE targets SET unmonitored_since=NULL`)
	check(t, err)
	must(s.RevokeAgent(ctx, other))
	if got := s.at(0); len(got) != 1 || got[0].Connected {
		t.Fatalf("revoked: %+v", got)
	}
}
