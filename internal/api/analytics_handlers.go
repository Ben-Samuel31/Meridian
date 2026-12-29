package api

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func (s *Server) analytics(c *gin.Context) {
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24"))
	if hours != 24 && hours != 168 && hours != 720 {
		c.JSON(400, gin.H{"error": "hours must be 24, 168, or 720"})
		return
	}
	stats, err := s.db.WindowStats(c, hours)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, st := range stats {
		out = append(out, gin.H{"target_id": st.ID, "target_name": st.Name, "runs": st.Runs, "passed": st.Passed, "failed": st.Failed, "uptime_percent": st.UptimePercent, "average_latency_ms": st.AverageLatencyMS})
	}
	c.JSON(200, gin.H{"hours": hours, "targets": out})
}

// sloState computes the error budget for a target given its run counts in the
// SLO window. allowed is the number of failed runs the objective tolerates;
// remaining goes negative once the budget is spent.
func sloState(total, passed int, target float64) (allowed, remaining float64, state string) {
	failed := total - passed
	allowed = float64(total) * (100 - target) / 100
	remaining = allowed - float64(failed)
	switch {
	case total == 0:
		state = "no_data"
	case remaining < 0:
		state = "breached"
	case allowed > 0 && remaining/allowed < 0.2:
		state = "at_risk"
	default:
		state = "on_track"
	}
	return allowed, remaining, state
}

const overviewBucketCount = 24

type overviewBucket struct {
	At     time.Time `json:"at"`
	Passed int       `json:"passed"`
	Failed int       `json:"failed"`
}

// fillBuckets expands sparse counts keyed by "hours ago" (0 = the most recent
// hour) into exactly overviewBucketCount rolling one-hour buckets, oldest first.
func fillBuckets(counts map[int][2]int, now time.Time) []overviewBucket {
	out := make([]overviewBucket, overviewBucketCount)
	for i := range out {
		ago := overviewBucketCount - 1 - i
		c := counts[ago]
		out[i] = overviewBucket{At: now.Add(-time.Duration(ago+1) * time.Hour), Passed: c[0], Failed: c[1]}
	}
	return out
}

// overview returns a fleet-wide 24h health snapshot for the dashboard landing page.
func (s *Server) overview(c *gin.Context) {
	const hours = overviewBucketCount
	now := time.Now().UTC()
	stats, err := s.db.WindowStats(c, hours)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	meta := s.db.TargetSummaries(c)
	latestByTarget := s.db.LatestRuns(c)
	buckets := s.db.HourlyCounts(c, now, hours)
	slos := map[uuid.UUID]gin.H{}
	for _, w := range s.db.SLOWindows(c) {
		_, _, state := sloState(w.Total, w.Passed, w.TargetUptimePercent)
		slos[w.TargetID] = gin.H{"target_uptime_percent": w.TargetUptimePercent, "window_hours": w.WindowHours, "state": state}
	}

	var passing, failing, unmonitored, noData, runs, failedRuns, sloBreached, sloAtRisk int
	var latencyWeighted float64
	out := []gin.H{}
	for _, st := range stats {
		l, seen := latestByTarget[st.ID]
		status := "unknown"
		var lastChecked *time.Time
		if seen {
			status = l.Status
			at := l.At
			lastChecked = &at
		}
		m := meta[st.ID]
		switch {
		case m.UnmonitoredSince != nil: // its last status may no longer be true
			unmonitored++
		case status == "pass":
			passing++
		case status == "fail":
			failing++
		default:
			noData++
		}
		runs += st.Runs
		failedRuns += st.Failed
		latencyWeighted += float64(st.AverageLatencyMS) * float64(st.Runs)
		var slo any
		if v, ok := slos[st.ID]; ok {
			slo = v
			switch v["state"] {
			case "breached":
				sloBreached++
			case "at_risk":
				sloAtRisk++
			}
		}
		out = append(out, gin.H{"id": st.ID, "name": st.Name, "type": m.Type, "base_url": m.BaseURL, "latest_status": status, "last_checked_at": lastChecked, "unmonitored_since": m.UnmonitoredSince, "runs": st.Runs, "uptime_percent": st.UptimePercent, "average_latency_ms": st.AverageLatencyMS, "slo": slo, "buckets": fillBuckets(buckets[st.ID], now)})
	}
	uptime, avgLatency := float64(0), 0
	if runs > 0 {
		uptime = float64(runs-failedRuns) * 100 / float64(runs)
		avgLatency = int(latencyWeighted / float64(runs))
	}
	c.JSON(200, gin.H{"generated_at": now, "window_hours": hours, "totals": gin.H{"targets": len(stats), "passing": passing, "failing": failing, "unmonitored": unmonitored, "no_data": noData, "runs": runs, "failed_runs": failedRuns, "uptime_percent": uptime, "average_latency_ms": avgLatency, "slo_breached": sloBreached, "slo_at_risk": sloAtRisk}, "targets": out})
}

func (s *Server) analyticsTrends(c *gin.Context) {
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24"))
	if hours != 24 && hours != 168 && hours != 720 {
		c.JSON(400, gin.H{"error": "hours must be 24, 168, or 720"})
		return
	}
	bucket := "hour"
	if hours >= 168 {
		bucket = "day"
	}
	targetID := c.Query("target_id")
	if targetID != "" {
		if _, err := uuid.Parse(targetID); err != nil {
			c.JSON(400, gin.H{"error": "target_id must be a UUID"})
			return
		}
	}
	points, err := s.db.Trends(c, bucket, hours, targetID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	out := []gin.H{}
	for _, p := range points {
		out = append(out, gin.H{"at": p.At, "uptime_percent": float64(p.Passed) * 100 / float64(p.Total), "average_latency_ms": int(p.AverageLatencyMS), "failed": p.Failed})
	}
	c.JSON(200, gin.H{"hours": hours, "target_id": targetID, "points": out})
}

func (s *Server) analyticsLayers(c *gin.Context) {
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "24"))
	if hours != 24 && hours != 168 && hours != 720 {
		c.JSON(400, gin.H{"error": "hours must be 24, 168, or 720"})
		return
	}
	targetID := c.Query("target_id")
	if targetID != "" {
		if _, err := uuid.Parse(targetID); err != nil {
			c.JSON(400, gin.H{"error": "target_id must be a UUID"})
			return
		}
	}
	counts, err := s.db.LayerFailures(c, hours, targetID)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	names := map[int]string{1: "L1 Connectivity", 2: "L2 Authentication", 3: "L3 Contract", 4: "L4 Data"}
	out := []gin.H{}
	for layer := 1; layer <= 4; layer++ {
		out = append(out, gin.H{"layer": layer, "name": names[layer], "failures": counts[layer]})
	}
	c.JSON(200, gin.H{"hours": hours, "target_id": targetID, "layers": out})
}

func (s *Server) getSLO(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	target, window, err := s.db.SLO(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "SLO not configured"})
		return
	}
	total, passed := s.db.RunCounts(c, id, window)
	failed := total - passed
	actual := float64(0)
	if total > 0 {
		actual = float64(passed) * 100 / float64(total)
	}
	allowed, remaining, state := sloState(total, passed, target)
	c.JSON(200, gin.H{"target_id": id, "target_uptime_percent": target, "window_hours": window, "actual_uptime_percent": actual, "runs": total, "failed_runs": failed, "error_budget_allowed": allowed, "error_budget_remaining": remaining, "state": state})
}

func (s *Server) putSLO(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	var in struct {
		TargetUptimePercent float64 `json:"target_uptime_percent"`
		WindowHours         int     `json:"window_hours"`
	}
	if c.ShouldBindJSON(&in) != nil || in.TargetUptimePercent <= 0 || in.TargetUptimePercent >= 100 || (in.WindowHours != 24 && in.WindowHours != 168 && in.WindowHours != 720) {
		c.JSON(400, gin.H{"error": "target_uptime_percent must be between 0 and 100; window_hours must be 24, 168, or 720"})
		return
	}
	if _, err := s.target(c, id); err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	err := s.db.UpsertSLO(c, id, in.TargetUptimePercent, in.WindowHours)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"target_id": id, "target_uptime_percent": in.TargetUptimePercent, "window_hours": in.WindowHours})
}
