package incident

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
)

// Attribution scoring. Every number here is documented, with worked
// examples, in docs/ATTRIBUTION.md; change both together.

const (
	// DeploymentLookback is how far back deployments are considered.
	DeploymentLookback = 24 * time.Hour
	// MaxDeployments is how many of the most recent deployments are scored.
	MaxDeployments = 5
	// SimultaneousWindow is how recent another target's latest run must be
	// to count towards "failing at the same time".
	SimultaneousWindow = 15 * time.Minute
)

// Cause kinds.
const (
	KindDeployment = "deployment"
	KindWidespread = "widespread"
	KindTarget     = "target"
)

// DeploymentEvidence is one recent deployment of the failing target.
type DeploymentEvidence struct {
	ID         uuid.UUID
	Version    string
	DeployedBy string
	DeployedAt time.Time
	// HealthyBefore reports whether the target's last finished run before the
	// deployment passed; nil when there was no run before it.
	HealthyBefore *bool
	// PassesSince counts passing runs between the deployment and the failure.
	PassesSince int
}

// Evidence is everything the scorer looks at. The store fills Deployments
// and the fleet counts; the service sets Layer and At.
type Evidence struct {
	Layer int
	At    time.Time
	// Deployments are the target's deployments in the lookback, newest first.
	Deployments []DeploymentEvidence
	// OthersFailing counts other targets whose latest run in the
	// simultaneous window failed; OthersActive counts other targets with any
	// finished run in that window.
	OthersFailing, OthersActive int
	// Unavailable is set when the history could not be loaded; only the
	// failed layer is then known.
	Unavailable bool
}

// Cause is one candidate explanation of a failure.
type Cause struct {
	Kind       string `json:"kind"`
	Title      string `json:"title"`
	Confidence int    `json:"confidence"` // 0-100
	Level      string `json:"level"`      // high, medium or low
	Reason     string `json:"reason"`
	// Set for deployment causes only.
	DeploymentID      *uuid.UUID `json:"deployment_id,omitempty"`
	DeploymentVersion string     `json:"deployment_version,omitempty"`
	MinutesBefore     *int       `json:"minutes_before,omitempty"`
}

// Level thresholds.
const (
	HighConfidence   = 70
	MediumConfidence = 40
)

func level(confidence int) string {
	switch {
	case confidence >= HighConfidence:
		return "high"
	case confidence >= MediumConfidence:
		return "medium"
	default:
		return "low"
	}
}

var layerNames = map[int]string{1: "connectivity (L1)", 2: "authentication (L2)", 3: "contract (L3)", 4: "data (L4)"}

// deployLayerFit is how often a failure at each layer is caused by a
// release of the target: releases change contracts and data far more often
// than they break the network path.
var deployLayerFit = map[int]float64{1: 0.6, 2: 0.8, 3: 1.0, 4: 0.9}

// widespreadLayerFit is how often a failure at each layer is caused by
// something shared (network, DNS, an identity provider, a common
// dependency).
var widespreadLayerFit = map[int]float64{1: 1.0, 2: 0.85, 3: 0.75, 4: 0.6}

// recency scores how close the deployment was to the failure.
func recency(minutes int) (float64, bool) {
	switch {
	case minutes < 0:
		return 0, false
	case minutes <= 15:
		return 1.0, true
	case minutes <= 30:
		return 0.85, true
	case minutes <= 60:
		return 0.65, true
	case minutes <= 180:
		return 0.4, true
	case minutes <= int(DeploymentLookback/time.Minute):
		return 0.15, true
	default:
		return 0, false
	}
}

// widespreadStrength is 0 when no other target is failing and grows with
// the number failing; most of the fleet failing adds a bonus.
func widespreadStrength(e Evidence) float64 {
	k := e.OthersFailing
	var s float64
	switch {
	case k <= 0:
		return 0
	case k == 1:
		s = 0.55
	case k == 2:
		s = 0.75
	default:
		s = 0.9
	}
	if e.OthersActive > 0 && 2*k >= e.OthersActive {
		s += 0.1
	}
	return math.Min(s, 1)
}

func pct(x float64) int { return int(math.Round(100 * math.Max(0, math.Min(1, x)))) }

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Score ranks the likely causes of a failure, most likely first. It is
// deterministic: the same evidence always gives the same causes. The list
// always holds at least the target-local cause.
func Score(e Evidence) []Cause {
	layer := layerNames[e.Layer]
	if layer == "" {
		layer = fmt.Sprintf("layer %d", e.Layer)
	}
	if e.Unavailable {
		c := targetCause(e.Layer, 25)
		c.Reason = fmt.Sprintf("Meridian could not load the deployment and fleet history for this failure, so this is based on the failed %s check only.", layer)
		return []Cause{c}
	}
	var causes []Cause
	spread := widespreadStrength(e)
	if spread > 0 {
		confidence := pct(spread * widespreadLayerFit[e.Layer])
		verb := map[bool]string{true: "is", false: "are"}[e.OthersFailing == 1]
		causes = append(causes, Cause{
			Kind: KindWidespread, Title: "Shared outage affecting several targets", Confidence: confidence, Level: level(confidence),
			Reason: fmt.Sprintf("%d of the %s checked in the last %d minutes %s failing at the same time, which points to a shared cause such as the network, DNS, an identity provider or a common dependency, rather than to this target alone.",
				e.OthersFailing, plural(max(e.OthersActive, e.OthersFailing), "other target", "other targets"), int(SimultaneousWindow/time.Minute), verb),
		})
	}
	deployments := e.Deployments
	if len(deployments) > MaxDeployments {
		deployments = deployments[:MaxDeployments]
	}
	for _, d := range deployments {
		minutes := int(e.At.Sub(d.DeployedAt) / time.Minute)
		r, ok := recency(minutes)
		if !ok {
			continue
		}
		health, healthText := 0.7, "There was no earlier run to show whether the target was healthy before it."
		if d.HealthyBefore != nil && *d.HealthyBefore {
			health, healthText = 1.0, "The target was passing before it."
		} else if d.HealthyBefore != nil {
			health, healthText = 0.3, "The target was already failing before it, so the problem probably started earlier."
		}
		survival, survivalText := 1.0, "It has not passed a check since."
		switch {
		case d.PassesSince >= 3:
			survival, survivalText = 0.25, fmt.Sprintf("It passed %s after the deployment, so the deployment did not break it straight away.", plural(d.PassesSince, "check", "checks"))
		case d.PassesSince >= 1:
			survival, survivalText = 0.5, fmt.Sprintf("It passed %s after the deployment.", plural(d.PassesSince, "check", "checks"))
		}
		isolation, isolationText := 1.0-0.6*spread, ""
		if spread > 0 {
			isolationText = " Other targets failing at the same time make this deployment a less likely cause."
		}
		confidence := pct(r * deployLayerFit[e.Layer] * health * survival * isolation)
		version := d.Version
		if version == "" {
			version = "(no version)"
		}
		by := ""
		if d.DeployedBy != "" {
			by = " by " + d.DeployedBy
		}
		id, mins := d.ID, minutes
		causes = append(causes, Cause{
			Kind: KindDeployment, Title: "Deployment " + version, Confidence: confidence, Level: level(confidence),
			Reason: fmt.Sprintf("Deployment %s%s went out %s before this %s failure. %s %s%s",
				version, by, ago(minutes), layer, healthText, survivalText, isolationText),
			DeploymentID: &id, DeploymentVersion: d.Version, MinutesBefore: &mins,
		})
	}
	strongest := 0
	for _, c := range causes {
		strongest = max(strongest, c.Confidence)
	}
	local := targetCause(e.Layer, pct(0.5*(1-0.7*float64(strongest)/100)))
	switch {
	case len(causes) == 0:
		local.Reason = fmt.Sprintf("No deployment of this target in the last %d hours and no other target failing at the same time, so the cause is most likely in this target or its own dependencies. %s",
			int(DeploymentLookback/time.Hour), local.Reason)
	default:
		local.Reason = "Possible, but the causes ranked above are better supported by the evidence. " + local.Reason
	}
	causes = append(causes, local)
	order := map[string]int{KindDeployment: 0, KindWidespread: 1, KindTarget: 2}
	sort.SliceStable(causes, func(i, j int) bool {
		if causes[i].Confidence != causes[j].Confidence {
			return causes[i].Confidence > causes[j].Confidence
		}
		return order[causes[i].Kind] < order[causes[j].Kind]
	})
	return causes
}

// targetCause is the fallback: the failure comes from the target itself.
func targetCause(layer, confidence int) Cause {
	titles := map[int][2]string{
		1: {"Target unreachable", "The probe could not open a connection: the host may be down, or a firewall or DNS change may block it."},
		2: {"Credentials rejected", "The API refused the configured credentials: the token may have expired, been revoked or been rotated."},
		3: {"Response contract broken", "The API returned an unexpected status or response shape."},
		4: {"Data assertions failed", "The response no longer satisfies the configured data rules."},
	}
	t, ok := titles[layer]
	if !ok {
		t = [2]string{"Failure in the target", "The target failed a check."}
	}
	return Cause{Kind: KindTarget, Title: t[0], Confidence: confidence, Level: level(confidence), Reason: t[1]}
}

// ago renders a gap in minutes for a reason sentence.
func ago(minutes int) string {
	if minutes < 1 {
		return "less than a minute"
	}
	return plural(minutes, "minute", "minutes")
}

// Summary is the one-line verdict for a failed run: the most likely cause.
func Summary(layer int, causes []Cause) string {
	name := Classes[layer]
	if name == "" {
		name = "probe"
	}
	if len(causes) == 0 {
		return name + " failure"
	}
	top := causes[0]
	return fmt.Sprintf("%s failure. Most likely cause: %s (%s confidence, %d%%). %s", name, top.Title, top.Level, top.Confidence, top.Reason)
}
