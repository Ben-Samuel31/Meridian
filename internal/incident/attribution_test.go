package incident

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

var at = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func boolp(b bool) *bool { return &b }

func deployment(version string, ago time.Duration, healthyBefore *bool, passesSince int) DeploymentEvidence {
	return DeploymentEvidence{ID: uuid.New(), Version: version, DeployedBy: "ci", DeployedAt: at.Add(-ago), HealthyBefore: healthyBefore, PassesSince: passesSince}
}

// summary renders causes as "kind:confidence:level" for compact assertions.
func summary(causes []Cause) string {
	var parts []string
	for _, c := range causes {
		parts = append(parts, c.Kind+":"+strconv.Itoa(c.Confidence)+":"+c.Level)
	}
	return strings.Join(parts, " ")
}

func TestScoreScenarios(t *testing.T) {
	for _, tc := range []struct {
		name string
		e    Evidence
		want string
		// reason fragments expected in the top cause
		top []string
	}{
		{
			name: "deployment then failure",
			e:    Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{deployment("v2.4.0", 6*time.Minute, boolp(true), 0)}, OthersActive: 3},
			want: "deployment:100:high target:15:low",
			top:  []string{"Deployment v2.4.0 by ci went out 6 minutes before this contract (L3) failure", "was passing before it", "has not passed a check since"},
		},
		{
			name: "failure with no deployment",
			e:    Evidence{Layer: 4, At: at, OthersActive: 3},
			want: "target:50:medium",
			top:  []string{"No deployment of this target in the last 24 hours", "no other target failing", "no longer satisfies the configured data rules"},
		},
		{
			name: "many targets failing at once",
			e:    Evidence{Layer: 1, At: at, OthersFailing: 4, OthersActive: 5},
			want: "widespread:100:high target:15:low",
			top:  []string{"4 of the 5 other targets checked in the last 15 minutes are failing at the same time", "shared cause"},
		},
		{
			name: "deployment during a shared outage",
			e:    Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{deployment("v9", 10*time.Minute, boolp(true), 0)}, OthersFailing: 3, OthersActive: 4},
			want: "widespread:75:high deployment:40:medium target:24:low",
		},
		{
			name: "one other target failing is a weak signal",
			e:    Evidence{Layer: 3, At: at, OthersFailing: 1, OthersActive: 10},
			want: "widespread:41:medium target:36:low",
			top:  []string{"1 of the 10 other targets checked in the last 15 minutes is failing at the same time"},
		},
		{
			name: "target was already failing before the deployment",
			e:    Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{deployment("v3", 5*time.Minute, boolp(false), 0)}},
			want: "target:40:medium deployment:30:low",
		},
		{
			name: "target kept passing after the deployment",
			e:    Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{deployment("v4", 20*time.Minute, boolp(true), 3)}},
			want: "target:43:medium deployment:21:low",
		},
		{
			name: "one pass since the deployment halves it",
			e:    Evidence{Layer: 4, At: at, Deployments: []DeploymentEvidence{deployment("v4", 45*time.Minute, boolp(true), 1)}},
			want: "target:40:medium deployment:29:low",
		},
		{
			name: "no run before the deployment",
			e:    Evidence{Layer: 2, At: at, Deployments: []DeploymentEvidence{deployment("v1", 3*time.Minute, nil, 0)}},
			want: "deployment:56:medium target:30:low",
			top:  []string{"no earlier run"},
		},
		{
			name: "network failures fit deployments less",
			e:    Evidence{Layer: 1, At: at, Deployments: []DeploymentEvidence{deployment("v5", 2*time.Minute, boolp(true), 0)}},
			want: "deployment:60:medium target:29:low",
		},
		{
			name: "two deployments: the recent one ranks first",
			e: Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{
				deployment("v2", 12*time.Minute, boolp(true), 0),
				deployment("v1", 2*time.Hour, boolp(true), 4),
			}},
			want: "deployment:100:high target:15:low deployment:10:low",
		},
		{
			name: "deployments outside the lookback or in the future are ignored",
			e: Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{
				deployment("future", -5*time.Minute, boolp(true), 0),
				deployment("old", 25*time.Hour, boolp(true), 0),
			}},
			want: "target:50:medium",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			causes := Score(tc.e)
			if got := summary(causes); got != tc.want {
				t.Fatalf("causes %s, want %s\n%+v", got, tc.want, causes)
			}
			for _, fragment := range tc.top {
				if !strings.Contains(causes[0].Reason, fragment) {
					t.Errorf("top reason %q lacks %q", causes[0].Reason, fragment)
				}
			}
		})
	}
}

func TestReasonWording(t *testing.T) {
	c := Score(Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{deployment("v1", 20*time.Second, boolp(true), 0)}})[0]
	if !strings.Contains(c.Reason, "went out less than a minute before") {
		t.Fatalf("a deployment under a minute old: %q", c.Reason)
	}
	c = Score(Evidence{Layer: 3, At: at, Deployments: []DeploymentEvidence{deployment("v1", 61*time.Second, boolp(true), 0)}})[0]
	if !strings.Contains(c.Reason, "went out 1 minute before") {
		t.Fatalf("singular minute: %q", c.Reason)
	}
	w := Score(Evidence{Layer: 1, At: at, OthersFailing: 1, OthersActive: 1})[0]
	if !strings.HasPrefix(w.Reason, "1 of the 1 other target checked in the last 15 minutes is failing") {
		t.Fatalf("singular target: %q", w.Reason)
	}
}

func TestDeploymentCauseIdentifiesTheDeployment(t *testing.T) {
	d := deployment("v2", 8*time.Minute, boolp(true), 0)
	c := Score(Evidence{Layer: 3, At: at.Add(30 * time.Second), Deployments: []DeploymentEvidence{d}})[0]
	if c.Kind != KindDeployment || *c.DeploymentID != d.ID || c.DeploymentVersion != "v2" || *c.MinutesBefore != 8 || c.Title != "Deployment v2" {
		t.Fatalf("deployment cause %+v", c)
	}
}

func TestOnlyTheMostRecentDeploymentsAreScored(t *testing.T) {
	var ds []DeploymentEvidence
	for i := range 8 {
		ds = append(ds, deployment("v"+strconv.Itoa(8-i), time.Duration(i+1)*10*time.Minute, boolp(true), 0))
	}
	deployments := 0
	for _, c := range Score(Evidence{Layer: 3, At: at, Deployments: ds}) {
		if c.Kind == KindDeployment {
			deployments++
		}
	}
	if deployments != MaxDeployments {
		t.Fatalf("scored %d deployments, want %d", deployments, MaxDeployments)
	}
}

func TestUnavailableHistoryUsesTheLayerOnly(t *testing.T) {
	causes := Score(Evidence{Layer: 2, At: at, Unavailable: true, OthersFailing: 9, Deployments: []DeploymentEvidence{deployment("v1", time.Minute, boolp(true), 0)}})
	if summary(causes) != "target:25:low" || causes[0].Title != "Credentials rejected" {
		t.Fatalf("causes %+v", causes)
	}
}

func TestScoreIsDeterministicAndBounded(t *testing.T) {
	healths := []*bool{nil, boolp(true), boolp(false)}
	for layer := 1; layer <= 4; layer++ {
		for _, ago := range []time.Duration{0, time.Minute, 16 * time.Minute, 31 * time.Minute, 61 * time.Minute, 4 * time.Hour, 23 * time.Hour} {
			for _, h := range healths {
				for _, passes := range []int{0, 1, 5} {
					for _, failing := range []int{0, 1, 2, 7} {
						e := Evidence{Layer: layer, At: at, Deployments: []DeploymentEvidence{deployment("v", ago, h, passes)}, OthersFailing: failing, OthersActive: 8}
						first, second := Score(e), Score(e)
						if !reflect.DeepEqual(first, second) {
							t.Fatalf("not deterministic for %+v", e)
						}
						for i, c := range first {
							if c.Confidence < 0 || c.Confidence > 100 || c.Level != level(c.Confidence) || c.Reason == "" || c.Title == "" {
								t.Fatalf("bad cause %+v", c)
							}
							if i > 0 && c.Confidence > first[i-1].Confidence {
								t.Fatalf("causes not ranked: %s", summary(first))
							}
						}
						if !containsKind(first, KindTarget) {
							t.Fatalf("the target-local cause is always listed: %s", summary(first))
						}
					}
				}
			}
		}
	}
}

func containsKind(causes []Cause, kind string) bool {
	for _, c := range causes {
		if c.Kind == kind {
			return true
		}
	}
	return false
}

func TestSummary(t *testing.T) {
	if got := Summary(3, nil); got != "contract failure" {
		t.Fatalf("empty: %q", got)
	}
	got := Summary(1, Score(Evidence{Layer: 1, At: at}))
	if !strings.HasPrefix(got, "network failure. Most likely cause: Target unreachable (medium confidence, 50%).") {
		t.Fatalf("summary %q", got)
	}
}
