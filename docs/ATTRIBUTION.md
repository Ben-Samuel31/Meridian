# Attribution Engine v1

When a probe fails, Meridian opens (or updates) an incident and ranks the
**likely causes** of the failure. Each cause has a confidence from 0 to 100,
a level (high, medium or low) and a plain-language reason built only from
recorded facts. The ranked list is stored on the incident, returned by
`GET /incidents` as `causes`, and shown in the dashboard's incident view.

The engine is deterministic and explainable: fixed rules and weights, no
machine learning. The same evidence always gives the same answer. The code is
`internal/incident/attribution.go`, and its tests are
`internal/incident/attribution_test.go`. Every number below is pinned by a test.

It replaces the earlier rule, "a deployment of this target in the last 30
minutes caused the failure".

## Inputs

For a failure of one target at one layer, at time `at`:

| Input | Where it comes from |
|---|---|
| Failed layer | The first failing layer of the run: L1 connectivity, L2 authentication, L3 contract, L4 data. |
| Recent deployments | Up to the 5 most recent deployments of the target in the 24 hours before `at`, from the signed deployment webhook. Deployments dated after `at` are ignored. |
| Healthy before | For each deployment, whether the target's last finished run *before* the deployment passed. This is unknown when there was no such run. |
| Passed since | For each deployment, how many runs passed between the deployment and `at`. |
| Other targets failing | Other targets whose latest finished run in the 15 minutes before `at` failed. Targets with no run in that window are not counted. |
| Other targets active | Other targets with any finished run in that window. |

One store query, `AttributionEvidence`, loads all of this. If it fails, the
incident is still recorded and alerted, with a single low-confidence cause
based on the failed layer alone.

### Failed layer of a CentralWatch scenario

A CentralWatch agent reports steps, not layers. The first failed step decides,
and within it the first matching row wins (`ScenarioLayers` in
`internal/probe/scenario.go`):

| Layer | When |
|---|---|
| L1 | The request got no readable response (`transport_failed`). |
| L2 | HTTP 401 or 403, unless a status check on that step passed; or a failed `oauth_token` check. |
| L3 | A failed `status`, `status_one_of`, `matches_json_schema`, `matches_openapi_response`, `schema_shape` or `graphql_no_errors` check. |
| L4 | Anything else, including a check kind Meridian does not know. |

Setup steps follow the same rules. Runs with outcome `error` have no layers and
are never used as evidence.

## Candidate causes

Three kinds of cause compete.

### Deployment (one per recent deployment)

```
confidence = 100 × recency × layer fit × health before × survival × isolation
```

| Factor | Values |
|---|---|
| Recency (minutes from deployment to failure) | ≤15: 1.0 · ≤30: 0.85 · ≤60: 0.65 · ≤180: 0.4 · ≤24h: 0.15 |
| Layer fit (how often releases cause this kind of failure) | L3 contract 1.0 · L4 data 0.9 · L2 auth 0.8 · L1 network 0.6 |
| Health before | passing: 1.0 · unknown (no earlier run): 0.7 · already failing: 0.3 |
| Survival (runs passed since the deployment) | 0: 1.0 · 1–2: 0.5 · 3 or more: 0.25 |
| Isolation | 1 − 0.6 × outage strength (below); 1.0 when no other target is failing |

### Shared outage (when at least one other target is failing)

```
outage strength = 0.55 (1 other) · 0.75 (2 others) · 0.9 (3 or more)
                  + 0.1 if at least half the active other targets are failing (capped at 1.0)
confidence      = 100 × outage strength × layer fit
```

The layer fit here is how often something shared causes the failure: the
network, DNS, an identity provider or a common dependency. L1 network 1.0 ·
L2 auth 0.85 · L3 contract 0.75 · L4 data 0.6.

### This target (always listed)

A layer-specific fallback: "Target unreachable", "Credentials rejected",
"Response contract broken" or "Data assertions failed". It is the answer
when nothing else explains the failure, and it weakens as other causes get
stronger:

```
confidence = 100 × 0.5 × (1 − 0.7 × strongest other confidence / 100)
```

## Ranking and levels

Causes are sorted by confidence. Ties go to deployment, then shared outage,
then this target. Levels: **high** ≥ 70, **medium** ≥ 40, **low** below 40.

The incident's `nearest_deploy_id` and `deploy_delta_mins` name the
best-scoring deployment only when it reaches medium confidence. A weak
deployment is still listed among the causes, but is not reported as *the*
deployment. A failed run's `verdict` is the top cause in one line.

Repeat failures of an open or acknowledged incident re-score it with fresh
evidence. An incident that opened before other targets started failing
therefore moves to "shared outage" once they do.

## Worked examples

These are the scenarios in `TestScoreScenarios`.

| Scenario | Ranked causes |
|---|---|
| Deployment 6 min before an L3 failure; passing before; no pass since | Deployment 100 high · target 15 low |
| L4 failure, no deployment in 24 h, no other target failing | Target ("Data assertions failed") 50 medium |
| L1 failure while 4 of 5 other targets are failing | Shared outage 100 high · target 15 low |
| Deployment 10 min before an L3 failure, during a 3-of-4 outage | Shared outage 75 high · deployment 40 medium · target 24 low |
| L3 failure, 1 of 10 other targets failing | Shared outage 41 medium · target 36 low |
| Deployment 5 min before, but the target was already failing | Target 40 medium · deployment 30 low |
| Deployment 20 min before; 3 passes since | Target 43 medium · deployment 21 low |
| Deployment 3 min before an L2 failure; no earlier run | Deployment 56 medium · target 30 low |
| Deployment 2 min before an L1 failure | Deployment 60 medium · target 29 low |

For example, the outage row works out as follows. The strength is 0.9
(3 others failing) + 0.1 (3 of 4 is at least half) = 1.0. The outage cause
is 100 × 1.0 × 0.75 (L3) = 75. The deployment cause is 100 × 1.0 × 1.0 ×
1.0 × 1.0 × (1 − 0.6 × 1.0) = 40. The target cause is 50 × (1 − 0.7 × 0.75)
= 24.

## Why these weights

- **Recency dominates deployments.** Most release regressions show up on the
  first checks after the release. The steps are coarse on purpose, so an
  engineer can predict them.
- **Health before and survival separate correlation from causation.** A
  target that was already failing, or kept passing after the release, is
  unlikely to have been broken by it.
- **A shared outage discounts deployments,** but never removes them: a
  release can coincide with an outage.
- **The fallback is capped at 50 (medium).** With no evidence beyond the
  failed layer, Meridian should not claim high confidence.

## Limits (v1)

- Deployments of *other* targets are not considered, even when they share a
  dependency.
- "At the same time" uses each target's latest run in a 15-minute window.
  Targets probed less often than every 15 minutes do not contribute.
- The weights are hand-set, not fitted to data. Measuring them against real
  incidents is the next step.
