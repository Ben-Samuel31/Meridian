# Design decisions

Decisions made while splitting `main.go` into packages (sprint Task 1). Each
entry gives the choice and the reason. The goal of the task is "no behaviour
change", so anything that could look like one is recorded here.

## D1. CORS allowlist is read once at startup

`cors()` used to call `getenv("CORS_ORIGIN", ...)` on every request. It is now
read once into `config.Config.CORSOrigins` and passed to the middleware.

Why: configuration lives in one place (`internal/config`) and the middleware
becomes a pure function of its inputs, which is easier to test. A process's
environment does not change after start-up, so requests see exactly the same
allowlist as before.

## D2. SSRF protection gets its own package, `internal/netguard`

The suggested layout has no home for the outbound-request guard
(`secureHTTPClient`, `validateOutboundURL`, `isBlockedIP`). It is used by
probes, workflows, alert webhooks and OIDC, so putting it in any one of those
packages would make the others import it for the wrong reason. A small
dedicated package keeps one obvious place to review the SSRF rules. The code
was moved unchanged.

## D3. The probe engine's SSRF check can only be swapped inside its own tests

`probe.Engine` keeps the URL validator and the environment lookup in
unexported fields. `NewEngine` always installs `netguard.ValidateURL` and
`os.Getenv`. The package's own tests replace them so they can probe an
`httptest` server on 127.0.0.1, which the real validator correctly blocks.

Why: the engine's L1-L4 paths need real HTTP tests, but an exported option to
turn off SSRF checks would be a security footgun. Code outside `internal/probe`
cannot reach the fields. A test (`TestProductionEngineBlocksPrivateAddresses`)
checks that the engine built by `NewEngine` still blocks loopback.

## D4. Response baselines go through a `probe.BaselineStore` interface

The engine needs to read and write the first-seen response shape. It now
depends on a two-method interface instead of the PostgreSQL pool. The
PostgreSQL implementation returns `found=false` for "no row", which keeps the
old rule: the first successful run stores the baseline, and a store error never
changes a probe result.

## D5. `internal/auth` owns authentication logic; HTTP wiring stays in the API layer

`auth.Service.Authenticate` resolves a bearer value to an `Actor`, and
`AuthenticateAgent` resolves an agent key. The Gin middleware maps the
returned errors to the same 401 messages as before and keeps two HTTP-shaped
rules for itself: integration tokens may only `POST .../probe` or
`.../gate`, and the actor is written into the Gin context under the same
keys. Token generation, hashing, TOTP, MFA-secret encryption, JWT signing and
the OIDC exchange are plain functions or small types with no HTTP framework
dependency.

Why: the security-sensitive rules (hashed lookups, session rows checked on
every request, role read fresh from the database, single-use recovery codes,
MFA challenges not usable as sessions) can now be unit-tested with an
in-memory store. The OIDC callback still redirects with the same `sso_error`
values; `Identity` returns the failing stage name, which is the value the
dashboard already expects.

Note: one ordering detail was kept on purpose. `oidcLogin` sets the state
cookie before it parses `OIDC_AUTH_URL`, exactly as before.

## D6. SMTP mail lives in `internal/alert` as `alert.Mailer`

Password-reset email and alert email used two copies of the same SMTP code
that built byte-for-byte the same message format. Both now use
`alert.Mailer`. It sits in the alert package because alerts are its main
user. The password-reset handler only needs `Configured()` and `Send()`. A
separate `notify` package would have been one more package for about 30 lines.

## D7. Legacy webhook encryption reads all rows, then updates

At startup, plain-text webhooks are re-encrypted. The old code updated each
row while still iterating the query; the dispatcher now loads the list and
then updates it. The result is identical. The only difference is on a failure
part-way through: before, some rows might already be updated when the server
panicked. Now none are. Either way the server refuses to start without
`ALERT_WEBHOOK_ENCRYPTION_KEY`, as before.

## D8. The scheduler takes a run function, not the whole application

`scheduler.New(ctx, run)` receives a `func(ctx, targetID)` and `Start`
receives a `Source` of schedules. Before, the scheduler held a pointer to the
whole `App` and called `app.execute` and `app.pg` directly.

Why: the scheduler's job is timing and concurrency (one ticker per target,
no overlapping runs, a 30-second limit per run, pause cancels the run in
progress). Taking a function makes those rules testable with plain fakes
under the race detector, and stops the scheduler from depending on the
database or the probe code.

## D9. Database tests are opt-in integration tests

The store packages talk to real PostgreSQL and MongoDB. Their tests run only
when `MERIDIAN_TEST_DATABASE_URL` / `MERIDIAN_TEST_MONGO_URL` are set and
skip otherwise, so `go test ./...` still passes in CI, which has no
databases.

Why: faking a database driver tests the fake, not the SQL. The packages above
the stores (probe, auth, alert, incident, scheduler, api) are tested with
in-memory fakes of their own small interfaces, which is where the logic is.
The Mongo test uses a unique database name and drops it afterwards; the
PostgreSQL tests use uniquely named rows and delete what they create.

## D10. One PostgreSQL store; record types in `internal/store`

All SQL now lives in `internal/store/postgres` (one `Store` over the pgx
pool), split by area: auth, probes, incidents/alerts, agents/workflows,
analytics. The migration moved to `internal/store/postgres/migrations` and is
embedded there; startup calls `Migrate` and `SeedAdmin` as before.
Plain record types the API lists (users, sessions, tokens, incidents...) live
in `internal/store`, which imports nothing but `uuid`, so the API and tests
can use them without pulling in a database driver.

The store implements the small interfaces the other packages declare
(`probe.BaselineStore`, `auth.Store`, `alert.Store`, `incident.Store`,
`scheduler.Source`), so the temporary adapters in `main.go` are gone.

Choices made to keep behaviour identical:
- Every query is byte-for-byte the old one, with the same error handling: a
  list that skipped rows that failed to scan still skips them, and the
  "best effort" reads used by the overview still yield empty results on error.
- Two cases that the handlers told apart by inspecting SQL state are now
  sentinel errors: `store.ErrDuplicateTargetName` (409
  `duplicate_target_name`) and `store.ErrResetTokenInvalid` (400 "reset link
  is invalid or expired").
- Enabling MFA used to generate recovery codes inside the database
  transaction. The codes are now generated first and the store writes them in
  one transaction. Same responses; the transaction is just shorter.
- Verified with the golden-master transcript (146 requests): identical.

## D11. `probe.Service` owns run orchestration

Running a probe used to be `App.execute`, and recording a private agent's run
was inline in the `agentRun` handler; both wrote the run, wrote its layer
results, then opened or resolved an incident. That sequence is now
`probe.Service.Execute` and `probe.Service.RecordAgentRun`, which depend on
four small interfaces (`Runner`, `RunStore`, `ConfigStore`, `Incidents`).

Why: the API handlers, the CI gate and the scheduler all start runs, and the
rule "the first failed layer opens the incident, a passing run resolves open
incidents" should exist once and be unit-tested. The engine stays a pure
"probe these four layers" component.

Behaviour kept: the error texts "target not found" and "target configuration
not found" (returned as 400 by `/probe` and `/gate`), and "could not record
agent run" / "could not record agent result" (500 on the agent endpoint).
The agent-assignment check stays in the handler because it is authorisation,
not orchestration.

## D12. `internal/api` owns HTTP; `cmd/meridian` only wires

Routing, middleware and handlers moved to `internal/api`, split by area
(auth, admin, agents, targets, incidents/alerts, workflows, analytics). The
API depends on interfaces declared in `internal/api/store.go`: one `Store`
for PostgreSQL plus `ConfigStore` (MongoDB), `Scheduler`, `Prober`,
`AlertTester` and `Mailer`. `cmd/meridian/main.go` loads config, opens the
stores, builds the services and starts the server. The old root `main.go`
is gone and the Dockerfile builds `./cmd/meridian`.

Choices:
- One wide `Store` interface (about 60 methods) instead of one per handler
  group. It mirrors one database and one implementation; splitting it would
  add names without adding a second implementation. Tests embed the
  interface in a fake and implement only the methods a test needs (any other
  call panics), so the width costs nothing in tests.
- `auth.Service` and `auth.OIDC` stay concrete. They are already testable
  (auth.Service takes a fake `auth.Store`), and the handler tests use the
  real service so the token, session-revocation and scope rules are tested
  end to end through HTTP.
- Route paths, middleware order, status codes and JSON bodies are unchanged;
  the golden-master transcript is identical after the move.
- Handler tests added: unauthenticated and revoked sessions, role checks,
  API tokens limited to their scoped action and target, SSRF blocking on
  target creation, duplicate target names, and agents reporting only their
  assigned targets.

## D13. The private agent reuses the server's assertion logic

The agent had its own copies of the assertion type and the L4 rule checks.
The type had a duplicate-tag bug that silently disabled every assertion (see
the follow-up in SPRINT_REPORT.md). Instead of only fixing the tag, the agent
now imports `internal/probe` and uses `probe.Assertion`, `probe.JSONPath` and
`probe.AssertionOK`.

Why: fixing only the tag would have turned the silent passes into
mismatches. Dotted paths would fail on the agent but pass on the server, and
`equals`, `greater_than` and `less_than` would still pass on the agent. With
one implementation, a target gets the same verdict wherever it is probed.

Trade-off: the agent image now needs the `internal/` sources at build time,
and the binary is slightly larger. The rest of the agent's config types are
still separate copies. A test now decodes the server's `probe.Config` JSON
into them, so any future mismatch in field names fails CI.

This is a deliberate behaviour change. Agent-run targets with failing data
now report L4 failures, as they always should have.

## D14. Integration tests use a Compose test profile, and coverage counts across packages

The plan allowed testcontainers or a Compose test profile. I chose the
Compose profile: `docker compose --profile test up -d --wait postgres-test
mongo-test` starts PostgreSQL 16 and MongoDB 8, the same images the stack
runs, on ports 55432 and 57017 with tmpfs storage. A plain `docker compose up`
does not start them. `internal/testdb` gives every test its own fresh
database and drops it afterwards. When `MERIDIAN_TEST_DATABASE_URL` and
`MERIDIAN_TEST_MONGO_URL` are unset, those tests skip, so `go test ./...`
still works with no Docker at all.

Why: no new dependency (testcontainers-go pulls in the Docker client and a
large module graph). It uses the same images and healthchecks developers
already have. CI and local runs use the same command. The cost is that tests
need the services started first, rather than starting them themselves.

The API integration test (`internal/api/integration_test.go`) wires every
production service as `cmd/meridian` does, over real databases, with two
test-only substitutions:

- The probe `Runner` is scripted. The engine's layer 1 opens TCP
  connections itself, so a real engine would reach the internet from CI.
  The engine keeps its own unit tests against local servers.
- Workflow and alert-webhook requests use an HTTP client whose dialer
  routes to local test servers. Targets and webhooks use a public IP
  literal, so `netguard.ValidateURL` still runs and passes, and the test
  also asserts that loopback, private and metadata addresses are rejected.
  No production code path was loosened. netguard's own tests show the real
  client refusing a loopback server, re-checking redirects, and resolving
  at dial time.

Coverage is measured with `-coverpkg=./internal/...`, so the API
integration test also counts towards the services it drives (alert,
incident, probe service). The CI summary shows a per-package table, and
the job fails below 70% of `internal/` statements. At the time of writing:
81.9% combined. Without databases, unit tests alone reach 36.3% in-package (34.8% before this task).
This gap is mostly `internal/api` handlers and the PostgreSQL store, which
only the integration tests reach.

Observed and kept as is, since it is existing behaviour: the deployment
webhook accepts a signature with or without the `sha256=` prefix. The HMAC
must still match exactly, compared in constant time.

## D15. Attribution is a ranked, scored list; the old fields keep a narrower meaning

Task 3 replaces the fixed "deployment in the last 30 minutes" rule with
`incident.Score` (see `docs/ATTRIBUTION.md`). Decisions made along the way:

- **Pure function plus one evidence query.** `Score(Evidence) []Cause` does
  no I/O. The store loads all the evidence in `AttributionEvidence`. The
  rules can then be tested exhaustively, with exact numbers, without a
  database, and the database query is tested separately against real
  PostgreSQL.
- **Three kinds of cause**: deployment (one per recent deployment), shared
  outage, and this target. "This target" is always listed, so an incident
  never has no explanation. It is capped at 50, because the failed layer
  alone is weak evidence.
- **Added input: runs passed since the deployment.** The plan listed the
  failed layer, time since the deployment, health before it, and other
  targets failing. A target that kept passing after a release was very
  unlikely to be broken by it. Without this input, a deployment 20 minutes
  earlier would still score high after ten green checks.
- **"Failing at the same time"** means another target's *latest* finished run
  in the 15 minutes before the failure failed. Counting any failure in the
  window would keep blaming an outage after the other targets had recovered.
- **Stored as JSONB on the incident** (`incidents.causes`, migration 002)
  rather than in a separate table. The list is small, is always read with
  its incident, and is replaced as a whole when a repeat failure re-scores
  it. `Migrate` now applies every migration file in name order. Each file
  stays idempotent.
- **Behaviour changes, kept deliberately:**
  - `nearest_deploy_id` / `deploy_delta_mins` now name the best-scoring
    deployment only when it reaches medium confidence (≥ 40), and it may be
    up to 24 hours old. Before, they named any deployment in the last 30
    minutes, however weak the link.
  - A failed run's `verdict` now reads "contract failure. Most likely
    cause: …" instead of "… correlated with deployment …".
  - Incidents recorded before the migration have an empty `causes` list.
    The dashboard falls back to the old one-line text for them.
- **If the evidence cannot be loaded,** the incident is still recorded and
  alerted, with one low-confidence cause that says so. A database hiccup
  must not lose an incident.
- **End-to-end test through a real agent.** The test's upstream API sits on
  a private Docker network at 203.0.113.10 (TEST-NET-3), which only the agent
  joins. Server-side probes would need a reachable public API, and SSRF
  protection rightly refuses private addresses. The agent path is how
  Meridian monitors private APIs in production, so the test runs real code
  end to end without loosening any check.
- **Not in v1:** alert webhooks and emails do not yet include the causes,
  and deployments of other targets are not considered.

## D16. One unresolved incident per target and layer

- **One row per failure.** A partial unique index allows one `open` or
  `acknowledged` incident per target and failed layer, and `UpsertIncident`
  records a failure in one statement. Before, concurrent failures could each
  open an incident. Migration 003 first resolves existing duplicates, keeping
  the most recently seen; an open survivor takes over the latest
  acknowledgement among them.
- **Alerts use each failure's own count.** `UpsertIncident` returns it and
  `Dispatch` matches rules on it, so overlapping failures cannot skip a
  threshold.
- **Upgrading.** Stop older Meridian instances before upgrading, because an
  old instance cannot open an incident beside an acknowledged one once the
  index exists.
- **Acknowledged incidents absorb repeat failures.** They keep their status
  and owner. Before, a repeat failure opened a second incident beside them.
- **Repeating is safe.** An incident stores only its latest run ID, so the run
  itself carries a marker, `incident_recorded_at` (migration 005), set in the
  statement that counts it. Recording a run again counts and alerts nothing.

## D17. CentralWatch targets are run only by an agent

- **A third target type, `centralwatch`.** It stores an empty `base_url`; its
  service, scenario and environment names live in the probe configuration and
  are saved in the request that creates the target. If saving them fails the
  target is deleted.
- **The server never probes one.** `probe.Service.Execute` refuses it, which
  covers manual probes, release gates and the scheduler. The scheduler is also
  never given one, and workflows refuse it.
- **Agents opt in.** `GET /agent/v1/assignments` returns `rest` and `graphql`
  unless `?types=` asks for others, so `meridian-agent` needs no change. An
  unknown type is a 400.
- **`agent_id` on targets** names the assigned agent and is omitted once that
  agent is revoked, so the dashboard can say that nothing is monitoring.
- **Downgrading.** An older server would try to probe these targets. Delete
  them before going back.

## D18. Agents report scenario steps, and Meridian assigns the layer

- **A separate endpoint, `POST /agent/v1/scenario-runs`.** `/agent/v1/runs` and
  its payload are unchanged. The layer rules (`docs/ATTRIBUTION.md`) live in
  Meridian, so they can improve without updating agents. A run is still stored
  as four layer results, with its steps beside them (migration 005).
- **`run_id` is unique per target.** A resend returns the stored run, and the
  content stored first wins, also for the incident step.
- **A failed incident step returns 500.** The run is already stored then, so the
  resend repeats only the incident step. `RecordRecovery` now returns its error
  for this reason. Scenario runs of one target are handled one at a time within
  a server process.
- **Each run changes incidents once, whatever order results arrive in.** The
  step and its marker (D16) are one statement, so a crash leaves both or
  neither, and a resend makes up for a missing step only.
- **A superseded run changes no incident, except a failure's first delivery.**
  A run is superseded when another pass or fail run of the target finished at
  the same time or later. A late pass must not resolve the incident of a newer
  failure. A failure delivered late for the first time still opens an incident
  or counts, so a slow clock or a delayed result cannot hide an outage; the next
  pass resolves it.
- **Clock correction.** A finish time more than one minute ahead of the server
  becomes the server's time, and the run keeps its duration. A run that took
  over five minutes longer than its steps has a wrong start time, which becomes
  the finish time minus the steps' durations. Stored as sent, a start years ago
  would let the next cleanup delete the run and its incident.
- **`error` is a third run status.** Uptime, SLO, trend and attribution queries
  skip it. As a target's latest run it is reported as `error`, and the dashboard
  shows the target as neither healthy nor failing.
- **What is kept.** Unknown fields are ignored and never stored. NUL characters
  are removed, because PostgreSQL cannot store them and refusing the run would
  hide a failure.
- **Downgrading.** An older server counts `error` runs as runs that did not
  pass. Delete these targets before going back, as in D17.

## D19. A target can stop being monitored

- **Watch the target, not the agent.** "No pass or fail for three intervals, at
  least five minutes" covers a stopped machine, a revoked key and an agent that
  only sends `error` runs with one rule. An agent's last contact covers only the
  first.
- **The server's clock decides.** `targets.last_result_at` is set when a pass or
  fail arrives (migration 006), because run times come from the agent's clock.
  A probe that the server runs itself does not count.
- **Changing the agent or the schedule restarts the wait** (`watched_from`).
  Only a result ends the state, so a new agent must prove itself. Switching
  monitoring off clears the state without an alert.
- **Not an incident.** Nothing is known about the API, so it opens and resolves
  none and stays out of uptime. The overview counts such a target as neither
  passing nor failing.
- **Downtime of Meridian is forgiven.** Waiting restarts when the server starts,
  and when its 30-second check did not succeed for 90 seconds, for example after
  a laptop slept or the database was away. A server that restarts more often
  than the wait never alerts.
- **State first, then the message.** One statement changes the state and returns
  the changes, so restarts and several servers do not repeat an alert. A crash
  right after it, or three failed deliveries, loses the message; the dashboard
  still shows the state.
- **One message per agent and destination.** Each rule keeps the delivery in its
  own history. Failure thresholds do not apply.
