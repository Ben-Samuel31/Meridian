# Sprint report

Newest task first: Task 3, then Task 2, then Task 1 (the package split).

# Task 3: Attribution Engine v1

Branch: `claude/great-wright-csi3q9`, from `main` after PR #2 merged (7ad40eb).

## Result

Incidents no longer say only "a deployment happened in the last 30
minutes". Each incident now carries a **ranked list of likely causes**, each
with a 0–100 confidence, a level and a plain-language reason. The list is
re-scored on every repeat failure, stored on the incident, returned by
`GET /incidents`, and shown in a "Likely causes" panel on each incident
card. The scoring is fixed rules and weights, fully deterministic, and
documented with worked examples in `docs/ATTRIBUTION.md`.

The three scenarios the plan asked for, as measured end to end on the real
stack (`scripts/e2e.sh`):

| Scenario | Top cause | Rest of the list |
|---|---|---|
| Deployment, then the API breaks | Deployment v2.4.0 — 100% high | Target 15% low |
| Data failure, no deployment, nothing else failing | Data assertions failed (this target) — 50% medium | none |
| All four targets fail at once | Shared outage — 75% high, on every incident | Target 24% low; on checkout, its earlier deployment is listed at 20% low because it passed a check after the release |

## What was done

- **Engine** (`internal/incident/attribution.go`). `Score(Evidence) []Cause`
  is a pure function. The candidates are each recent deployment, a shared
  outage, and this target. The weights are recency, layer fit, health
  before the deployment, runs passed since it, and isolation from other
  failures. The service converts the old 30-minute lookup into one evidence
  query and records the ranked causes. A failed run's `verdict` is the top
  cause in one line.
- **Evidence query** (`AttributionEvidence` in the PostgreSQL store). Loads
  up to five deployments from the last 24 hours, with "healthy before" and
  "passed since" for each, and counts other targets whose latest run in
  the last 15 minutes failed.
- **Storage.** Migration `002_attribution.sql` adds `incidents.causes`
  (JSONB, default `[]`) and an index for the "other targets failing"
  query. `Migrate` now applies every migration file in order.
- **API.** `GET /incidents` returns `causes`. Existing fields are unchanged,
  except that `nearest_deploy_id` now names a deployment only at medium
  confidence or above (DECISIONS D15).
- **Dashboard.** A new `LikelyCauses` component shows the top cause and,
  folded away, the others. Each has a rank, a level badge, a confidence bar
  and the reason. Incidents recorded before this change keep the old
  one-line text.
- **Tests:**
  - 12 scoring scenarios with exact numbers, plus wording, limits, unavailable
    history and a determinism/bounds sweep (1,008 combinations).
  - Service tests: weak deployments are not named, and a failed evidence
    query still records and alerts the incident.
  - PostgreSQL tests for the evidence query (healthy before, passed since,
    lookback, future deployments, running runs, the window), the cause
    round-trip, and migrating a database created before this change.
  - API integration asserts the causes and the verdict over HTTP.
- **End-to-end test of the complete stack** (`scripts/e2e.sh`, also a new
  `e2e` CI job):
  - It builds and starts PostgreSQL, MongoDB, the API, the dashboard, a
    mock upstream API (`e2e/mockapi`) and a real `meridian-agent`.
  - The mock sits on a private network at 203.0.113.10 that only the agent
    can reach, the way Meridian monitors private APIs in production.
  - `go test -tags e2e ./e2e` sends a signed deployment webhook, switches the
    mock between healthy, broken and bad-data modes, and checks the causes
    through the API.
  - A Playwright script (`e2e/ui/incidents.mjs`) then signs in to the
    dashboard, checks that every scenario's cause is shown, and saves
    screenshots.
- Docs: `docs/ATTRIBUTION.md` (new), DECISIONS D15, README (feature text,
  incidents section, how to run the end-to-end test).

## Checks run

- `go vet ./...`; `go test -race ./...` with and without the test
  databases: pass. Coverage of `internal/`: 82.4% (was 81.9%).
- Frontend `npm run build` (type-check and bundle): pass.
- `scripts/e2e.sh`: pass, with every service built and started by
  `docker compose up --build`. The three scenarios took about 3 minutes,
  driven by the agent's 30-second schedule. The dashboard check passed,
  and I also inspected the screenshots myself; that review led to two
  wording fixes ("less than a minute before", "3 of the 3 other targets").
  Locally the run used the sandbox's proxy-CA build override, which is not
  committed.

## Not done / follow-ups

- Alert webhooks and emails do not include the causes yet.
- Deployments of *other* targets (shared dependencies) are not considered.
- The weights are hand-set. Once there is real incident history, measure how
  often the top cause was right and tune them.
- Targets probed less often than every 15 minutes do not count towards
  "failing at the same time".

---

# Task 2: test coverage, integration tests and CI coverage reporting

Branch: `claude/great-wright-csi3q9`, from `main` after PR #1 merged (fae826a).

## Result

- **Coverage of `internal/`: 81.9%** (unit + integration, measured across
  packages with `-coverpkg`). The target was 70%. Before this task, unit
  tests alone covered 34.8%. The PostgreSQL store had no coverage in CI, and
  `internal/api` had 18%.
- CI now starts real PostgreSQL 16 and MongoDB 8, and runs unit and
  integration tests with coverage. It writes a per-package table to the run
  summary, uploads `coverage.out` as an artifact, and fails below 70%.
- `go test ./...` with no databases still passes; integration tests skip.
  Unit tests also run under `-race` in CI.

| Package | Statements | Coverage |
|---|---:|---:|
| internal/alert | 118 | 85.6% |
| internal/api | 1113 | 74.8% |
| internal/auth | 184 | 85.3% |
| internal/config | 8 | 100.0% |
| internal/incident | 24 | 100.0% |
| internal/netguard | 29 | 96.6% |
| internal/probe | 314 | 83.1% |
| internal/scheduler | 66 | 97.0% |
| internal/store/mongo | 14 | 92.9% |
| internal/store/postgres | 483 | 90.9% |
| internal/testdb | 34 | 76.5% |
| **total** | **2387** | **81.9%** |

## What was done

- **Compose `test` profile** (`docker-compose.yml`). `postgres-test`
  (port 55432) and `mongo-test` (port 57017) use tmpfs storage and
  healthchecks. A plain `docker compose up` does not start them.
- **`internal/testdb`.** `Postgres(t)` creates a fresh database per test and
  drops it with `WITH (FORCE)` afterwards. `Mongo(t)` returns a fresh
  database name. Both skip when `MERIDIAN_TEST_DATABASE_URL` /
  `MERIDIAN_TEST_MONGO_URL` are unset. The Mongo store gained `Close` and
  `Drop`.
- **PostgreSQL store integration suite** (`internal/store/postgres`, 13
  tests). It covers every store method, with exact counts and the schema's
  constraints, including:
  - session revocation, and that a password reset revokes sessions;
  - single-use recovery codes and reset tokens;
  - expired and revoked API tokens and agent keys;
  - deployment de-duplication by delivery ID and the 30-minute
    correlation window;
  - incident state transitions;
  - plaintext-webhook migration;
  - analytics windows and buckets;
  - SLO upsert;
  - retention cleanup.
- **API integration test** (`internal/api/integration_test.go`). It wires
  every production service as `cmd/meridian` does and walks the whole API
  over HTTP: login, MFA (TOTP, recovery codes, challenge misuse), users and
  session revocation, targets and SSRF rejections, signed deployment
  webhooks, alert rules (webhook URLs never returned), probes and the
  release gate, scoped API tokens, agents, the incident workflow, alert
  webhook delivery and history, transaction workflows with templated steps,
  analytics, SLO, error-budget numbers, and administration. Two test-only
  substitutions are explained in DECISIONS D14: a scripted probe runner,
  and an HTTP dialer routed to local servers with public-IP-literal URLs.
- **Unit tests added:**
  - HMAC webhook verification, 10 cases: missing, garbage, wrong-secret,
    other-body and uppercase signatures; bad JSON; bad target; missing
    delivery ID; accepted with or without the `sha256=` prefix. Only
    verified deliveries are recorded.
  - The netguard client refuses a loopback server by IP and by name, and
    the server never sees the request. It re-checks redirects
    (metadata, `file://`). Dial-time errors, IPv6 loopback.
  - Probe engine: when L1 connectivity fails, L2–L4 are skipped.
- Already covered by Task 1 unit tests, and unchanged: each probe layer
  passing and failing, scheduler overlap and pause, SLO state maths,
  deployment attribution, and token scopes.
- **CI** (`.github/workflows/ci.yml`) and `scripts/coverage-report.sh`. The
  script de-duplicates blocks that several test binaries report, prints the
  Markdown table, and exits non-zero below the threshold. The README's test
  section documents the local commands.
- 74 test functions in total (was 54).

## Checks run

- `go vet ./...`, and `go test -race ./...` without databases: pass.
- Integration suites with databases, also under `-race`: pass.
- CI's exact database steps replayed from scratch (`--profile test up -d
  --wait`, tests, `down`): pass.
- Frontend `npm run build`: pass.
- `docker compose up --build`: all four services healthy, `/readyz` ready,
  dashboard 200, admin login works. This sandbox needs an uncommitted
  override file for its HTTPS proxy CA; the committed Dockerfiles are
  unchanged.
- The CI workflow itself has not run yet. It runs when this branch gets a
  pull request, or when started with workflow_dispatch.

## Not done / follow-ups

- The probe engine is not exercised end-to-end in the API integration test
  (see D14). Its layers are unit-tested against local servers.
- Not covered: the OIDC callback and login redirect, the password-reset
  request when SMTP is configured, and the daily `RunRetention` loop
  (`cleanupRetention` itself is covered).
- Behaviour I noticed and kept, both pinned by tests:
  - The webhook accepts a bare hex signature without `sha256=`.
  - A layer result stored without diagnostics reads back as an empty
    diagnostics object, not null. API clients already see this.

---

# Task 1: split `main.go` into packages

Branch: `claude/great-wright-csi3q9`, starting from `meridian-v2` (f7b163d).

## Summary

The API server was one 1,918-line `main.go`. It is now a 90-line entry point
(`cmd/meridian/main.go`) and eleven packages under `internal/`. Every
endpoint behaves exactly as before. I checked that with a recorded HTTP
transcript (described below), not only with unit tests. Each step is its own
commit, and the build and tests passed after every one.

## What was done

| Package | What it holds |
|---|---|
| `cmd/meridian` | Entry point only: load config, open the databases, wire the services, start HTTP, shut down cleanly. |
| `internal/config` | Reads environment variables into a `Config` struct, with defaults. |
| `internal/netguard` | SSRF protection: the guarded HTTP client and the URL check that blocks private, loopback and metadata addresses. |
| `internal/probe` | The L1–L4 probe engine, response-shape contracts, and `probe.Service`, which runs a probe and records the outcome (run, layer results, incident). |
| `internal/auth` | Token hashing, JWT sessions, MFA (TOTP, encrypted secrets, recovery codes), OIDC, and the `Service` that authenticates requests (API tokens, sessions with revocation, agent keys). |
| `internal/alert` | Webhook encryption, the SMTP mailer, and alert dispatch with retries and delivery records. |
| `internal/incident` | Opens, updates and resolves incidents, and decides whether a failure followed a deployment. |
| `internal/scheduler` | One ticker per scheduled target, no overlapping runs, a time limit per run. |
| `internal/store` | Plain record types shared by the API and the store. |
| `internal/store/postgres` | Every SQL statement, plus the migration and seeding the admin user. |
| `internal/store/mongo` | Probe configurations. |
| `internal/api` | Routes, middleware (auth, roles, token scopes, audit, CORS) and handlers, split by area. |

Other changes:
- **Interfaces at package boundaries.** Each package declares the small
  interface it needs, for example `auth.Store`, `alert.Store`,
  `incident.Store`, `probe.RunStore` and `scheduler.Source`. The Postgres
  store satisfies all of them. The API depends on `api.Store` plus a few
  service interfaces, so every package can be tested with in-memory fakes.
- **Tests.** Before this sprint there were 9 tests in one file. There are
  now 54 test functions spread across the packages (about 1,600 lines); the
  original 9 moved to the packages they test. These include HTTP-level tests
  of the security rules:
  - revoked sessions are rejected;
  - role checks;
  - an API token can only call its own scoped action, on its own target;
  - target creation blocks internal addresses;
  - an agent can only report results for targets assigned to it.

  The scheduler tests also run under the race detector.
- **Database integration tests.** These run against real PostgreSQL and
  MongoDB when `MERIDIAN_TEST_DATABASE_URL` / `MERIDIAN_TEST_MONGO_URL` are
  set, and are skipped otherwise.
- **Build.** The Dockerfile now builds `./cmd/meridian`. The migration moved
  to `internal/store/postgres/migrations/` and is embedded there.
- `docs/DECISIONS.md` records 12 decisions (D1–D12), with the reasons for each.

## How "behaviour unchanged" was checked

Unit tests check the new code. They cannot show that the old code and the new
code behave the same. To check that, I wrote a golden-master script, which is
not committed and lives in my scratch area. It:

1. starts the server against fresh PostgreSQL and MongoDB;
2. makes 146 requests covering every endpoint and the main error paths:
   - login, MFA setup/verify/disable and recovery codes;
   - sessions, users, tokens and scopes, agents;
   - targets, probes and gates, workflows, incidents, alert rules, SLOs,
     analytics, the deployment webhook;
   - CORS;
3. records each status code and JSON body, with IDs and timestamps replaced
   by placeholders.

The baseline was recorded from the original commit. After every refactoring
commit the new transcript was **identical** to it.

## Final checks

- `go test ./...` passes. It also passes with `-race` and with both database
  integration suites enabled.
- `go vet ./...` is clean. The one warning that was there before this sprint
  was fixed in a follow-up (below), and CI now runs `go vet`.
- Frontend: `npm ci && npm run build` succeeds. Vite warns that the bundle is
  over 500 kB; that warning was already there.
- **Docker:** plain `docker compose up --build` **fails in this sandbox**, but
  not because of the code. The sandbox sends all HTTPS through a proxy whose
  certificate the build containers don't trust, so `go mod download` fails
  with `x509: certificate signed by unknown authority`. To check the stack
  anyway, I ran compose with a sandbox-only override that is not committed.
  It added the proxy certificate to both build stages and used host
  networking. The repository's Dockerfiles were otherwise unchanged. With that
  override, all four containers started:
  - `/healthz` and `/readyz` returned 200 (`ready`);
  - the seeded admin could log in;
  - the dashboard served 200.

  On a normal machine or in CI no override is needed.

## What was not finished or not done

- **The existing agent bug was fixed after the refactor, as a separate
  commit.** See "Follow-up: agent L4 assertions were never enforced" below.
  My first description of it here was wrong. It doesn't just lose the `rule`
  key: both `field` and `rule` are dropped.
- **Real outbound probes were not tested here.** The sandbox blocks outbound
  connections, so every probe in the golden transcript fails at L3 in the
  same way. The L1–L4 logic is covered by unit tests against local test
  servers instead.
- **No new features or cleanups beyond the move.** Several things kept
  deliberately for now:
  - handlers still build `gin.H` maps;
  - some list queries still skip rows that fail to scan;
  - some handlers still return raw database error text in 500 responses.

  Changing any of these would change behaviour, so they belong in a later task.
- **`go.mod` was not tidied.** No dependencies changed.

## Design decisions and trade-offs worth explaining in an interview

1. **The consumer defines the interface.** Each package defines the small
   interface it needs, for example `incident.Store` has five methods. The
   store does not export one big interface. Packages stay decoupled, fakes
   stay small, and one concrete Postgres type can satisfy all of them.
2. **The API uses one wide `Store` interface (about 60 methods).** This is a
   pragmatic exception to point 1. Splitting it per handler group would add
   names but no second implementation. Test fakes embed the interface and
   implement only what each test calls; anything else panics, so a test
   cannot silently use a method it didn't fake.
3. **A golden master proves the refactor safe.** For a behaviour-preserving
   refactor the question is "did anything change?", not "is it correct?". A
   recorded transcript of real HTTP traffic answers that across the whole
   API. Writing enough unit tests to do the same would take much longer.
4. **One package per commit.** Each commit builds, passes the tests and
   matches the golden transcript, so any regression can be bisected to a
   single move.
5. **Security stayed in dedicated packages:**
   - SSRF checks live in `netguard`, and every outbound client (probes,
     webhooks, OIDC, workflows) is created from it in one place in `main`;
   - token hashing, session revocation and scope checks live in `auth`;
   - webhook encryption lives in `alert`.

   The API tests exercise these rules through real HTTP requests, so a
   future change that weakens them fails a test.
6. **Errors became sentinels where status codes depend on them.** A
   duplicate target name and an invalid reset token were found by checking
   the SQL result inside handlers. They are now `store.ErrDuplicateTargetName`
   and `store.ErrResetTokenInvalid`, so handlers map them to the same 409/400
   responses without knowing SQL.
7. **Orchestration lives in `probe.Service`, not in the handlers.** "The
   first failed layer opens an incident; a passing run resolves open ones"
   is needed by manual runs, CI gates, the scheduler and private agents. It
   now exists once and is unit-tested.
8. **The scheduler takes a function, not the app.** This keeps it about
   timing and concurrency, and lets its tests run under the race detector
   with no database.
9. **Database tests are opt-in integration tests.** Faking the SQL driver
   would only test the fake. Logic is tested with fakes one layer up; the SQL
   is tested against real databases when they are available.

## Follow-up: agent L4 assertions were never enforced

**Symptom.** Private agents always reported layer 4 (data assertions) as
passing. A target assigned to an agent could return the wrong data and still
show green, with nothing in the logs.

**Root cause.** In `cmd/meridian-agent/main.go` the assertion type was:

```go
type assertion struct { Field, Rule string `json:"field" json:"rule"`; Value any `json:"value"` }
```

- Declaring two fields on one line gives *both* the same tag string.
- Go reads only the first `json:` key in a tag, so both fields got the JSON
  name `field`.
- When two fields share a JSON name, `encoding/json` silently ignores both.
- So `Field` and `Rule` were always empty. The agent's check only failed on
  `exists` and `non_empty`, so an empty rule always passed.

**Why it went unnoticed:**
- The agent had no tests.
- It kept its own copy of the server's types and assertion logic.
- CI didn't run `go vet`, which reports this exact mistake.

**Fix:**
- The agent now uses the server's `probe.Assertion` type, so field names
  are defined once.
- It evaluates assertions with the server's `probe.JSONPath` and
  `probe.AssertionOK`, so agent and server give the same result. That means
  the agent now supports dotted paths and the `equals`, `greater_than` and
  `less_than` rules, and an unknown rule fails instead of passing.
- New tests check that the agent decodes the server's own config JSON with
  every field intact, that agent and server agree on each rule, and that an
  end-to-end run against an API returning bad data reports an L4 failure. I
  confirmed these tests fail on the old code.
- CI now runs `go vet ./...`.
- The agent Dockerfile copies `internal/`, because the agent now imports the
  shared probe package. I built and ran the image to check.

**Visible changes:**
- Agent-run targets whose assertions don't hold now correctly report L4
  failures, which may open incidents.
- The agent's L4 error text now matches the server's
  (`assertion failed: <field> <rule>`).
