# Sprint report: Task 1, split `main.go` into packages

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
