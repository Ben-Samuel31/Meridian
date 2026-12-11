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
