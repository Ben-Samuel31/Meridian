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
