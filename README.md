# Cyreva Desk

Cyber defence, device management and IT support for small healthcare
practices, run by an autonomous AI operator that reports to the clinic
manager. See the [design and plan](docs/plans/2026-12-24-cyreva-desk-design.md).

## What is here (Release 0, in progress)

| Path | What it is |
|---|---|
| `packages/policy-engine` | The fixed rule engine that decides whether any requested action may run: tiers, approvals, blast-radius limits, kill switch |
| `packages/db` | Postgres schema, row-level security for tenant isolation, hash-chained audit log, migration runner, development bootstrap |
| `services/api` | Core API: action requests judged by the policy engine, manager approval, command queue, device list, enrolment tokens, kill switch, autonomy grants |
| `services/gateway` | Agent gateway: device enrolment and signed check-ins, backed by Postgres through a role with no table access (Go) |
| `agent` | Endpoint agent: enrol, store identity, check in, report inventory (Go; builds for Windows, macOS, Linux) |
| `internal/protocol` | Wire types and request signing shared by agent and gateway |
| `docs/adr` | Architecture decision records |

How a change reaches a device: a caller (the AI operator, a technician or a
manager) posts an action request to the API. The policy engine decides. If
the decision is to run it, a command is queued; the gateway hands it to the
device at its next check-in. Irreversible actions wait for a manager's
approval first. Every step is written to the audit log.

Not built yet: the agent acknowledges commands but does not execute them;
tier 2 actions do not yet lapse when unconfirmed; human sign-in (API callers
use bearer tokens); the web apps, AI operator, integrations, ticketing,
detections and cloud infrastructure.

## Running the checks

Requires Node 22, pnpm 10, Go 1.23 or later, and a Postgres 16 superuser
connection for the database tests.

```sh
pnpm install
export TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
pnpm typecheck
pnpm test        # policy engine and database isolation tests
pnpm test:go     # gateway and agent

# end to end, with the real API, gateway and agent, against an EMPTY database
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/cyreva_smoke scripts/smoke.sh
```

## Running it locally

```sh
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/cyreva_dev
pnpm --filter @cyreva/db bootstrap      # migrates; prints a clinic ID and three API tokens
pnpm --filter @cyreva/api start         # core API on :8080
go run ./services/gateway/cmd/gateway   # agent gateway on :8443

# as the manager: create an enrolment token, then enrol this machine.
# scripts/smoke.sh shows the full sequence, including an approved wipe.
curl -X POST -H "authorization: Bearer $MANAGER_TOKEN" \
  http://127.0.0.1:8080/v1/clinics/$CLINIC_ID/enrolment-tokens
go run ./agent/cmd/cyreva-agent -enrol-token <token> -once
```

The bootstrap script, the plain-HTTP listeners and running services as a
database superuser are for a developer machine only.
