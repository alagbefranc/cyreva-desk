# Cyreva Desk

Cyber defence, device management and IT support for small healthcare
practices, run by an autonomous AI operator that reports to the clinic
manager. See the [design and plan](docs/plans/2026-12-24-cyreva-desk-design.md).

## What is here (Release 0, in progress)

| Path | What it is |
|---|---|
| `packages/policy-engine` | The fixed rule engine that decides whether any requested action may run: tiers, approvals, blast-radius limits, kill switch |
| `packages/db` | Postgres schema, row-level security for tenant isolation, hash-chained audit log, migration runner |
| `services/gateway` | Agent gateway: device enrolment and signed check-ins (Go) |
| `agent` | Endpoint agent skeleton: enrol, store identity, check in (Go; builds for Windows, macOS, Linux) |
| `internal/protocol` | Wire types and request signing shared by agent and gateway |
| `docs/adr` | Architecture decision records |

Not built yet: the web apps, the core API, the AI operator, integrations,
ticketing, detections, and the cloud infrastructure.

## Running the checks

Requires Node 22, pnpm 10, Go 1.23 or later, and a Postgres 16 superuser
connection for the database tests.

```sh
pnpm install
export TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
pnpm typecheck
pnpm test        # policy engine and database isolation tests
pnpm test:go     # gateway and agent
```

## Trying the agent locally

```sh
go run ./services/gateway/cmd/gateway          # prints a one-time enrolment token
go run ./agent/cmd/cyreva-agent -enrol-token <token> -once
```

The development gateway keeps state in memory and serves plain HTTP. It is
not for use outside a developer machine.
