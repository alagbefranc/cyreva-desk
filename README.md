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
| `agent` | Endpoint agent: enrol, store identity, check in, report inventory, carry out a closed list of commands and report each result (Go; builds for Windows, macOS, Linux) |
| `internal/protocol` | Wire types and request signing shared by agent and gateway |
| `docs/adr` | Architecture decision records |

How a change reaches a device: a caller (the AI operator, a technician or a
manager) posts an action request to the API. The policy engine decides. If
the decision is to run it, a command is queued; the gateway hands it to the
device at its next check-in. Irreversible actions wait for a manager's
approval first. The device decides what to do with the command (simulate it,
carry it out, or refuse it) and reports one final result at its following
check-in. The result also acknowledges the command, and only then is it
marked delivered. `GET /v1/clinics/<id>/actions` shows the result as
`resultStatus` and `resultDetail`.

What the audit log records: enrolment token creation, device enrolment,
every action request with the policy decision, approvals and refused
approvals, autonomy changes, the AI kill switch, every hand-over of a command
to a device (`command.sent`, including re-sends), its acknowledgement
(`command.delivered`), the result the device reported (`command.result`),
and commands cancelled by a kill switch
(`command.cancelled_by_kill_switch`, and `command.acknowledged_after_cancel`
if the device had already acted).

Not built yet: `device.wipe` and `device.patch` on the agent (it refuses
both); the Windows helper that locks the user's session; commands signed by
the server; any run of the firewall commands on a real Windows or macOS
machine (see "What the agent does with a command");
access control on the agent's key file
on Windows (see below);
tier 2 actions do not yet lapse when unconfirmed; human sign-in (API callers
use bearer tokens); the web apps, AI operator, integrations, ticketing,
detections and cloud infrastructure.

## Running the checks

Requires Node 22, pnpm 10, Go 1.23 or later, and a Postgres 16 superuser
connection for the database tests. The smoke test also needs `jq`, `curl`
and `psql`.

```sh
pnpm install
export TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
pnpm typecheck
pnpm test        # policy engine and database isolation tests
pnpm test:go     # gateway and agent

# end to end, with the real API, gateway and agent, against an EMPTY database
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/cyreva_smoke scripts/smoke.sh
```

The smoke test listens on 127.0.0.1:18080 (API) and :18443 (gateway); set
`SMOKE_API_PORT` and `SMOKE_GATEWAY_PORT` to change them. Its agent runs in
observe mode, so it changes nothing on the machine. It ends by checking that
both commands reached status `delivered`, that the audit log holds their
`command.delivered` entries, and that the API shows the isolation as
`simulated` and the wipe as `refused`.

The agent's tests include one that loads the isolation rules with the real
`nft` inside a throwaway network namespace. It needs Linux, root, `nft` and
`unshare`, and is skipped without them.

## Running it locally

```sh
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/cyreva_dev
export CYREVA_ALLOW_PRIVILEGED_DB=1     # developer machine only; see below
pnpm --filter @cyreva/db bootstrap      # migrates; prints a clinic ID and three API tokens
pnpm --filter @cyreva/api start         # core API on :8080
go run ./services/gateway/cmd/gateway   # agent gateway on :8443

# as the manager: create an enrolment token, then enrol this machine.
# scripts/smoke.sh shows the full sequence, including an approved wipe.
curl -X POST -H "authorization: Bearer $MANAGER_TOKEN" \
  http://127.0.0.1:8080/v1/clinics/$CLINIC_ID/enrolment-tokens
go run ./agent/cmd/cyreva-agent -enrol-token <token> -once
```

Started like this the agent is in observe mode and changes nothing on your
machine. Do not add `-enforce` on a machine you are not prepared to have
restarted or cut off from the network.

`CYREVA_ALLOW_PRIVILEGED_DB=1` tells the API and the gateway to start even
though `DATABASE_URL` names a privileged database role (a superuser, as
above). Without it they refuse such a role, because it bypasses row-level
security and the gateway's no-table-access restriction. Never set it outside
a developer machine or the smoke test.

The bootstrap script, the plain-HTTP listeners and running services as a
database superuser are for a developer machine only.

### Agent files

The agent keeps two files, by default in the directory it is started from:

| File | Contents |
|---|---|
| `cyreva-identity.json` (`-identity`) | Device ID and the device's private key. Mode 0600; on macOS and Linux the agent refuses to use it if other users can read it. |
| `cyreva-identity.inbox.json` | Next to the identity file, named after it. Command IDs still to be acknowledged and IDs already seen; commands received and not yet run (with their parameters); commands started; results the gateway has not accepted yet. Mode 0600, written atomically. No secrets. |

Because of the inbox file, an agent run with `-once` reports at its next run
the results of what the previous run received, and does not take a re-sent
command as new. The agent sends at most 256 acknowledgements and 64 results
per check-in and carries the rest to the next one.

If the inbox file exists but cannot be read, the agent refuses to start. A
corrupt inbox file is logged and replaced. That also loses the record of
which commands were already run: the gateway hands commands without a
result over again after its lease, and the agent then treats them as new.

### What the agent does with a command

The agent has a closed list of four actions. Everything else is reported as
`refused` with the detail "not supported by this agent version"; that
includes `device.wipe` and `device.patch`, which are not built. There is no
shell and no way to send the agent code: each action is a fixed list of
programs with arguments built by the agent, passed as an argument vector.

| Action | Windows | Linux | macOS |
|---|---|---|---|
| `device.restart` | `shutdown /r /t 60` | `shutdown -r +1` | `shutdown -r +1` |
| `device.lock` | `rundll32.exe user32.dll,LockWorkStation` | `loginctl lock-sessions` | refused |
| `device.isolate` | block rules named `CyrevaIsolation` (`netsh advfirewall`) | one nftables table, `inet cyreva_isolation` | pf anchor `com.apple/cyreva_isolation` |
| `device.release` | deletes the rules with that name | deletes that table | flushes that anchor |

Two modes:

- **Observe** (the default). The agent validates the command, decides, and
  reports `simulated`. It runs nothing and resolves no host names.
- **Enforce** (`-enforce`). The agent carries the command out and reports
  `succeeded` or `failed`.

The agent logs its mode in capitals when it starts. A command with
parameters the action does not accept is `refused` in both modes.

**Isolation ("care-safe containment")** blocks traffic in both directions
except:

- loopback;
- DHCP and DNS, to any server;
- the gateway, taken from the agent's own `-gateway` URL, so the device can
  still check in and be released;
- the entries in the command's `allow` parameter: up to 32 host names,
  IPv4/IPv6 addresses or networks, separated by commas. This is how the
  clinic's EHR and booking system stay reachable. Networks wider than /8
  (IPv4) or /32 (IPv6) are rejected, as is anything that is not a host name,
  address or network.

Host names are resolved once, when the isolation is applied, and the rules
hold the addresses. If a name does not resolve the command fails and nothing
is changed. If a system's address changes later it becomes unreachable until
the device is isolated again. Isolating twice replaces the first isolation.
Release removes only what isolation added, needs no saved state, so it works
after an agent restart, and succeeds on a device that is not isolated. If a
step of an isolation fails, the agent removes the partial rules and reports
`failed`.

**At most once.** A command is written to the inbox file as started before
it runs. If the agent finds a started command without a result when it
starts, it reports `failed` with "interrupted before completion" and does not
run it again; whether the command took effect is then unknown. A command ID
is run at most once even if the gateway sends it again. If the start cannot
be written to disk the command is not run. A result stays in the inbox file
until the gateway has accepted a check-in that carried it. It holds a status
and a short sentence written by the agent, at most 512 bytes, and never the
output of a program.

Limits you should know about:

- **The firewall commands for Windows and macOS have never been run on a
  real machine.** Their generated arguments have unit tests, and nothing
  more. The Linux rules have been loaded with the real `nft` in a network
  namespace, but no test sends traffic through them, on any platform.
- Windows: the rules block TCP, UDP and ICMP to every address that is not
  allowed. Other IP protocols are not blocked. The rules do nothing if
  Windows Firewall is turned off, and the agent does not check that. netsh
  cannot put rules in a firewall group, so the rules share one name instead.
- Windows: an agent installed as a service cannot lock the user's session.
  The lock result says so. This needs a helper in the user's session.
- macOS: the rules only take effect if the main pf rule set evaluates
  `com.apple/*` anchors, which the stock `/etc/pf.conf` does. Release leaves
  pf enabled.
- DNS is allowed to any server, so it remains a possible channel out of an
  isolated device.
- Programs are found through `PATH`, not by absolute path.
- A restart is scheduled 60 seconds ahead and the agent checks in again
  after 10 seconds when it has a result, so the result normally arrives
  first. If it does not, it is reported after the restart.

On Windows neither file is access-restricted yet: file modes do nothing
there and the agent sets no ACL, so any user who can read the directory can
copy the device key. Until that is fixed, install the agent only in a
directory that the service account alone can read.
