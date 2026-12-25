# Cyreva Desk

Cyber defence, device management and IT support for small healthcare
practices, run by an autonomous AI operator that reports to the clinic
manager. See the [design and plan](docs/plans/2026-12-24-cyreva-desk-design.md).

## What is here (Release 0, in progress)

| Path | What it is |
|---|---|
| `packages/policy-engine` | The fixed rule engine that decides whether any requested action may run: tiers, approvals, blast-radius limits, kill switch |
| `packages/db` | Postgres schema, row-level security for tenant isolation, hash-chained audit log, migration runner, development bootstrap |
| `services/api` | Core API: action requests judged by the policy engine, manager approval, command queue, device list, enrolment tokens, kill switch, autonomy grants, support tickets |
| `services/gateway` | Agent gateway: device enrolment, signed check-ins and tickets opened from a clinic computer, backed by Postgres through a role with no table access (Go) |
| `packages/m365` | Microsoft Graph client for the Microsoft 365 connection: app-only tokens per tenant, paging, throttling, the read calls for sync and three account actions. Written without access to Microsoft's documentation and **never run against real Microsoft 365** |
| `services/connector` | Worker that syncs each connected clinic's Microsoft 365 accounts and managed devices and carries out queued account commands, through a database role with no table access. Observe mode unless started with `--enforce` |
| `agent` | Endpoint agent: enrol, store identity, check in, report inventory, carry out a closed list of commands and report each result, open a support ticket (Go; builds for Windows, macOS, Linux) |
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

Account actions (`account.lock`, `account.unlock`,
`account.revoke_sessions`) take the same path up to the queue, but their
target is a user, and the connector, not a device, claims them. See
"Microsoft 365" below.

What the audit log records: enrolment token creation, device enrolment,
every action request with the policy decision, approvals and refused
approvals, autonomy changes, the AI kill switch, every hand-over of a command
to a device (`command.sent`, including re-sends), its acknowledgement
(`command.delivered`), the result the device reported (`command.result`),
and commands cancelled by a kill switch
(`command.cancelled_by_kill_switch`, and `command.acknowledged_after_cancel`
if the device had already acted). For Microsoft 365:
`integration.connect_started`, `integration.consent_received`,
`integration.connect_refused`, `integration.verify_started`,
`integration.sign_in_begun`, `integration.verify_refused`,
`integration.sign_in_verified`,
`integration.confirm_refused`, `integration.connected`,
`integration.disconnected`, `integration.tenant_released`, each sync
(`integration.synced`, counts only, or `integration.sync_failed`), and for
account commands `command.sent`, `command.started`, `command.result`,
`command.late_result`, `command.expired`, `command.result_after_cancel` and,
once, when migration 0007 is applied, `command.cancelled_by_migration`. For tickets: `ticket.opened`,
`ticket.message`, `ticket.status_changed`, `ticket.updated`,
`ticket.assigned` and `ticket.linked`, with ids and sizes and never the
ticket's text.

Not built yet: `device.wipe` and `device.patch` on the agent (it refuses
both); the Windows helper that locks the user's session; commands signed by
the server; any run of the firewall commands on a real Windows or macOS
machine (see "What the agent does with a command");
access control on the agent's key file
on Windows (see below);
tier 2 actions do not yet lapse when unconfirmed; human sign-in (API callers
use bearer tokens); the web apps, AI operator, integrations other than
Microsoft 365, detections and cloud infrastructure. For tickets: email
intake, the tray UI, attachments, SLA timers and alerts, the knowledge base,
notifications, and replies from staff at a clinic computer; the full list is
in [ADR 0008](docs/adr/0008-support-tickets.md). For Microsoft
365: `account.reset_password` and the tier 2 and 3 account actions (the
connector refuses them), a way for an organisation's real owner to dispute
a link made to the wrong clinic, a second check before a newly linked
organisation is acted on, last
sign-in times, and any run against a real tenant; the full list is in
[ADR 0007](docs/adr/0007-microsoft-365-connection.md).

## Running the checks

Requires Node 22, pnpm 10, Go 1.23 or later, and a Postgres 16 superuser
connection for the database tests. The smoke test also needs `jq`, `curl`
and `psql`.

```sh
pnpm install
export TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
pnpm typecheck
pnpm test        # policy engine, database, Graph client, API and connector
pnpm test:go     # gateway and agent

# end to end, with the real API, gateway and agent, against an EMPTY database
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/cyreva_smoke scripts/smoke.sh
```

The smoke test listens on 127.0.0.1:18080 (API) and :18443 (gateway); set
`SMOKE_API_PORT` and `SMOKE_GATEWAY_PORT` to change them. Its agent runs in
observe mode, so it changes nothing on the machine. It ends by checking that
both commands reached status `delivered`, that the audit log holds their
`command.delivered` entries, and that the API shows the isolation as
`simulated` and the wipe as `refused`. Then the agent opens a support
ticket through the gateway, the AI operator's token replies, a technician
adds an internal note, the manager is shown the reply and not the note, and
the ticket is resolved; the test checks that none of the ticket's text is in
the audit log or the service logs. Last, it queues an account lock and
runs the connector once: no clinic is connected to Microsoft 365, so the
connector refuses the command and makes no network request.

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

### Microsoft 365

**Nothing here has been run against real Microsoft 365.** The tests use a
fake Graph in this repository. Read
[ADR 0007](docs/adr/0007-microsoft-365-connection.md) before registering the
app: it lists the Graph permissions and the sign-in endpoints, claims and
role ID (all from memory, to be checked against Microsoft's documentation),
and what the connection flow still does not prove.

Configuration, for the API and the connector alike. No value is ever stored
in the database or logged.

| Variable | Meaning |
|---|---|
| `M365_CLIENT_ID` | Application (client) ID of Cyreva's multi-tenant app registration |
| `M365_CLIENT_CERTIFICATE_FILE` and `M365_CLIENT_CERTIFICATE_KEY_FILE` | PEM certificate and its RSA private key (preferred). Without `_FILE`, the PEM text itself |
| `M365_CLIENT_SECRET_FILE` or `M365_CLIENT_SECRET` | A client secret instead of a certificate. Set one kind only |
| `M365_REDIRECT_URI` | API only: `https://<api host>/v1/integrations/microsoft365/callback`, exactly as registered on the app. The consent and the administrator's sign-in both come back to it. The sign-in link the API hands out is on the same host (`.../microsoft365/sign-in`) and sets a cookie there, so browsers must reach the API under this host |
| `TRUST_PROXY` | API only, optional. Which reverse proxies may name the client's address in `X-Forwarded-For`: a number of proxy hops (1 to 16), or a comma-separated list of proxy addresses or CIDR ranges, for example `10.0.0.0/8,127.0.0.1` (at most 32). Unset: the address is the TCP peer. Refused: `true`, any range wider than /8 (such as `0.0.0.0/0`, `::/0` or `0.0.0.0/1`), and IPv4-mapped IPv6 forms. A hop count is safe only if the API cannot be reached except through those proxies |

With none of the `M365_` variables set, the API starts and its connection
routes answer 503. With some set and others missing or wrong, it refuses to
start; so it does, with a one-line message, on a `TRUST_PROXY` it cannot
read or that is one of the refused values above.

The two browser routes (the sign-in page and the callback) are limited per
client address (20 a minute) and in total (300 a minute), counted in each
API process. The limit is on requests that cannot be anybody's answer: a
request beyond it is answered 429 unless the state or sign-in link it
carries is a live one, which the API looks up with one short database
statement (two connections at most are used for this). A real answer is
therefore not turned away by an ordinary flood of other people's requests,
and what the limit saves is everything else such a request would cost. The
look-ups queue up to 5000 deep; a flood heavy enough to fill that queue
does get a real answer turned away with 429 and its state left unused for
its five minutes (ADR 0007). Behind a reverse proxy,
set `TRUST_PROXY`: without it every caller has the proxy's address and they
all share the allowance of one address, so there is no limit per caller and
once the allowance is used up every well-formed request reaches the
database for that lookup. That is the default, and the API does not refuse
to start in that state: it writes a warning to its log at start when
`M365_REDIRECT_URI` is an `https://` address and `TRUST_PROXY` is unset.

The API's request log holds the method and path of each request and never
the query string, a header or a body, so the callback's `code` and `state`,
the sign-in link's token and the sign-in cookie are not in it. A reverse
proxy in front of the API keeps its own log; configure it the same way, for
`/v1/integrations/microsoft365/callback` and
`/v1/integrations/microsoft365/sign-in`.

A clinic's and a provider's name are shown to the Microsoft administrator
who decides whom to connect to. Migration 0007 limits both to one line of
at most 80 characters without control characters, direction marks and
overrides or other invisible characters (existing names are cleaned when it
is applied, and each changed clinic name is audited as
`clinic.name_normalised_by_migration`); the pages filter them again.

Connecting takes three steps, and neither of the first two connects
anything:

```sh
# 1. start; send consentUrl to the clinic's Microsoft administrator.
#    When they have consented, the status is "unverified": nothing is
#    synced or readable and no account command runs.
curl -X POST -H "authorization: Bearer $MANAGER_TOKEN" \
  http://127.0.0.1:8080/v1/clinics/$CLINIC/integrations/microsoft365/connect

# 2. ask for signInUrl. It is an address of this API, not Microsoft's, and
#    works once, for 15 minutes. A Global Administrator of that same tenant
#    opens it in their own browser: the page names the clinic and provider
#    the link was made for and says what continuing does. "Continue" sets a
#    cookie in that browser and sends it to Microsoft's sign-in; the answer
#    has to come back within 5 minutes, in that same browser, in the query
#    string. Only then are they shown the clinic and provider again and a
#    one-time code (XXXX-XXXX). Still "unverified". An answer presented by
#    any other browser, as a form post, or with the state repeated is used
#    up and shows a failure page that says not to send its address to
#    anyone; one in the fragment is used up if the page's script runs.
curl -X POST -H "authorization: Bearer $MANAGER_TOKEN" \
  http://127.0.0.1:8080/v1/clinics/$CLINIC/integrations/microsoft365/verify

# 3. the clinic's manager (not a technician) submits the code the
#    administrator gave them: within 10 minutes, at most 5 attempts, and
#    while the API session that asked for signInUrl in step 2 is still
#    live (revoking that token, or its expiry, discards the code).
#    Only then is the status "connected".
curl -X POST -H "authorization: Bearer $MANAGER_TOKEN" -H 'content-type: application/json' \
  -d '{"code":"XXXX-XXXX"}' \
  http://127.0.0.1:8080/v1/clinics/$CLINIC/integrations/microsoft365/confirm

# a tenant stays reserved for its clinic, also after a disconnect or a move
# to another tenant; a technician of the clinic's provider can list them, and
# release one the clinic is not connected to
curl -H "authorization: Bearer $TECH_TOKEN" \
  http://127.0.0.1:8080/v1/clinics/$CLINIC/integrations/microsoft365/tenant-reservations
curl -X DELETE -H "authorization: Bearer $TECH_TOKEN" \
  http://127.0.0.1:8080/v1/clinics/$CLINIC/integrations/microsoft365/tenant-reservations/$TENANT

# status, synced accounts and devices, disconnect
curl -H "authorization: Bearer $MANAGER_TOKEN" http://127.0.0.1:8080/v1/clinics/$CLINIC/integrations/microsoft365
curl -H "authorization: Bearer $MANAGER_TOKEN" http://127.0.0.1:8080/v1/clinics/$CLINIC/identity-accounts
curl -H "authorization: Bearer $MANAGER_TOKEN" http://127.0.0.1:8080/v1/clinics/$CLINIC/managed-devices
curl -X DELETE -H "authorization: Bearer $MANAGER_TOKEN" http://127.0.0.1:8080/v1/clinics/$CLINIC/integrations/microsoft365

# the connector; DATABASE_URL must be a login made only to SET ROLE
# cyreva_connector. At start the connector checks a list of things about it
# (attributes, other roles, ADMIN option, privileges on tables and functions
# in schema public, CREATE, ownership) and stops if one is found; what is
# and is not checked is in ADR 0007
DATABASE_URL=postgres://... node --experimental-strip-types services/connector/src/main.ts
```

The connector syncs every `CONNECTOR_SYNC_INTERVAL_SECONDS` (default 900)
and looks for account commands every `CONNECTOR_COMMAND_INTERVAL_SECONDS`
(default 5). `--once` does one pass of each and exits. Without `--enforce`
it is in **observe mode**: it reads from Microsoft 365, reports every account
command as `simulated`, and changes no account. With `--enforce` it carries
out `account.lock`, `account.unlock` and `account.revoke_sessions`. In either
mode:

- It refuses to lock an account that is a direct member of one of five
  directory roles (Global, Privileged Role, Privileged Authentication, User
  and Security Administrator). Other administrator roles, roles held through
  a group and roles a person is only eligible for are **not** seen, and such
  an account can be locked.
- It refuses when the user has no linked Microsoft 365 account or the clinic
  is not connected, and checks both again, under the clinic's lock, just
  before its first write: a clinic that disconnected or changed tenant after
  the command was claimed is not touched.
- It does not carry out a command that has waited more than 15 minutes
  (`platform_settings.account_command_max_age_seconds`); that command is
  cancelled and audited as `command.expired`. Applying migration 0007
  cancels every account command that was queued before it.
- It never runs a command twice, and gives one command at most 60 seconds
  (never more than half of `command_lease_seconds`), retry waits included.
  A command that was started and whose lease still ran out is recorded as
  `failed`, "interrupted before completion". That record can be wrong: the
  action may have taken effect. If the connector process that started it
  reports afterwards, its result replaces the record
  (`command.late_result`) and the stored account follows. If that process
  died, the record stays `failed`, and the stored account's `enabled` flag
  is corrected only by the next sync.
- A lock that disabled the account but could not revoke its sessions is
  recorded as `failed`, and the stored account is marked disabled at once.

The database must be UTF8 (`create database ... encoding 'UTF8'`).

### Support tickets

**Ticket text is untrusted, and it may contain patient information.** A
subject or a message is whatever someone typed at a clinic. Nothing in the
platform treats it as an instruction, a parameter or an approval: opening or
answering a ticket never creates, approves or changes an action, and actions
still go only through `POST /actions` and the policy engine. The text is
never written to the audit log or to a log file. The API returns it only in
fields marked `"untrusted": true`. Whatever reads tickets, the AI operator
included, must handle those fields as data. The rule, the model and what is
not built are in [ADR 0008](docs/adr/0008-support-tickets.md).

```sh
# on the clinic computer (enrolled): open a ticket. With "-" the text is read
# from standard input, subject on the first line, so that it does not show in
# the process list. Prints "ticket #<number> opened".
printf 'Label printer will not print\nIt stopped after lunch.\n' \
  | go run ./agent/cmd/cyreva-agent ticket -subject - -details -

T=http://127.0.0.1:8080/v1/clinics/$CLINIC_ID/tickets
curl -H "authorization: Bearer $AI_TOKEN" "$T?status=open"            # list; filters below
curl -H "authorization: Bearer $AI_TOKEN" $T/$TICKET                  # one ticket, its messages and links
curl -X POST -H "authorization: Bearer $MANAGER_TOKEN" -H 'content-type: application/json' $T \
  -d '{"subject":"New starter needs a login","details":"Starts Monday.","category":"access"}'
curl -X POST -H "authorization: Bearer $AI_TOKEN" -H 'content-type: application/json' $T/$TICKET/messages \
  -d '{"body":"Done. Please try again."}'                             # "visibility":"internal" for a note
curl -X PATCH -H "authorization: Bearer $AI_TOKEN" -H 'content-type: application/json' $T/$TICKET \
  -d '{"status":"resolved"}'                                          # also priority, category, securityFlag
curl -X PUT -H "authorization: Bearer $TECH_TOKEN" -H 'content-type: application/json' $T/$TICKET/assignee \
  -d '{"assignedTo":"technician:tech-1"}'                             # tech-1: the principal id of a live technician token
curl -X POST -H "authorization: Bearer $AI_TOKEN" -H 'content-type: application/json' $T/$TICKET/links \
  -d "{\"actionRequestId\":\"$ACTION_ID\"}"
```

Rules:

- A manager sees and writes only their own clinic's tickets and is never
  sent an internal note. Technicians and the AI operator work in the clinics
  of their provider. Only they may write internal notes and assign tickets.
- Statuses: `open`, `waiting_on_staff`, `waiting_on_cyreva`, `resolved`,
  `closed`. Changes follow one fixed table (ADR 0008); anything else is 409.
  A closed ticket is reopened only by a new public message from the clinic.
  A reply from the clinic also reopens a ticket that is resolved or waiting
  on staff.
- `firstResponseAt` is set by the first public reply from a technician or
  the AI operator; `resolvedAt` when the ticket is resolved.
- List filters: `status`, `category`, `priority`, `securityFlag`,
  `assignedTo`, `deviceId`, `limit` (at most 100), `beforeNumber`. There is
  no search over ticket text.
- Limits: subject 200 characters on one line; a message 8000 bytes; a device
  may open 5 tickets an hour (`platform_settings.agent_tickets_per_hour`);
  four ticket writes in flight per clinic, then 429.
- Text: a subject may not contain control characters (U+0000-001F,
  U+007F-009F), the line and paragraph separators (U+2028, U+2029) or the
  bidirectional embedding, override and isolate controls (U+202A-202E,
  U+2066-2069), and must contain at least one character that shows. A
  message refuses the same characters, except that tab and line feed (and
  carriage return before a line feed) are allowed. The agent, the gateway,
  the API and the database apply the same rule, tested from one list
  (ADR 0008, "Text rules").
- `assignedTo` is `technician:<id>` or `ai_operator:<id>` for a principal
  with a live API token of the clinic's provider, or null. Anything else is
  400.
- The gateway's ticket route takes `nonce`, `subject` and `details` and
  refuses any other, repeated or differently-cased member with 400.
- Busy answers: every audited request of a clinic (check-ins, device
  tickets, enrolments, action requests, approvals, kill switch, autonomy,
  enrolment tokens, ticket writes) takes that clinic's audit lock first and
  runs one at a time (ADR 0008, "Lock order"). One that cannot get a lock in
  5 seconds is answered 503 with `Retry-After` (1 second from the API, 5
  from the gateway) and has written nothing, with one exception, the kill
  switch:
  - Turning the kill switch **on** is two steps. The first sets the switch
    and commits. The second cancels the AI's undelivered commands and writes
    the audit entry; it is tried up to five times, so with the clinic's
    audit lock stuck the answer comes after about 26 seconds. That answer is
    503 (or 429 if four kill switch calls for the clinic are already in
    progress) with `"on": true, "cancelPending": true` in the body: the
    switch **is on**, the commands are not cancelled yet and there is no
    audit entry yet. Send the request again to finish. Meanwhile no check-in
    hands over an AI command, because the gateway reads the switch itself. A
    503 without `"on": true` means the switch was not set by this request.
    Turning it off is one transaction; it is also tried five times, and its
    503 has changed nothing.
  - A gateway 503 always means nothing was written: the same signed request,
    or the same enrolment token, can be sent again. A request waits at most
    15 seconds for its turn; once its call is in the database the gateway
    waits for the database's own answer (a lock wait ends after 5 seconds, a
    call after 12), so an answer can take up to 27 seconds.
  - An API transaction that is 15 seconds old starts no further statement
    and is not committed: 503, rolled back.
- Shares, so that one clinic's stuck lock does not take a whole connection
  pool (ADR 0008 has the numbers and what they do not cover). Gateway: at
  most two check-ins and tickets and one enrolment of a clinic are in the
  database at a time; at most four waiting or running requests per device;
  an enrolment whose token is unknown, expired or used is refused before it
  waits for anything; and one source address may make 30 enrolment requests
  a minute; beyond that a request is answered 429 unless its token is a
  live one (looked up two at a time), so callers who share an address
  cannot stop each other enrolling. Behind a reverse proxy every caller
  shares one address until the proxy is named, and the gateway logs a
  warning at start when it is not. The address is the connection's unless
  `GATEWAY_TRUSTED_PROXIES` (a comma-separated list of proxy addresses or
  CIDR ranges, none wider than /8) names the reverse proxy in front of the
  gateway. API: per clinic, four decisions, four ticket writes, four
  enrolment-token or autonomy changes and four kill switch steps in
  progress, then 429; at most eight handler connections per clinic, and two
  of the kill switch's four.
- A ticket opened on a clinic computer is signed with the device key like a
  check-in, linked to the device and to its assigned user, and recorded as
  written by `staff`, `device:<id>`: the platform knows the computer, not
  the person at it.

Nobody is notified of a ticket or a reply yet, and nothing answers tickets:
the AI operator is not built.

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
