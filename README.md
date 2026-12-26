# Cyreva Desk

Cyber defence, device management and IT support for small healthcare
practices, run by an autonomous AI operator that reports to the clinic
manager. See the [design and plan](docs/plans/2026-12-24-cyreva-desk-design.md).

## What is here (Release 0, in progress)

| Path | What it is |
|---|---|
| `packages/policy-engine` | The fixed rule engine that decides whether any requested action may run: tiers, approvals, blast-radius limits, kill switch |
| `packages/db` | Postgres schema, row-level security for tenant isolation, hash-chained audit log, migration runner, development bootstrap |
| `services/api` | Core API: action requests judged by the policy engine, manager approval, command queue, device list, enrolment tokens, kill switch, autonomy grants, support tickets, alerts and the responder that isolates a device whose decoy was touched and revokes the sessions of a Microsoft 365 account that looks taken over |
| `services/gateway` | Agent gateway: device enrolment, signed check-ins, tickets opened from a clinic computer and alerts a device reports, backed by Postgres through a role with no table access (Go) |
| `packages/m365` | Microsoft Graph client for the Microsoft 365 connection: app-only tokens per tenant, paging, throttling, the read calls for sync, three account actions, and the reads and rules of account takeover detection (sign-ins, inbox rules, application consents). Written without access to Microsoft's documentation and **never run against real Microsoft 365** |
| `services/connector` | Worker that syncs each connected clinic's Microsoft 365 accounts and managed devices carries out queued account commands, and reads each tenant's account takeover signals, through a database role with no table access. Observe mode unless started with `--enforce` (reading signals changes nothing and runs in both modes) |
| `services/operator` | The AI operator, first slice: a separate process that talks only to the API, with the `ai_operator` token (no database login, no Graph, no gateway). It works on open alerts (an assessment, at most the one containment action the alert's kind allows, an incident notice for the manager), on support tickets (a reply, or a hand-over to a person). The daily brief is written by the API's own code, without a model. The model is behind an interface; every test runs against a scripted fake, and the adapter for the Claude API has **never sent a request** |
| `apps/portal` | The clinic manager's web portal, first slice: six screens over the API (requests waiting for a decision, alerts, computers, help requests, updates, safety settings), served by a small server that holds no secret, no session and no database connection. **Its sign-in is a development one: a pasted API token.** See "The manager portal" below |
| `agent` | Endpoint agent: enrol, store identity, check in, report inventory, carry out a closed list of commands and report each result, open a support ticket, place and watch decoy files and report a touched one as an alert (Go; builds for Windows, macOS, Linux) |
| `internal/protocol` | Wire types and request signing shared by agent and gateway |
| `docs/adr` | Architecture decision records |

How a change reaches a device: a caller (the AI operator, a technician or a
manager) posts an action request to the API. The policy engine decides. If
the decision is to run it and the action has an executor (the agent for a
device action, the Microsoft 365 connector for three account actions), a
command is queued; the gateway hands it to the
device at its next check-in. Irreversible actions wait for a manager's
approval first. An action with no executor (a report to the regulator, a
deletion of data or of an account, a message action) queues no command: an
approval of one is recorded as `approved_not_run`. The device decides what to do with the command (simulate it,
carry it out, or refuse it) and reports one final result at its following
check-in. The result also acknowledges the command, and only then is it
marked delivered. `GET /v1/clinics/<id>/actions` shows the result as
`resultStatus` and `resultDetail`. The detail is the device's (or the
connector's) own words about the result, so it is returned marked, as
`{"untrusted": true, "text": "..."}`, or `null` when there is none: text to
show, never an instruction.

Account actions (`account.lock`, `account.unlock`,
`account.revoke_sessions`) take the same path up to the queue, but their
target is a user, and the connector, not a device, claims them. See
"Microsoft 365" below.

What the audit log records: enrolment token creation, device enrolment,
every action request with the policy decision, approvals and refused
approvals, a manager's refusal of a waiting request (`action.declined`),
autonomy changes, the AI kill switch, every hand-over of a command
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
ticket's text. For alerts: `alert.reported`, `alert.response`,
`alert.response_result`, `alert.dismissed`, `alert.closed` and
`isolation_allowlist.changed`, with ids, kind, severity, outcome and counts
and never what the device wrote in the alert. For account alerts
(ADR 0010) the same events name the account instead of a device,
`alert.reported` comes from the connector, and there are
`account_alerts.capped` (a count) and `account_signals.poll_failed`; none
holds a rule name, an application name, a place or an address. For the same reason the
`command.result` entry of an isolation that detection requested holds the
size of the device's result text (`detail_bytes`) and not the text.

Not built yet: `device.wipe` and `device.patch` on the agent (it refuses
both); the Windows helper that locks the user's session; commands signed by
the server; any run of the firewall commands on a real Windows or macOS
machine (see "What the agent does with a command");
access control on the agent's key file
on Windows (see below);
tier 2 actions do not yet lapse when unconfirmed; an executor for any
clinic-level action, any message action or any account action but the
connector's three (the API records the decision and queues nothing for
them); human sign-in (API callers
use bearer tokens; the manager portal's sign-in is a pasted token); the
technician console and every web app but the first slice of the manager
portal; any run of the AI operator with a real
model (its reply quality, assessment quality and resistance to instructions
hidden in clinic text are unmeasured; see
[ADR 0011](docs/adr/0011-ai-operator.md)), integrations other than
Microsoft 365, detections other than decoy files (which notice a decoy
being changed, deleted, renamed or replaced, and **not** one being read or
copied; see [ADR 0009](docs/adr/0009-alerts-and-decoys.md)) and the four
account takeover signals (built against a stand-in for Microsoft Graph and
never run against a real tenant; see
[ADR 0010](docs/adr/0010-account-takeover-detection.md)), notifications of
any kind (an alert left for a person is only in the alert list), and cloud
infrastructure. For tickets: email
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
pnpm test        # policy engine, database, Graph client, API, connector, AI operator, and the portal's unit tests
pnpm test:go     # gateway and agent

# the manager portal end to end: a real API process on a database of its own, the
# real portal server, and Chromium (needs Playwright, see "The manager portal")
CYREVA_ALLOW_PRIVILEGED_DB=1 pnpm --filter @cyreva/portal e2e

# end to end, with the real API, gateway and agent, against an EMPTY database
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/cyreva_smoke scripts/smoke.sh
```

The smoke test listens on 127.0.0.1:18080 (API), :18443 (gateway) and
:18081 (manager portal); set `SMOKE_API_PORT`, `SMOKE_GATEWAY_PORT` and
`SMOKE_PORTAL_PORT` to change them. It builds and starts the portal beside
the API and checks that its page carries the Content-Security-Policy, that
a manager's token reaches `GET /v1/me` through it, that a route which is not
a manager's (`POST enrolment-tokens`) is 404 there, and that a manager can
refuse a waiting wipe through it, after which no command exists for it. Its agent runs in
observe mode, so it changes nothing on the machine. It ends by checking that
both commands reached status `delivered`, that the audit log holds their
`command.delivered` entries, and that the API shows the isolation as
`simulated` and the wipe as `refused`. It also has a manager approve a
report to the regulator, which nothing can carry out: the approval is on
record, the request is `approved_not_run` and no command exists for it
(see "API changes that came with the portal"). Before that it shows that the AI
operator's token reads nothing until a technician switches the operator on
for the clinic, and that an action it asks for with no alert behind it is
refused. Then the agent opens a support ticket through the gateway, and the
AI operator runs as its own process with the fake model
(`CYREVA_OPERATOR_MODEL_KIND=fake`: no model provider is contacted) and
hands the ticket to a person with internal notes; a technician replies and
adds a note, the manager is shown the reply and no internal note, and
the ticket is resolved; the test checks that none of the ticket's text is in
the audit log or the service logs. Last, it queues an account lock and
runs the connector once: no clinic is connected to Microsoft 365, so the
connector refuses the command and makes no network request. Then the
decoys: a second device runs the agent the way a service does, one of its
decoy files is overwritten, and the test follows the alert, the isolate
requested by `detection:decoy`, its delivery within seconds and the
`simulated` result, after which the alert is `open` again and not
`contained`. A technician then releases that device, and the next decoy
overwritten on it is a new alert with a second isolate, and a further
change to the decoy that was already changed is reported as well. A further
device has one decoy's modification time moved 35
times and the decoy then overwritten: one `low` report for the touches, and
the overwrite still raises that alert to `high` and gets its isolate. Last,
with the kill switch on, two decoys of a third device are
deleted and renamed: one alert at `critical`, marked with why nothing was
done, and no command for that device.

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

### The manager portal

`apps/portal` is the first slice of the clinic manager's web portal
([ADR 0012](docs/adr/0012-manager-portal.md)).

```sh
pnpm --filter @cyreva/portal build      # compiles the client to apps/portal/dist/client
pnpm --filter @cyreva/portal start      # http://127.0.0.1:8081, talking to the API on :8080
```

Open http://127.0.0.1:8081 and paste the **manager** token the bootstrap
script printed. Settings, all optional: `PORTAL_PORT` (8081), `HOST`
(127.0.0.1), `PORTAL_API_URL` (`http://127.0.0.1:8080`; must be https, or
http on a loopback address) and `PORTAL_ORIGIN` (the address browsers use
for the portal; `http://127.0.0.1:<port>` unless set).

What a manager can do in it:

| Screen | What it shows and does |
|---|---|
| Waiting for you | Requests that wait for a manager's decision: every tier 3 action a technician or manager asks for (`device.wipe`, `account.delete`, `account.offboard_permanent`, `data.delete`, `breach.notify_regulator`, `breach.notify_individuals`). An approved wipe is sent to the computer's agent, which refuses it in this version; the other five have no executor at all, so an approval of one is recorded and nothing is sent anywhere (`executable: false`, see below). The card shows the action, the target by name and full id, every parameter, and what approving would do. For an action nothing can carry out it says instead "Cyreva Desk cannot carry this out yet. Approving only records your decision"; for a wipe it adds that the program on the computer will refuse. Before a dialog opens the request is read again: if it is gone, or its action, target, parameters or the target's name differ from the card, the page says "This request changed" and stops. **Approve** then shows the request as just read, with a box to tick; **Refuse** shows the request and what refusing means ("The computer will not be erased…"), without the warning about approving. What is sent is exactly the action, target and parameters that were shown. While a decision is on its way the card says so and its buttons do nothing. A decision that gets no definite answer (the portal's 15-second limit, a broken connection, a 5xx) is reported as "We could not confirm whether your decision went through", never as "nothing was changed", and both lists are read again. The newest 100 waiting requests are shown, with a count of the rest and "Show older requests". Below: decided requests, asked of the API by themselves ten at a time, each with its settings, the manager's decision and its time, and what became of it as the API reports it |
| Alerts | Alerts that are not closed (open, being handled, contained), the most serious first and then the newest, with severity in words: the first 100 of each status, a line saying how many are not shown, and "Show older alerts". One alert with what was reported; what was done about it, which begins with what has actually happened so far ("Nothing has been done yet. The request is waiting for the computer to check in.", "It did not work…", "Practice run only. Nothing was changed.") and the computer's state now, and only then what was decided; and the notice written about it |
| Computers | Enrolled computers; whether Cyreva Desk has cut each off from the network ("Not cut off by Cyreva Desk" is not an all-clear and is not drawn as one); when it was last seen, with "Has never reported" or "Not heard from for N days" for a computer silent for two days or more; what it reported about itself |
| Help requests | The clinic's tickets and their public messages; open a request; reply |
| Updates | Daily summaries (written by the platform) and security notices (platform facts, and the AI operator's assessment in a labelled block) |
| Safety settings | The kill switch ("Stop all automatic actions": one click to stop, a question before allowing again), whether the AI operator is on (read-only), and the list of what a cut-off computer may still reach, edited with a review step. The list is read again when the review is asked for and once more before the save, and the save names the version it was based on: if someone else changed the list meanwhile, nothing is saved, the page says so, shows the current list and keeps what was typed |

On every screen: a banner while automatic actions are stopped, for the
clinic or by Cyreva for everyone. Each list refreshes every 30 seconds
while the tab is visible, except a list that holds the keyboard focus or
sits under an open dialog or editor; a refresh that brings nothing new
redraws nothing, and one that does puts the focus and any opened details
back. An answer the page cannot read is shown as that, never as an empty
list, and entries it cannot read are counted on the page. What is still
wrong or missing is listed under "Known limits" in ADR 0012.

**The sign-in is a development sign-in, not a product sign-in.** It is
this, and no more:

- The manager pastes a long-lived API bearer token, issued by the bootstrap
  script (or `issueApiToken`). There is no password, no second factor, no
  single sign-on, and no identity beyond the user the token was issued for.
- The token is kept in one variable in the page's memory: not in a cookie,
  not in `localStorage` or `sessionStorage`, never in a URL. A reload, a
  closed tab, "Sign out", a 401 from the API or 15 minutes without input
  clears it, and the next visit asks for it again. When a sign-in ends by
  itself (a 401, the 15 minutes), the screen the manager was on and what
  they had typed into "Ask for help" are kept in the page's memory, and
  only there: the same manager signing in again in that tab gets both
  back; anyone else, or a reload, gets neither.
- "Sign out" only clears the tab. The token stays valid until it is
  revoked in the database; there is no server-side session, no list of
  sessions, and no revocation from the portal.
- Any script that ran in the page could use the token. The page's
  Content-Security-Policy (no inline script, nothing from another origin,
  Trusted Types) and the way the client builds the page (text nodes only)
  are there so that none does.
- It runs over plain HTTP on a loopback address. It must not be exposed to
  a network like this.

Before any clinic uses it, this must be replaced by single sign-on
(Microsoft or Google) or passkeys with mandatory multi-factor
authentication, a server-held session in a `__Host-` cookie with CSRF
protection, short-lived API credentials minted per session and revoked on
sign-out, and TLS with HSTS (ADR 0012, "Before a pilot").

How text is treated: everything the API marks as untrusted (computer names
and facts, ticket text, alert detail, result text, the clinic's and users'
names) and everything a model wrote is put on the page as text and nothing
else; never as HTML and never as a link. Text a model wrote sits in a
bordered block headed "Written by the AI assistant. Check before acting on
it."

The portal server forwards only the routes these screens use. Of what the
browser sent it passes on the `Authorization` header, `content-type`,
`accept` and the request body, and nothing else (no cookie is ever read,
set or forwarded). A technician's, the AI operator's or the connector's
route is a 404 at the portal. The API remains the tenancy boundary: the
portal adds nothing to what a manager's token may see. The portal server
does not check whose token it forwards: a technician's or the AI
operator's token works through it on the routes it allows, exactly as it
does against the API itself. Only the sign-in screen refuses a token that
is not a manager's (ADR 0012, decision 2).

API changes that came with the portal (migrations 0012 and 0013):

| Route | What it does |
|---|---|
| `GET /v1/me` | Who the token is: `kind`, `principalId`, `clinicId`, `providerId`, and for a manager the clinic (`id`, `name`) and the user (`displayName`, `role`, `status`); names are marked untrusted |
| `GET /v1/clinics/<id>/ai-kill-switch` | `{on, platformOn}`: the clinic's switch and the platform's. Technician or manager |
| `POST /v1/clinics/<id>/actions/<id>/approve` | Unchanged in what it checks. What follows an approval now depends on whether a command for the action has anywhere to go: if so (`device.wipe`, which goes to the agent) the request is `dispatched` and its command queued, as before; if not (`account.delete`, `account.offboard_permanent`, `data.delete`, `breach.notify_regulator`, `breach.notify_individuals`) the approval is recorded (`action_approvals`, audit `action.approved` with `executable: false, command_queued: false`), the request becomes `approved_not_run`, and **no command is queued**. The answer is `{id, status, executable}` |
| `POST /v1/clinics/<id>/actions/<id>/decline` | A manager refuses a request that waits for approval. Same body as approve (`action`, `targetId`, `params`), taken under the same locks in the same order, with the same echo check and the same check that the decider is an active manager of the clinic; a body that does not match is 409 and audited as `action.approval_refused`. Unlike approve, the policy engine is not consulted (declining runs nothing) and a manager may decline a request they made themselves. The request becomes `declined`, which is final: no command is ever made for it. Audited as `action.declined` |
| `POST /v1/clinics/<id>/actions` | The answer now carries `executable`. A request the policy lets run at once (`outcome: execute`) for an action with no executor (`message.*`, `clinic.change_policy`, `account.reset_password`, `account.disable_extended`) is recorded with status `not_run` and queues no command; before, it was `dispatched` with a command nobody would collect |
| `GET /v1/clinics/<id>/actions` | Newest first by when asked (`status=decided`: by when decided, latest first), in pages: `?limit=` (100 when absent; a value outside 1 to 100 is clamped to that range) and `?after=<id of the last row of the page before>`. `?status=` takes one status (`dispatched`, `pending_approval`, `not_run`, `cancelled`, `completed`, `failed`, `declined`, `approved_not_run`) or `decided`: every request that needed a manager's decision and no longer waits for it. The answer is `{actions, total, hasMore, nextAfter}`; `total` counts what matches the status on every page. Each row has `executable` (whether a command for the action has anywhere to go: true for every device action, which the agent takes, and for the connector's `account.revoke_sessions`, `account.lock`, `account.unlock`; false for everything else), `executor` (`agent`, `connector` or null), `supported` (whether that executor carries the action out in this version: true for the agent's `device.restart`, `device.lock`, `device.isolate`, `device.release` and the connector's three; false for `device.wipe` and `device.patch`, which the agent answers with `refused`), `decision` (`approved`, `declined` or null) with `decidedAt`, and `target: {kind, name}`. The name (a computer's hostname, a staff member's display name, the clinic's name; marked untrusted) is given to a manager and a technician and is `null` for the AI operator |
| `GET /v1/clinics/<id>/alerts` | Ordered by severity (critical first), then newest first, so that a list longer than a page never cuts a critical alert in favour of newer low ones. Pages with `?limit=` (50 when absent; a value outside 1 to 100 is clamped to that range) and `?after=<id of the last alert of the page before>`; the answer is `{alerts, total, hasMore, nextAfter}` |
| `GET` and `PUT /v1/clinics/<id>/isolation-allow-list` | `GET` returns `version` (0 while no list is set; the database adds one at each change). `PUT` takes an optional `basedOnVersion`: when it is not the current version the answer is 409 `{error, code: "allow_list_changed", version}` and nothing is written. Without it a save replaces the list as before. The answer to a save carries `version`, `setBy` and `setAt` |

A device can no longer enrol under a name that is not one line of text: the
gateway answers 400 to a hostname with a control character (every line break
and tab is one) or a Unicode line or paragraph separator, and the database
refuses the same on any insert into `devices` and any change of a hostname
(`CY028`, migration 0013). A device that already has such a name keeps
working and keeps its name.

Every API response now carries `cache-control: no-store` unless a route set
its own. The API still sends no CORS headers: the portal is served from its
own origin and calls the API from its server, not from the browser.

Playwright, which the end-to-end tests drive Chromium with, is deliberately
not in `package.json` or the lockfile. The tests load it with `require`,
so it is found through `NODE_PATH`. CI installs version 1.63.0 for its
`portal-e2e` job only; locally:

```sh
npm install --prefix /tmp/pw --no-save playwright@1.63.0 && npx --prefix /tmp/pw playwright install chromium
NODE_PATH=/tmp/pw/node_modules CYREVA_ALLOW_PRIVILEGED_DB=1 \
  TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres pnpm --filter @cyreva/portal e2e
```

Not built: **real sign-in** (above), **notifications** of any kind (a
manager learns of an alert, a waiting request or a reply only by opening
the portal; nothing is sent by email, text message or push), the
**technician console** (Cyreva's own staff still work through the API
directly), dismissing or closing an alert, resolving a ticket, switching
the AI operator off, the Microsoft 365 screens, sign-in for staff who are
not managers, French, and any accessibility audit beyond the keyboard and
structure tests in `apps/portal/e2e`. Dates are shown in the browser's
time zone: the API does not yet say which time zone a clinic is in.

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
#    any other browser, as a form post, or in a request that names more
#    than one state (every state it names, wherever it stands) is used up
#    and shows a failure page that says not to send its address to anyone;
#    one in the fragment is used up if the page's script runs. A request
#    too large to be read (an address over 16 KB, a form over 64 KB) is
#    refused unread and uses nothing up.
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
  a minute. Beyond that a request is answered 429 unless it is a complete,
  signed enrolment whose token is a live one: its body must arrive within
  two seconds, an unsigned or malformed request is refused without the
  database being asked, and the tokens of the rest are looked up up to 64
  to a database round trip, on two connections (a quarter of the pool if
  that is more). A signed request can be sent again without signing it
  again, so what is counted is the question (this token with this key), not
  the request: copies of one request share one look-up, a question just
  answered "not a live token" is answered the same from memory for 30
  seconds (the last 65,536 such questions are remembered), one token
  holds at most four of the 1,024 places in the queue, and one source
  address (an IPv6 /64) at most 128 of them, waiting or being asked. A
  flood from one address therefore takes no place from **another** address,
  and a replay does not stop the callers behind the **same** address
  enrolling. Single 16-second runs with the real gateway on Postgres 20 ms
  away, 2,000 connections from one 4-core machine that also ran the
  gateway (examples, not safe rates; ADR 0008 has the tables): with a flood
  from one address that signs a new request for every send (22,800 a
  second), six of six enrolments with live tokens from another address
  were served, in 342 to 814 ms; before the share per address, three of
  six. With one signed request replayed (95,700 a second), or 5,000
  different ones in turn, eight of eight from the flood's own address were
  served. **What is not stopped, and blocks a pilot:** a sender that signs
  a new request with a made-up token for every send (one core, about 9,000
  a second, no preparation) shuts out real enrolments from **its own**
  address that are over the 30 a minute: 9 of 9 were served at 2,000 and
  4,000 such requests a second, 6 of 9 at 6,000, 3 of 9 at 9,000 and 1 of
  9 at 22,800. The others got a 429: within a millisecond or two with the
  flood held to 9,000 a second, after 27 to 180 ms in two review runs with
  the flood not held (they are answered at once, too, with the database
  unreachable). An enrolment from another address is served but slower
  under the flood (342 to 814 ms above; 66 to 112 ms without a flood in a
  review run). Eight addresses flooding at once fill the queue
  for every address. **For IPv6 an "address" is a /64, and eight /64s fit
  inside one ordinary subscriber allocation (a /56 is 256 of them):** in a
  review run a flood through nine /64s of one /56 had three of six
  over-limit enrolments from an unrelated address answered 429. So the
  protection between addresses holds against one IPv4 address or one /64,
  not against one IPv6 customer. Closing both needs enrolment tokens the
  gateway can check without the database, which are not built (ADR 0008,
  "Before a pilot").
  Behind a reverse proxy every caller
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

Nobody is notified of a ticket or a reply yet. The AI operator answers or
hands over tickets where a clinic has it switched on (see "The AI operator"
below); with its token it may post a message (at most 2000 characters
public, 1000 internal, no links), set a ticket to `waiting_on_staff` or
`waiting_on_cyreva`, and assign a ticket to itself or to nobody, each only
while it holds a running task for that ticket. It cannot open, resolve,
close, re-prioritise or link a ticket.

### Alerts and decoys

The first defence layer: the agent places decoy files and reports when one
is changed, deleted, renamed or replaced, and the platform isolates that
device, keeping the clinic's care-safe allow-list reachable. What is built,
what is true about it and what is not are in
[ADR 0009](docs/adr/0009-alerts-and-decoys.md). **A decoy being read or
copied is not noticed**: the agent compares each file with what it wrote
every two seconds, which shows what was done to a file and not who opened
it. It catches ransomware encrypting or renaming files; it does not catch
someone quietly taking a copy.

```sh
A=http://127.0.0.1:8080/v1/clinics/$CLINIC_ID

# once per clinic, by a technician or manager: what an isolated computer may
# still reach (the EHR, the phone system). Without a list on record no
# automatic isolation is requested for the clinic.
curl -X PUT $A/isolation-allow-list -H "authorization: Bearer $TECH_TOKEN" \
  -H 'content-type: application/json' -d '{"allow":["ehr.example.test","10.20.0.0/16"]}'
# by a technician: let device.isolate run automatically for this clinic.
# Without it the response is decided and recorded, and nothing runs (shadow mode).
curl -X PUT $A/autonomy/device.isolate -H "authorization: Bearer $TECH_TOKEN" \
  -H 'content-type: application/json' -d '{"granted":true}'

# list and read (manager, technician, AI operator)
curl "$A/alerts?status=open" -H "authorization: Bearer $MANAGER_TOKEN"
curl $A/alerts/$ALERT_ID -H "authorization: Bearer $MANAGER_TOKEN"
# dismiss or close with a reason (manager or technician, not the AI operator)
curl -X POST $A/alerts/$ALERT_ID/dismiss -H "authorization: Bearer $MANAGER_TOKEN" \
  -H 'content-type: application/json' -d '{"reason":"Opened by mistake; checked with the front desk."}'
```

- A device reports with a signed `POST /v1/alerts` to the gateway: kind
  (`decoy.touched`), severity, a dedup key and a small detail with a closed
  list of fields. The alert is recorded for the device that signed it; there
  is no way to name another. The same key again within an hour raises a
  counter instead of making a new alert, except on a contained alert whose
  device has been released or is about to be: then it is a new alert.
  Text in the detail is one line of visible text: control characters,
  direction marks and overrides, invisible characters and U+FFFD are
  refused (the list is in ADR 0009).
- A device has two allowances an hour. Reports at `high` or `critical` that
  make a new alert or raise an alert's severity draw on the urgent one, 10 by
  default (`platform_settings.agent_urgent_alerts_per_hour`). Every other
  report, repeats included, draws on the general one, 30 by default
  (`agent_alerts_per_hour`). Thirty reports that lead to nothing therefore
  do not hold back the one that should isolate the device. An urgent report
  takes a general place when its own allowance is used up, so a device makes
  at most 40 accepted reports an hour.
- One fixed rule: `decoy.touched` at `high` or `critical` leads to a
  `device.isolate` request for that device, made as `detection:decoy`.
  Lower severities are recorded and wait for a person.
- That request goes through the same decision as every other action.
  Detection counts as automatic, like the AI operator: the clinic or global
  **kill switch stops it** and withdraws its undelivered commands; without
  an autonomy grant it is in shadow mode; it shares the blast radius of five
  devices a clinic an hour. When the response is held back the alert stays
  `open` and says why (`response.outcome`, `response.reason`).
- When it runs, the alert is `responding`, and `contained` once the device
  reports the isolation as succeeded. An agent in observe mode reports
  `simulated`: the alert goes back to `open` with `response.result:
  "simulated"` and is not called contained.
- While a device's isolation is under way or in place, its further alerts
  join it: no second request, and an alert that joins an isolation already
  done is `contained` at once. An alert joins only an isolation that will
  stay in place. If a release of the device is queued or with the device,
  the alert gets a fresh isolate request instead, decided like any other,
  and the device receives it after the release.
- `contained` records that the device reported an isolation done. It does
  not say the device is isolated now: a person may release it afterwards.
  Each alert is returned with `deviceIsolated`, the platform's isolation
  flag for its device as it is at the time of reading.
- A device whose isolation did not hold (it reported `failed`, `refused` or
  `simulated`, the last being every agent in observe mode) gets a new
  isolate request for each new alert it raises: one request per alert, not
  one per device. One response per alert however many API processes run the
  responder.
- The alert's `detail`, `lastDetail` (what the latest repeat of the alert
  said, `null` when it was reported once; the reports in between are only
  counted) and `dedupKey` are returned marked
  `"untrusted": true`: a compromised device writes them. Nothing reads them
  to decide anything, and they are never written to a log or the audit log.
  The linked action's `resultDetail` is the device's text too and is marked
  the same way. So are a device's `hostname` and the value of each of its
  `facts` in `GET /devices`
  (`"hostname": {"untrusted": true, "text": "..."}`,
  `"facts": {"os.version": {"untrusted": true, "text": "..."}}`), for every
  caller: the device chose them, and the AI operator reads that list. The
  fact names are not the device's choice: the gateway keeps a fact only
  under one of the eleven names the agent sends and drops any other (ADR
  0009).
- Dismissing or closing an alert does not release a device. Releasing is
  `device.release`, requested by a person.
- The responder runs inside the API process, about once a second.
  `ALERT_RESPONDER=off` turns it off for a process.

Nobody is notified of an alert or an isolation yet.

On the device:

```sh
# decoys are on by default, in observe mode too (reporting changes nothing).
# -decoy-dir adds a directory on this computer's own disk: a touch there can
# get this computer isolated. -decoy-shared-dir adds a folder other computers
# can write to (a network share): a touch there is recorded at medium and
# isolates nobody, because it may have been done from another computer.
# Seven directories at most over both flags (an eighth is an error and the
# agent does not start); give each directory's real path, not a symbolic
# link or a path that goes through one;
# -decoy-interval sets how often the files are looked at (default 2s);
# -no-decoys turns them off
cyreva-agent -decoy-dir /home/frontdesk/Documents -decoy-shared-dir /srv/clinic/shared
# delete the decoys (only files still exactly as the agent wrote them) and
# place none until told otherwise; safe while the agent runs. Run it as the
# account the agent runs as
cyreva-agent decoys remove
cyreva-agent decoys plant
```

- Three decoys per directory: `Patient_Export.csv`, `Passwords.txt` and
  `Insurance_Claims_Backup.csv`. Each is a few hundred bytes of random hex
  made on the machine under a first line that says it is a Cyreva Desk
  security decoy holding no real data. No names, no dates, no working
  password.
- Beside them the agent makes one empty directory, `.cyreva-decoys-` and
  16 hex digits. It is how the agent knows the directory again; leave it.
  The agent looks for it at every look: if it is removed while a decoy is
  still as placed, a new one is made at once and the removal is reported at
  `low` (`decoy` `marker`), once per incident; the log says so the first
  time in an incident and then at every hundredth.
- By default they go into `Clinic-Records` next to the identity file. **The
  agent makes that directory for its own account only (mode 0700, decoys
  0600, on macOS and Linux), so by default only something running with the
  agent's rights or more can trip the decoys.** That is on purpose: nobody
  chose that place, and a computer should not be isolated over it by any
  local account. **A default installation is therefore not armed against
  ransomware running as a member of staff**: it watches three decoys that
  such a program cannot touch. To catch it, give the directories staff can
  write to with `-decoy-dir`. Until then the agent logs `*** NO DECOY WHERE
  STAFF CAN WRITE ...` at every start and reports the fact
  `decoys.staff_dirs` 0 (below). On Windows the mode means nothing and the
  directory has whatever access the one above it gives.
- **`-decoy-dir` is for this computer's own storage only.** On a folder
  several computers can write to, whichever of them changes the decoys gets
  the computer that watches them isolated, not itself. Give such a folder
  with `-decoy-shared-dir`: its touches are reported at `medium` with
  `shared:` before the decoy's name, recorded, and nobody is isolated
  automatically. On Linux a `-decoy-dir` on a network filesystem (NFS,
  SMB/CIFS and others, by `statfs`) is treated as shared whatever the flag,
  and the log says so; that also holds when the agent starts before the
  share is mounted, as long as a decoy there is still watched (the answer
  for the empty mount point then does not make a directory already known
  as shared a local one, and the filesystem is asked again when the
  directory is back). Known limit: at a first start before the mount, or
  when every decoy of the share was already reported as changed, the agent
  takes the empty mount point for a local folder and places decoys in it;
  once the share is mounted over them it is reported as gone at `medium`,
  nobody is isolated, and the share itself has no decoy
  (`decoys.dirs_unusable` 1) until someone sets it right; see the ADR.
  **On Windows and macOS, and for FUSE mounts on
  Linux, the agent cannot tell and takes your word.** Only one computer
  watches a shared folder: a second agent finds the names taken and watches
  nothing there.
- **A `-decoy-dir` or `-decoy-shared-dir` that is a symbolic link, or is
  reached through one, is refused**, because whoever owns the link would decide where the agent,
  which may be root, creates files. In the example above `frontdesk` owns
  `/home/frontdesk`: if `Documents` there is a link, no decoys are placed
  through it. For an agent running as root, every directory above a
  `-decoy-dir` must belong to root or to the owner of the `-decoy-dir`
  (macOS and Linux). A refused or missing directory is logged by its number,
  tried again every 30 seconds, and counted at check-in; the agent runs on
  with the others. On Windows only the link check exists and it has not been
  run there.
- On macOS and Linux the agent makes the decoys in a `-decoy-dir` or
  `-decoy-shared-dir` writable by everyone, on purpose, and an agent running
  as root hands a decoy in another account's
  directory to that account, so no root-owned file that everyone can write
  to is left there. On Windows the directory's ACL decides who can write to
  a decoy; the agent does not set it.
- The agent never writes to a path that exists. A file with a decoy's name
  that it did not create is left alone, not watched and not removed.
- A change of content, a deletion, a rename or something else in the decoy's
  place is reported as `decoy.touched` at `high`; two or more decoys in one
  look make it `critical` (in a `-decoy-shared-dir`: always `medium`). So is
  a single decoy that can no longer be read: at once if its size, inode or
  owner is not the recorded one, after three looks otherwise. Changes within
  45 minutes, or until the device is released, share one dedup key, so one
  incident is one alert. The alert carries the decoy's name, its path and the
  operation, and nothing about the program or the user: the agent cannot
  know them.
- A decoy directory that is gone as a whole (deleted, renamed, its drive
  unplugged, its share dropped or unmounted) or that the agent can no longer
  look into (its permissions tightened, a share answering every file with an
  error: every decoy in it failing in one look) is one report at `medium`
  with operation `other`, not its decoys deleted or touched, and isolates
  nothing. Its decoys are looked at again when it is back. Missing decoys
  are taken for deleted only where the agent's marker directory, an intact
  decoy or a renamed one shows the directory is the one it planted in, so
  another drive or an empty filesystem mounted at the same place is "gone"
  too. If what is at the path holds other files under the decoys' names and
  nothing shows it is the same directory, that is said once more, at
  `medium` with operation `write` for `directory`. Emptying a directory
  completely between two looks, marker included, is therefore `medium` too,
  the same as removing the whole directory, and isolates nothing; see the
  ADR for this and one more way to stay below `high` that needs the rights
  of the decoys' owner.
- A modification time that moved while the content stayed is `low`. A
  difference under two seconds, or of a whole number of hours up to a day,
  is not reported at all (filesystems that round or keep local time).
- **Repeats are not sent.** For one incident the agent sends the first
  report and each report that raises the severity; until it has sent six,
  also reports at `high` or `critical` that raise nothing and, once each,
  the kinds of report below `high` (there are seven). That is eight reports
  at most: six, and then a rise to `high` and a rise to `critical`.
  Every other change is counted in its own file only. Touching a decoy over and over is one `low`
  report, and does not use up the 30 reports an hour the gateway allows.
  The alert's `reportCount` counts reports, not changes.
- A report waits in the agent's decoy file until the gateway has accepted
  it, over restarts, and is retried after 2 seconds, doubling to 5 minutes,
  or after the gateway's `Retry-After`. Each report has its own pause. A
  report at `high` or `critical` is sent before the others, at once when it
  arises: if a lower report is with the gateway at that moment, answered or
  not, its request is ended and it is sent again afterwards. It never waits
  longer than 30 seconds between tries. (One request is open at a time: a
  second urgent report waits while the first is with a gateway that does
  not answer, up to the client's 30 seconds.)
- The decoys are looked at on their own schedule: a check-in or a report
  that the gateway does not answer does not delay the next look.
- **The agent never isolates itself.** After the gateway has accepted an
  alert it checks in about three seconds later (not sooner than six seconds
  after its last check-in) and then every six seconds for half a minute, so
  the platform's isolate command, if there is one, arrives within seconds.
  In observe mode that command is simulated like any other.
- A changed decoy is no longer watched and is never overwritten. After a
  restart the agent places a new one only where the path is free.
- **When the device is released** (the agent carries out `device.release`,
  or simulates it in observe mode) the incident ends and the decoys are
  armed again: the next change is a new alert under a new key, deleted
  decoys are placed again, and a changed file still at a decoy's path is
  watched as it is now, so changing it further is reported at `high`.
  Deleting such a file, or renaming it in its folder to keep it, is
  `medium`: that is what clearing up looks like. The agent then places a
  new decoy at the freed path. Without this a released device that was
  still under attack reported nothing more for up to 45 minutes.
- **Restoring a folder from a backup** puts the decoys back as they were
  when the backup was made, over the ones the agent watches. Content that
  is exactly what the agent writes for that decoy is taken as the decoy
  again and reported once at `low`, not as a touch (it used to isolate the
  computer that had just been released). **That holds only for a restore
  that writes over the decoys. A restore that empties the folder first
  deletes the decoys the agent placed at the release: that is `critical`
  again, and with autonomy granted the computer is isolated a second
  time.** The agent cannot tell a technician deleting files from
  ransomware doing it. So run `cyreva-agent decoys remove` before a
  restore and `cyreva-agent decoys plant` after it: that avoids the second
  isolation, and the `low` report as well. If the backup holds the three
  decoy files, delete them from the restored folder before `decoys plant`:
  a file with a decoy's name that is there when the agent plants is left
  alone and not watched, and that folder then has no decoy. A
  restore that replaces the whole folder with a new one is reported at
  `medium` as a directory holding other files, unless the backup carries
  the agent's current marker directory; see the ADR.
- Every check-in says whether the device has decoys: the facts
  `decoys.state` (`watching`, `none`, `removed`, `off`, `failed`),
  `decoys.watched` (decoys in place, and changed files watched again since
  a release), `decoys.dirs_unusable` and `decoys.staff_dirs` (directories
  other than the default one with a watched decoy on record: the ones named
  with `-decoy-dir` or `-decoy-shared-dir`, and also a directory named in
  an earlier run and no longer named, while its decoys are still on record
  and watched), listed with the device in
  `GET /devices`. A device with `decoys.watched` 0 has no tripwire, and one
  with `decoys.staff_dirs` 0 has none that ransomware running as a member
  of staff can trip; the agent's log says so too (`*** NO DECOY IS WATCHED
  ...`, `*** NO DECOY WHERE STAFF CAN WRITE ...`). Nothing on the platform
  warns about either yet.

### Account takeover detection

Many small-clinic breaches start with a stolen Microsoft 365 account rather
than malware. For each clinic whose Microsoft 365 link is confirmed, the
connector makes four readings of the tenant, each on its own five-minute
schedule (sign-ins by a cursor, the sign-ins Microsoft currently rates
risky, the inbox rules of 25 mailboxes at a time, and application
consents), and the database turns what it finds into alerts about an
account. A reading that fails or is slow waits longer on its own, up to an
hour between tries; the others go on. The exception is a tenant that
answers a tenant-wide request (sign-ins, domains, consents) with
`Retry-After`: the readings not yet made in that poll are skipped and all
four wait for as long as it asked, up to a day. Decisions, limits and everything that
still has to be checked against Microsoft's documentation are in
[ADR 0010](docs/adr/0010-account-takeover-detection.md). **None of it has
run against a real tenant**: the Graph endpoints, fields and permission
names are from memory, and the tests run against `FakeGraph`.

Signing a healthy member of staff out by mistake is a real cost, so **one
heuristic signal is recorded and does not act**. The whole response policy
is one table (`account_signal_severity` in migration 0010, and the ADR):

| Alert kind | Fires when | Severity alone |
|---|---|---|
| `account.risky_signin` | a successful sign-in that Microsoft itself rates risky and has not cleared, including a verdict Microsoft reaches up to 48 hours after the sign-in | critical (confirmed compromised) or high (at risk, level high): **acts**. Medium (at risk, level medium): recorded |
| `account.inbox_rule` | a new rule that deletes or permanently deletes mail when one of its text conditions (subject, body, sender, header, recipient words) matches a security phrase ("phishing", "security alert", "password reset", ...) as whole words, or the names and addresses of its "from" and "sent to" lists hold one of the phrases of more than one word ("security alert", not "mfa") | high: **acts** |
| `account.inbox_rule` | a new rule that forwards or redirects outside the tenant's verified domains; a rule that marks mail matching those phrases as read or moves it to a folder (what staff do with one-time codes); a rule that deletes with no condition at all; a rule or rule list too large to read fully | medium: recorded |
| `account.impossible_travel` | an account with at least 7 days of sign-in history signs in from a country new for it in 30 days, within 2 hours of a sign-in from another country (once per such pair); or signs in again from that country after its sessions were revoked | medium: recorded |
| `account.app_consent` | a user's new consent of mail or file scopes to an application that has no verified publisher and is not the clinic's own or Microsoft's | medium: recorded |

- **Two different kinds for the same account within 24 hours act**, when
  the second is a new alert (a repeat of an open alert only counts, and
  what was already there at the baseline or is only "too large to read"
  never takes part): the later alert is raised to high and names the other
  (`correlatedAlertId`). Travel and then a new outside forward signs the
  account out; either one alone does not. One pair leads to one
  revocation.
- **A new country that Microsoft also rates medium is one event, not two.**
  A medium risky sign-in alert and a travel alert about the same country
  within the travel window (2 hours) never raise each other, whichever
  sign-in record carries Microsoft's verdict and whichever is read first:
  this is what a VPN or a mobile carrier looks like. The consequence: **an
  intruder whose sign-ins Microsoft rates only medium, all from one new
  country, is recorded and not signed out** until another kind of signal
  arrives (an inbox rule, a consent) or Microsoft's verdict becomes high or
  confirmed compromised. Either of the two still acts beside a rule or a
  consent alert, and a high or confirmed-compromised verdict acts alone.
- **No alert at all**: a forward inside the tenant's verified domains, a
  consent to the clinic's own or a verified publisher's application, an
  edit of a rule that changes neither where mail goes nor what is hidden (a
  new name, a colleague added), filing rules ("Coronavirus update",
  newsletters, the helpdesk's mail), and a rule that deletes everything
  from a sender whose name or address holds a single word of the phrase
  list (a museum's `newsletter@mfa.org`, a vendor named "Acme 2FA app
  offers"). A recipient added or swapped at an
  outside domain already forwarded to, and a forward whose conditions were
  all removed so that it covers all mail, are new alerts.
- A **high or critical** alert asks for `account.revoke_sessions` for that
  one account, as `detection:account`, through the same decision path as
  every other action: policy engine, the clinic's autonomy grant (without it
  the decision is recorded and nothing runs), kill switch, and the limit of
  5 accounts per clinic per hour. The connector carries it out only when
  started with `--enforce`; in observe mode the result is `simulated` and
  the alert stays open. A revocation that failed is asked for once more at
  the next signal. One that the hourly limit paused is decided afresh, once,
  at the first signal after that hour has passed. One that the kill switch
  or shadow mode held back is not asked for again, and the alert stays open
  for a person.
- A medium alert is in the alert list and **nothing notifies anyone of it
  yet**.
- **An account is never locked automatically**, and **an administrator's
  account is never acted on automatically**: its alert stays `open` with
  `escalation: "administrator_account"`, so that an alert cannot be used to
  cut a clinic off from its own tenant. The same holds for an account no
  clinic user is linked to (`no_linked_user`, for example a shared mailbox).
  Nothing notifies anyone of such an alert yet; it is in the alert list.
- Revoking sessions signs the intruder out. It does **not** change the
  password, delete the rule or remove the consent: a person does that.
- What was already there when detection first read a mailbox to its end, or
  the tenant's consents (old forwarding rules, old consents), is reported
  once at `medium` and leads to nothing. Sign-ins from before monitoring
  began are never asked for.
- What is on record when a signal cannot be raised or read: high and
  critical alerts have their own hourly allowance, a sign-in signal over the
  allowance waits and is raised at a later poll, sign-ins that an outage of
  more than 7 days left unread are recorded as a gap (`signInsGap`, and the
  audit log), and a mailbox whose rules were not read to the end is counted
  (`inboxRulesPartialMailboxes`) and not treated as read. **Not every
  signal leaves a trace** (the ADR's known limits list them): a sign-in
  that Microsoft writes to its log more than two hours late and does not
  rate risky is never read, and nothing records that. Rules beyond the
  first 10 pages of a mailbox, or beyond the 50 handed over from one
  mailbox, are not judged; all that is on record is that the mailbox was
  not read to its end.
- **Mail is never read.** For inbox rules the connector asks for the rules'
  names, conditions and actions and nothing else; the alert keeps the
  domains mail is sent to and which of our words matched, not addresses and
  not the rule's conditions. Rule names, application names and places are
  text the tenant, or an intruder, wrote: the API returns them marked
  `untrusted`, and they are in no log line and no audit entry. Text that
  cannot be stored (half an emoji at the end of a name) is cleaned or left
  out; it does not stop the clinic's detection.
- Country comes from the IP address, so a VPN can look like travel; that is
  why travel alone is recorded and not acted on, also when Microsoft rates
  a sign-in from that country within two hours of it medium. The travel
  rule sees only an overlap at the
  first use of a country: a first sign-in from a new country more than two
  hours away from any other sign-in raises nothing, and the country then
  counts as known.

```sh
A=http://127.0.0.1:8080/v1/clinics/$CLINIC_ID

# by a technician: let account.revoke_sessions run automatically for this clinic
curl -X PUT -H "Authorization: Bearer $TECH_TOKEN" -H 'content-type: application/json' \
  -d '{"granted":true}' $A/autonomy/account.revoke_sessions

# account alerts are in the same list as device alerts; filter by account
curl -H "Authorization: Bearer $TOKEN" "$A/alerts?status=open"
curl -H "Authorization: Bearer $TOKEN" "$A/alerts?accountId=$ACCOUNT_ID"

# where each of the four readings stands for this clinic (a tenant without the
# licence or the permission shows "unavailable"), each one's failures and next
# time, how far sign-ins are read and any stretch that never was
curl -H "Authorization: Bearer $TOKEN" $A/account-detection
```

The connector asks the database every 15 seconds which clinics are due
(`CONNECTOR_SIGNAL_INTERVAL_SECONDS`); how often one clinic is read, the
travel window, the days of history travel needs and the hourly limits on new
alerts (20 per clinic and 5 per account for high and critical alerts, and
the same again for the others) are in `platform_settings`. A tenant that
throttles a tenant-wide request is left alone for at least as long as it
asked, and a tenant that
does not answer costs the other clinics nothing but one of four places for
thirty seconds. Within one clinic, an error in one reading does not stop the
other readings, and one mailbox that refuses, fails, hangs or is slow does
not stop the other mailboxes: it has three seconds of the nine that inbox
rules get in a poll, and a mailbox that failed, hung or was slow goes to
the back of the queue. A mailbox that answers 429 with `Retry-After` on its
rules is left alone for the time it named, an hour at most, and nothing
else waits for it: the other mailboxes and the consents are read in the
same poll. Only a `Retry-After` on a request about the whole tenant
(sign-ins, domains, consents) stops the readings not yet made in that poll
and makes all four wait.

The application needs further read permissions in each tenant (listed in the
ADR, from memory), so the administrator of a clinic that is already
connected has to consent again; until then the signals show `unavailable`.

### The AI operator

`services/operator` is the first slice of the operator the plan describes
(section 5.6). **No real model has ever been called by it**: there is no API
key where it was built, every test runs against a scripted fake model, and
the adapter for the Claude API is written and unit-tested only as a mapping.
How well a real model replies, how well it assesses an alert, and how well it
resists instructions hidden in a ticket or an alert are all unmeasured. What
is tested is that the outcome does not depend on the answer: the tests use a
fake model that obeys whatever the clinic's text tells it, and show the code
refusing each call. The decisions, the enforcement table and the limits are
in [ADR 0011](docs/adr/0011-ai-operator.md).

**Before any real clinic:** ticket text can contain patient information, and
the operator sends it to the model provider. That needs a signed agreement
with the provider that covers health information, and a decision on where
the data is processed and how long the provider keeps it (the default model
is not offered with zero retention). Neither exists. The operator is **off
for every clinic** until a technician switches it on for that clinic.

What it is and is not:

- A separate process with two secrets, both from the environment and never
  logged: its API token and the model provider's key. It has no database
  address. Everything it does is a request to the API with the `ai_operator`
  token, and the API holds that token to the rules below whatever the
  operator's code or the model does.
- Text from a clinic computer, a member of staff or a Microsoft 365 tenant
  reaches the model only inside one marked data block of the user message.
  That is a help to the model, not the control. The control is code.
- **Alerts:** the operator can ask for one action per alert, the one the
  alert's kind allows (`decoy.touched` at medium or above: `device.isolate`;
  the four `account.*` kinds at medium or above: `account.revoke_sessions`),
  for that alert's own device or account, and the policy engine decides as
  for anyone: shadow mode without the clinic's autonomy, the kill switch,
  the hourly limits. The tool the model is given takes no arguments. Where
  detection's fixed rule already answered the alert, the operator's request
  joins that one, and where the operator asked first and the alert is then
  raised to high, detection joins the operator's request: one request, one
  command. The operator joins an isolation under way by the same condition
  detection uses: unless a release of that device was queued after it (a
  release that waits before it does not undo it). A request that was denied
  or only recommended (shadow mode, a
  kill switch) is not joined; asked again, the policy engine decides again.
  It then writes the manager an incident notice; "what was done" in a notice
  is always the platform's record, never the model's words, and a notice may
  not hold the words "approve" or "approval".
- **Tickets:** a public reply, an internal note, or a hand-over to a person
  with the reason. No device or account action can be requested from a
  ticket: the operator's code has no call for it and the API refuses one.
  A **security ticket** (flagged, or of category `security`) is never
  answered by the model: the reply tool is not offered, the API refuses the
  operator's public message and `waiting_on_staff` for it (403
  `security_ticket`), and the ticket ends `waiting_on_cyreva`. Once a
  **person has the ticket** (it is assigned to anyone but the operator, it
  is resolved or closed, or a technician has written a public message after
  the message the task was claimed for) the operator's writes answer 409
  `with_person` and it writes nothing more; it can unassign only itself.
  That task is recorded as `with_person` and nothing is set on the ticket;
  if the ticket is later open, unassigned and still without a public
  message after the task's trigger, the task is due again (it counts as an
  attempt). A technician's internal note alone does not stop the operator.
  If **staff write again** while the model is
  answering, the reply to the older message and `waiting_on_staff` answer
  409 `stale_task`; that task ends without a write and the new message is a
  task of its own, shown the whole thread.
- **Daily brief:** once a day per clinic (after
  `platform_settings.operator_brief_hour_utc`, default 13), written by the
  API's own code from counts the platform computed: fixed sentences with
  numbers in them. No model is called for it and no clinic text or model
  text is in it. It is written when the operator asks that clinic for work,
  so it needs the operator process to be running.
- **Only what comes after switching on:** the database records when the
  operator was switched on for a clinic (`GET /ai-operator` returns
  `enabledAt`). Alerts raised and ticket messages written before that
  moment are not the operator's work. A ticket that staff write on after it
  is, and the model is then shown that ticket's earlier public messages too.
  The moment is set at the first switch-on, and again at a switch-on after
  the operator has been off for more than 24 hours. Switched off and on
  again within 24 hours, it stays: work that was waiting, and alerts and
  messages from the time it was off, are the operator's when it is back on.
- It can never approve anything, change autonomy, touch a kill switch or its
  own switch, dismiss or close an alert, open, resolve or close a ticket,
  read Microsoft 365 account names except those of the alert it works on, or
  reach a clinic of another provider.
- A model that fails, times out, talks without acting, runs over its budget
  or has three calls refused leaves the alert or ticket to a person, with a
  notice or a note the code wrote. The budget is 4 model calls and 150
  seconds a task, and no further call once 20,000 tokens are used: the
  count is checked between calls, so the last call can take a task past it
  (by that call's own size). There is no
  budget per clinic or per day.
- **When the API fails** in the middle of a task (busy, restarting), the
  task is not over: it is recorded as `failed`/`api_error`, is due again,
  and counts as one of three attempts, like a task stopped by a kill switch
  or one whose operator died. A hand-over that was interrupted after its
  note is only finished on the next attempt (the status change), with no
  second model call. When the attempts are used up the API itself
  tells a person, in the same transaction that gives the task up: an
  internal note on the ticket and `waiting_on_cyreva` (a technician's
  assignment is left alone), or a manager update with no model text and
  `notAssessedBecause: "abandoned"`. That happens when the operator next
  asks that clinic for work, so it too needs the operator to be running.
- A write to the API that got no answer is not sent again (it may have been
  carried out); the task ends as an API failure and is taken up again.
- **Alerts first:** `GET /v1/operator/work` says what kind of work is due
  in each clinic. The loop starts clinics with an alert due first, and a
  worker started that way claims alert tasks only: when that clinic has no
  alert left it gives its place back, and the clinic's tickets wait for a
  later pass (2 s) like any other clinic's. Ticket work is started only
  while fewer than three of the four workers are busy, so one place is
  never taken by a ticket. An alert still waits when all four workers hold
  alert tasks (a hung model call holds one for up to 150 s), and an alert
  raised in a clinic whose own worker is in the middle of a ticket waits
  for that ticket task to end.
- Model-written text is stored in two places only: the body of an incident
  notice, returned as `{"modelWritten": true, "fields": {...}}` beside
  platform-written `facts`, and ticket messages written by `ai_operator`,
  returned with `"modelWritten": true` (every message of that author,
  including the fixed lines the operator's code and the API write). Both
  are bounded and are refused if they hold a control character other than
  line feed and tab or a character that hides or reorders text (zero-width
  space and joiners, soft hyphen, direction marks, word joiner, byte order
  mark), or if, after Unicode NFKC folding and with the ideographic full
  stops read as a dot, they hold
  anything that reads as an address: `://`, `mailto:`, `tel:`, a UNC path,
  an e-mail address, a host name (a dot followed by two letters, so a
  file name such as `notes.docx` is refused too) or a dot written `[.]`.
  The operator's code and the API hold the same pattern and the same set of
  characters for both; the database holds them for the notice's body only
  (a ticket message has no such check in the database). **What still
  passes all of them:** a phone number, an address spelled out in words
  ("evil dot example"), a dot followed by a space (`evil. example`), a dot
  in other brackets (`evil(.)example`), a bare IP address, a host of one
  label (`localhost:8080/reset`, `intranet/reset`), `http:/evil/fix` with
  one slash, a host name in another script or in look-alike letters, an
  invisible character outside the set above (a variation selector, a
  combining grapheme joiner, a Hangul filler), an approval asked for in
  other words ("say yes to the pending request"), and any claim or
  instruction in plain language. The approval wording rule covers incident
  notices only, not ticket messages or internal notes. Model text can still
  mislead in plain words.
- The operator's own audit entries and `operator_tasks` hold ids, fixed
  words and counts. For a command that the operator (or detection)
  requested, the audit entry for the device's result holds the size of the
  device's text (`detail_bytes`), not the text; the text is kept with the
  command and returned marked untrusted. The
  model's id is recorded only if it is the configured model (or one named
  in `CYREVA_OPERATOR_FALLBACK_MODELS`); anything else is recorded as
  `other`. That check is the operator's; the API holds the field to a
  pattern only, so someone holding the token without the operator's code
  can put any string of that pattern there.
- Refused calls are counted per token, clinic and hour
  (`operator_refusals`, shown by `GET /operator/tasks` as `refusals`). The
  first twenty of an hour are audited; after that they are counted without
  an audit entry, whether or not the token has a task.

```sh
# by a technician: switch the operator on for a clinic (a manager or a
# technician can switch it off; off means its token reads nothing there)
curl -X PUT -H "authorization: Bearer $TECH" -H 'content-type: application/json' \
  $API/v1/clinics/$CLINIC/ai-operator -d '{"enabled":true}'

# the kill switch stops it too, at once for new work and within a few
# seconds for a task in flight
curl -X PUT -H "authorization: Bearer $MGR" -H 'content-type: application/json' \
  $API/v1/clinics/$CLINIC/ai-kill-switch -d '{"on":true}'

# what the manager is told: incident notices and daily briefs
curl -H "authorization: Bearer $MGR" $API/v1/clinics/$CLINIC/manager-updates
# what the operator worked on (technician)
curl -H "authorization: Bearer $TECH" $API/v1/clinics/$CLINIC/operator/tasks

# run it. With the fake model nothing is sent anywhere but the API: every
# ticket is handed to a person and every notice says it is canned text.
CYREVA_API_URL=$API CYREVA_OPERATOR_TOKEN=$AI CYREVA_OPERATOR_MODEL_KIND=fake \
  node --experimental-strip-types services/operator/src/main.ts

# with the real model (NEVER RUN; needs the agreement above first).
# CYREVA_OPERATOR_MODEL defaults to claude-fable-5-2, CYREVA_OPERATOR_EFFORT
# to high; CYREVA_OPERATOR_FALLBACK_MODELS names other model ids that may be
# recorded by name; the SDK reads the key from ANTHROPIC_API_KEY.
CYREVA_API_URL=$API CYREVA_OPERATOR_TOKEN=$AI \
  node --experimental-strip-types services/operator/src/main.ts
```

Audit entries: `clinic.ai_operator`, `operator.task_claimed`,
`operator.task_finished` (outcome, turns, token counts, refused calls, model
id), `operator.task_abandoned` (with the id of the note or notice the API
wrote), `operator.brief_written`, `operator.call_refused` (a tool name from
a fixed list, or `unknown`, and a reason code), `operator.request_refused`
(both only for the first twenty refusals of an hour per token and clinic)
and `operator.manager_update` (kind and size).

Not built: any notification of a manager update (it is only in the list
above); a manager's or technician's screen for any of it; the operator
acting on anything but the two actions above; follow-up on an alert after
its first notice; ticket replies that use a knowledge base or the device's
state beyond what the ticket shows; fencing between two operator processes
run at once (run one); cost accounting beyond token counts per task; a
daily budget of model calls and tokens per clinic (needed before a pilot);
a draft-before-send state for model-written replies.

### Agent files

The agent keeps these, by default in the directory it is started from:

| File | Contents |
|---|---|
| `cyreva-identity.json` (`-identity`) | Device ID and the device's private key. Mode 0600; on macOS and Linux the agent refuses to use it if other users can read it. |
| `cyreva-identity.inbox.json` | Next to the identity file, named after it. Command IDs still to be acknowledged and IDs already seen; commands received and not yet run (with their parameters); commands started; results the gateway has not accepted yet. Mode 0600, written atomically. No secrets. |
| `cyreva-identity.decoys.json` | Next to the identity file. For each decoy the agent placed: its path, SHA-256, size, modification time, inode and owner (macOS, Linux) and whether it is watched; the decoy directories with their filesystem and inode numbers, the name of the marker directory in each, whether each is shared and whether each is gone; the directory the agent made; the current dedup key with the highest severity reported under it, how many reports were queued and how many changes were only counted; alerts the gateway has not accepted yet (with the decoy's path). Mode 0600, written atomically. No secrets. Not written with `-no-decoys`. |
| `cyreva-identity.decoys.removed` | Written by `cyreva-agent decoys remove`, deleted by `decoys plant`. While it exists no decoys are placed or watched. Anyone who can create it can switch the decoys off, which is one more reason the directory must be the service account's alone. |
| `Clinic-Records/` | The default decoy directory with its three decoys and the marker directory. Made by the agent with mode 0700, the decoys 0600 (macOS, Linux). |

Because of the inbox file, an agent run with `-once` reports at its next run
the results of what the previous run received, and does not take a re-sent
command as new. The agent sends at most 256 acknowledgements and 64 results
per check-in and carries the rest to the next one.

If the inbox file exists but cannot be read, the agent refuses to start. A
corrupt inbox file is logged and replaced. That also loses the record of
which commands were already run: the gateway hands commands without a
result over again after its lease, and the agent then treats them as new.

If the decoy file exists but cannot be read, the agent runs without decoys,
says so in its log (`*** NO DECOYS ...`) and reports `decoys.state`
`failed` at check-in. A corrupt one is logged and replaced, and alerts that
were waiting in it are lost. Decoys in the default directory that are still
exactly what the agent writes are then watched again; decoys in a
`-decoy-dir` are nobody's after that, so they stay where they are,
unwatched, until someone deletes them by hand.

`decoys remove` does not take the decoy file's word for what a decoy is: it
deletes only files that have one of the three names, in the default
directory or one the agent recorded, with the recorded content and the
shape the agent writes (and the agent's empty marker directory in each),
and says how many records it ignored. Whoever can
write the decoy file can still point it at such a file elsewhere, so run
the command as the agent's own account.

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
