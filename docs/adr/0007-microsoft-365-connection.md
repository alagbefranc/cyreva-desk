# ADR 0007: Microsoft 365 connection

Status: accepted for the code as built. **Nothing described here has been
run against a real Microsoft 365 tenant, the real Microsoft sign-in service
or the real Microsoft Graph.** Every test uses a fake Graph that lives in
this repository (`packages/m365/src/testing.ts`) and answers the way we
believe Microsoft does. Addresses, parameter names, response shapes, error
behaviour, role IDs and permission names were written from memory, without
access to Microsoft's documentation. Each must be checked against that
documentation before the app is registered, and the whole flow tried on a
test tenant before any clinic is connected.

## Decision

Following ADR 0004, the connection is built directly against Microsoft
Graph and runs in our deployment.

- **One multi-tenant app registration, owned by Cyreva, with application
  permissions.** Each clinic's Microsoft administrator grants admin consent
  once. Cyreva holds one credential (a certificate, or a client secret) and
  uses it to get an app-only token per clinic tenant (client credentials).
- **No Microsoft credential or token is ever stored in the database.** The
  credential is read from the environment or a file when a process starts.
  Tokens stay in memory, per tenant, and are refreshed five minutes before
  they expire. The database stores only the link: clinic, tenant ID, status.
- **A separate worker, `services/connector`,** talks to Graph. It logs in to
  Postgres through the role `cyreva_connector`, which has no access to any
  table and may only execute seven functions (migration 0007), in the manner
  of the gateway role in ADR 0003.
- **The API** runs the three steps of connecting (consent, an
  administrator's sign-in, the manager's confirmation), and shows what was
  synced. It needs the same app credential: to redeem the sign-in's
  authorization code, and for one read of the tenant after a valid sign-in.
- **Neither consent nor a sign-in connects anything.** A clinic is linked to
  a tenant only after a Global Administrator of that tenant has signed in,
  the ID token has been validated, and the clinic's own manager has typed in
  the one-time code that administrator was shown (see "Connecting a
  clinic").

## Connecting a clinic

Three steps. The first two come back to the same callback address, which is
the one redirect URI registered on the app. The third is an ordinary API
call by the clinic's manager.

Every state is tied to the API session that started it: the row stores the
ID of the API token the caller used (`started_with`; never the token or its
hash). A state is refused, and spent, unless **that token** is still live
(not revoked, not expired) and its holder is still an active manager of the
clinic, or a technician of the clinic's provider. Another live token of the
same person does not keep it alive.

### Step 1: admin consent (a claim, connects nothing)

1. A manager or technician calls
   `POST /v1/clinics/<id>/integrations/microsoft365/connect`. The API makes a
   random state (192 bits, prefix `m365_`), stores only its SHA-256 hash with
   the clinic, the caller, the caller's session and a 15-minute expiry (a
   table constraint refuses longer), and returns Microsoft's admin-consent
   address with that state.
2. An administrator of some Microsoft tenant opens the address and consents.
3. Microsoft sends the browser to
   `GET /v1/integrations/microsoft365/callback`. That route has no bearer
   token. For a consent state it:
   - consumes the state, so it works once; an expired, unknown or reused
     state is refused, and so is one whose session has ended (see above);
   - rejects a callback that carries `error`, recording Microsoft's error
     code if it looks like one and never its description;
   - requires `tenant` to be a GUID and `admin_consent` to be `True`;
   - records the tenant as **unverified** (`integrations.status =
     'unverified'`, `unverified_tenant_id`, and the hash of this state in
     `unverified_state_hash`), discards any confirmation that was pending,
     and writes `integration.consent_received` to the audit log.

**The callback asks Microsoft nothing, and its answer does not depend on the
tenant.** The redirect is not signed: whoever holds a state can write the
URL themselves, with any tenant ID. So the `tenant` parameter is treated as
a claim by the person who started the connection, and nothing more. A
tenant that has consented, one that has not, one that does not exist and
one that already belongs to another clinic all get the same 200 page, the
same stored state and the same answer from the status route; none of them
makes the API call Microsoft. (Earlier the callback read `/organization`
and looked the tenant up among the reserved ones, which let a manager learn
from the status code which tenants are our customers.) Whether the tenant
let our app in, and whether it is free, is looked at only in step 2, after
a Global Administrator of that tenant has signed in.

After step 1:

- `integrations.tenant_id` is still empty (or still the clinic's previous,
  verified tenant, which stays connected and in use);
- the connector is not told about the tenant (`connector_integrations` lists
  only `connected` and `error` links), so nothing is synced;
- the status route shows the claimed tenant's ID and nothing read from it,
  not even its name;
- account commands are refused, because there is no connected tenant;
- the tenant is **not reserved**: another clinic, in particular the
  tenant's real owner, can still connect it.

### Step 2: a Global Administrator of that tenant signs in (connects nothing)

4. A manager or technician calls
   `POST /v1/clinics/<id>/integrations/microsoft365/verify`. It answers 409
   unless a consent is waiting. The API makes a second state (prefix
   `m365v_`), a nonce and a PKCE verifier, and returns the sign-in address
   of **the claimed tenant's own authority**,
   `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize`, with
   `response_type=code`, `scope=openid`, `state`, `nonce`,
   `code_challenge` (S256) and `prompt=select_account`. `common` and
   `organizations` are never used here: at those, an administrator of any
   tenant could answer. The sign-in state stores the hash of the consent
   state it follows (`consent_state_hash`).
5. The administrator signs in; Microsoft sends the browser to the callback
   with `code` and `state`. For a sign-in state the callback:
   - consumes the state (same rules as above), and refuses it unless the
     consent that is waiting is the very one it was started after (same
     consent state, not merely the same tenant);
   - redeems the code at the tenant's token endpoint with the app's
     credential and the PKCE verifier;
   - fetches the tenant's signing keys
     (`https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys`) and
     validates the ID token (`packages/m365/src/oidc.ts`): algorithm RS256
     and nothing else, `kid` equal to one published key, an RSA key of at
     least 2048 bits, the signature (before any claim is believed), `iss`
     equal to `https://login.microsoftonline.com/<tenant>/v2.0`, `aud`
     equal to our client ID, `exp` in the future, `nbf`/`iat` not in the
     future (5 minutes of tolerance), `nonce` equal to the one we issued,
     `tid` equal to the claimed tenant, and `wids` containing the Global
     Administrator role template ID;
   - only then gets an app-only token for the tenant and reads
     `/organization`, which succeeds only if the tenant has consented to
     our app; a failure is a 502 and no code is made;
   - calls `integration_sign_in_verified`, which refuses a tenant that is
     reserved for another clinic (409) and otherwise stores a **pending
     confirmation**: the tenant, its name, the administrator's object ID,
     the hashes of the consent state and of this sign-in state, and the
     hash of a one-time code. `integration.sign_in_verified` is audited
     with the tenant ID, the administrator's object ID and
     `connected: false`. The link stays `unverified`.
   A refusal is audited as `integration.verify_refused` with one of a fixed
   list of reasons (`not_global_administrator`, `wrong_tenant`,
   `bad_signature`, `tenant_not_readable`, ...), never with anything from
   the token.
6. The callback answers with a fixed page for the administrator. It shows:
   - **the clinic's name and the provider's name the sign-in was started
     for**, read from our database and HTML-escaped. This is the one place
     where the administrator can see whom they are about to connect their
     organisation to;
   - **a one-time confirmation code**: 8 characters drawn with
     `crypto.randomInt` from 31 (`A`-`Z` and `2`-`9` without `I`, `L`, `O`,
     `0`, `1`), shown as `XXXX-XXXX`; about 40 bits;
   - the instruction to give the code to that clinic's manager only if the
     names are the ones expected, and to close the page otherwise.
   Nothing of the tenant is on the page: not its ID, not its name.

The code is stored only as SHA-256 over a fixed label, the clinic ID and the
code. It is not in the audit log, not in any API answer and not in the
request log. A new sign-in replaces the pending confirmation and its code.

What is stored for a sign-in state: the hash of the state, the tenant, the
hash of the nonce, the hash of the consent state, and the PKCE verifier in
clear text, because it has to be sent to Microsoft when the code is
redeemed. The verifier is not a credential (it is useless without the
authorization code and the app's own credential), the application role
cannot read it back, and it is erased when the state is used, cancelled by
a disconnect, or has expired. No access token, ID token, authorization
code or nonce is stored.

### Step 3: the clinic's manager confirms

7. The manager of that clinic calls
   `POST /v1/clinics/<id>/integrations/microsoft365/confirm` with
   `{"code": "XXXX-XXXX"}` (case, spaces and the hyphen are ignored). Only a
   manager token of that clinic is accepted: a technician and the AI
   operator get 403, another clinic's manager 404, and none of those counts
   as an attempt. `integration_confirm` then, under the clinic's audit
   lock:
   - refuses when there is no pending confirmation, or it is older than
     **10 minutes** (a table constraint refuses a longer life): 409;
   - refuses when the consent that is waiting is no longer the one the
     confirmation was made for (it compares the tenant and the consent
     state hash): 409;
   - on a wrong code counts the attempt: 403 with the attempts left. The
     **fifth** wrong code discards the confirmation; the administrator has
     to sign in again;
   - on the right code links the clinic: `status = 'connected'`, the
     tenant is reserved for it (the reservation trigger refuses a tenant
     another clinic took in the meantime: 409), and `integration.connected`
     is audited with the tenant, the administrator's object ID, who started
     the sign-in and who confirmed (the actor).
   Refusals are audited as `integration.confirm_refused` with a reason and
   the attempts left, never with what was typed.
8. The status route shows `confirmation: {expiresAt, attemptsLeft}` while
   one is pending, and never the code.

**The chain.** A link is made only when all of these belong to one clinic
and follow one another: the consent state (started with a live session of
that clinic's manager or its provider's technician), the waiting consent
that names that state, the sign-in state that names that consent state, the
validated sign-in for the tenant the consent claimed, the pending
confirmation that names both states, and the confirmation by the clinic's
manager. A newer consent callback, a newer sign-in, a disconnect or the end
of the starter's session breaks it.

### The callback route

- A state that does not have the exact shape the API issues is refused with
  400 before anything else happens: no database work, and no use of the
  rate limit.
- It is rate limited per client address and in total, in this process only
  (default 20 per address and 300 in total per minute). A request that is
  turned away does not count towards the total, so one address cannot use
  up everyone's allowance by asking again and again.
- The client address is the TCP peer unless `TRUST_PROXY` is set
  (`services/api/src/proxy.ts`): a number of proxy hops (1-16), or a
  comma-separated list of at most 32 proxy addresses or CIDR ranges.
  - Behind a reverse proxy without it, every caller has the proxy's address
    and they all share the allowance of one address (20 a minute by
    default). That is still the default. The API cannot see a proxy, so it
    warns in its log at start when `M365_REDIRECT_URI` is an `https://`
    address (it serves plain HTTP itself, so something in front of it
    terminates TLS) and `TRUST_PROXY` is unset; it does not refuse to start.
  - The server stops with a one-line message, before it listens, on a value
    it cannot read, on `true`, on any range wider than /8 in IPv4 or IPv6
    (`0.0.0.0/0`, `::/0`, and pairs such as `0.0.0.0/1,128.0.0.0/1`), on
    IPv4-mapped IPv6 forms, and on anything the address library Fastify
    uses rejects. A list of several /8 ranges is accepted; the check stops
    one mistake, not a determined one.
  - A hop count is safe only when the API cannot be reached except through
    those proxies. A caller that connects directly is believed for that
    many hops of whatever `X-Forwarded-For` it sends, and can so pick the
    address it is counted under. Prefer the list of proxy addresses.
- It answers with one of four fixed pages: consent recorded and more steps
  needed (200), signed in and waiting for the manager's confirmation (200),
  not connected (400, 403, 409, 502 or 503), and too many requests (429).
  Nothing from the request is put into a page; the confirmation page holds
  the clinic's and provider's names from our database, escaped, and the
  code. The route never redirects. For a consent callback the
  status depends on the state and the shape of the request only (200, 400,
  or 409 when the state was spent in the same moment), never on the tenant
  named. 403 and 502 are answered only for a sign-in state.
- **The request log holds no query string.** `server.ts` logs each request
  with its method and path only (`services/api/src/logging.ts`): `code`,
  `state`, `tenant` and every other parameter, on this route and on all
  others, is cut off before the line is written. The `authorization` header
  is not logged either. This is true of the API's own log; a reverse proxy
  or load balancer in front of it keeps its own access log, and that one
  must be configured not to record query strings for this path.

### One tenant, one clinic

- `integration_tenants` holds every tenant that was ever verified for a
  clinic. A trigger on `integrations` reserves the tenant whenever
  `tenant_id` is written, and fails if another clinic holds it. The row
  outlives a disconnect **and a move of the clinic to another tenant**, so a
  tenant once linked cannot be taken by another clinic.
- A reservation is given up only through
  `DELETE /v1/clinics/<id>/integrations/microsoft365/tenant-reservations/<tenant>`,
  for technicians of the clinic's provider, refused while the clinic is
  connected to that tenant, and audited as `integration.tenant_released`.
  `GET .../tenant-reservations` lists them.
- `cyreva_app` cannot insert into or update `integrations` at all. A link
  changes only through `integration_begin`, `integration_consent_received`,
  `integration_confirm`, `integration_disconnect` and
  `integration_release_tenant`. `integration_sign_in_verified` writes only
  the pending confirmation, a table no role can read or write directly.
- A disconnect spends every state still open for the clinic, of both kinds,
  and drops a waiting consent and a pending confirmation: a consent, sign-in
  or code used after the disconnect does not reconnect the clinic.

### To check against Microsoft's documentation

Written from memory, exercised only against the fake. **Check each before
the app is registered:**

- the authorize endpoint `/<tenant>/oauth2/v2.0/authorize` and its
  parameters, including `prompt=select_account` and `response_mode=query`;
- the token endpoint `/<tenant>/oauth2/v2.0/token` for
  `grant_type=authorization_code` with `code_verifier`, for a confidential
  client using a secret or a certificate assertion, and that it returns
  `id_token` for `scope=openid`;
- the key set address `/<tenant>/discovery/v2.0/keys` (the tenant's OpenID
  configuration document names the real `jwks_uri`; we do not read that
  document), and that ID tokens are signed RS256;
- the claim names `iss`, `aud`, `exp`, `nbf`, `iat`, `nonce`, `tid`, `oid`
  and `wids`, and the issuer format `https://login.microsoftonline.com/<tenant>/v2.0`;
- that `wids` is present in a v2.0 ID token without further configuration
  and lists directory role template IDs. We believe it is absent or
  incomplete for roles held through a group or only as "eligible"
  (Privileged Identity Management), and that Microsoft may limit how many
  roles it lists. Where it is absent, verification fails closed and the
  clinic cannot be connected with this code;
- the Global Administrator role template ID
  `62e90394-69f5-4237-9190-012177145e10`;
- that the admin-consent redirect and the sign-in redirect may share one
  registered redirect URI.

### What verification still does not prove

What the three steps establish: a Global Administrator of the tenant
completed a sign-in that this clinic started; that administrator was shown
this clinic's and this provider's names; and somebody who saw that page
passed its code to this clinic's manager within ten minutes.

What they do not establish:

- **That the administrator read the page.** A manager of clinic A can still
  send clinic B's Global Administrator a sign-in link. B's administrator
  then sees "Clinic A, provider X" and a code. If they read the code out to
  A's manager anyway, B's tenant is linked to clinic A. The names on the
  page are the only thing that tells them not to, and a clinic can be named
  to mislead ("IT Support"); clinic names are set by the provider and are
  not checked against anything.
- **That the administrator's browser is the manager's.** Nothing ties the
  sign-in to a browser session of ours; there is no human sign-in to Cyreva
  Desk yet (API callers use bearer tokens). The code is the binding.
- **That the consent came from the tenant.** The consent callback is
  unsigned and counts as a claim only. What stands in for it is the
  `/organization` read after the sign-in, which shows that the tenant has
  let our app in at some time, not that it did so for this clinic. A tenant
  that consented for its real clinic can therefore be claimed by another
  clinic without a second consent; the sign-in and the code are what stop
  that.
- **Guessing.** A manager who got a victim administrator to sign in, but not
  to hand over the code, has five guesses at about 40 bits per sign-in.
- **Who of a clinic's managers confirms.** Any manager of the clinic may
  start and confirm; the audit log names who started the sign-in, which
  administrator signed in, and who confirmed.

What is **not built**:

- A way for a tenant's real owner to get the tenant back once it is linked
  to the wrong clinic. The reservation can be released only by a technician
  of the provider of the clinic that holds it, and only after that clinic
  has disconnected. If that provider is the one at fault, the owner has no
  route in this code; it takes Cyreva staff with database access. (An
  earlier version of this record said the owner "is not locked out for
  long, because a technician can release the reservation". That was not
  true for a tenant held by another provider's clinic.)
- A second check before the connector acts on a newly linked tenant (for
  example keeping account commands off for a day, or a notice to the
  tenant's administrators). Once linked, the tenant is synced at the next
  pass, and a connector running with `--enforce` carries out account
  commands for it.
- A notice to anyone when a confirmation is refused or discarded; it is in
  the audit log only.

## What is synced

Every `CONNECTOR_SYNC_INTERVAL_SECONDS` (default 900) for each linked
clinic, the connector reads from Graph and stores one batch through
`connector_store_sync`:

| Stored | From |
|---|---|
| `identity_accounts`: ID, user principal name, display name, enabled, member or guest | `GET /users` |
| `is_admin` | members of five directory roles, see below |
| `mfa_registered` (null when unknown) | `GET /reports/authenticationMethods/userRegistrationDetails` |
| `managed_devices`: ID, name, serial, OS and version, compliance state, encrypted, last contact | `GET /deviceManagement/managedDevices` |

- An account or device that is no longer returned is marked removed
  (`removed_at`), never deleted. A batch with no accounts is refused, so an
  empty or failed answer cannot mark a whole clinic removed.
- The MFA report and Intune are optional. If Graph answers 403 (as we
  believe it does without the licence), MFA is stored as unknown and devices
  are left untouched; the sync still succeeds.
- An account is linked to a Cyreva user only when the user's email equals
  the user principal name, ignoring case, in the same clinic, and the match
  is unique in both directions. A managed device is linked to a Cyreva
  device only on an exact, unique hostname match in the same clinic. The
  sync never creates users, and never changes a role.
- The audit log gets `integration.synced` with counts only, or
  `integration.sync_failed` with a short reason. A failed sync sets the
  link's status to `error` until the next good one.
- `last_sign_in_at` exists in the table and is never filled (see below).

## Account actions

Account actions go through the same policy engine, approvals and command
queue as device actions. The API already queued them with
`target_kind = 'account'` and the Cyreva user's ID as the target; the
gateway only ever hands out `target_kind = 'device'`. The connector now
claims the account commands (`connector_claim_commands`: oldest first, at
most 50, `FOR UPDATE SKIP LOCKED`, with the same lease as the gateway).

Because the API queued account commands before any connector existed,
migration 0007 cancels every account command that is still waiting when it
is applied, and audits each as `command.cancelled_by_migration`. From then
on a command that was never started and is older than
`platform_settings.account_command_max_age_seconds` (default 900; 60 to
86400) is cancelled and audited as `command.expired`, at claim time and
again when the connector tries to start it. After an outage the connector
therefore does not lock or unlock accounts for requests that are no longer
current; the request has to be made again.

| Action | Graph calls | Built |
|---|---|---|
| `account.revoke_sessions` | `POST /users/{id}/revokeSignInSessions` | yes |
| `account.lock` | `PATCH /users/{id}` `{"accountEnabled": false}`, then revoke sessions | yes |
| `account.unlock` | `PATCH /users/{id}` `{"accountEnabled": true}` | yes |
| `account.reset_password` and every other account action | none | **no: refused** with "not supported by this connector version" |

Rules, each with a test that fails without it:

- **Observe mode is the default.** The connector reports `simulated` and
  calls no write endpoint. It changes accounts only when started with
  `--enforce`. It logs which mode it is in when it starts.
- **An account seen to hold one of five roles is never locked.** A lock is
  refused when the last sync marked the account as a direct member of
  Global Administrator, Privileged Role Administrator, Privileged
  Authentication Administrator, User Administrator or Security
  Administrator, and, in enforce mode, those memberships are read again
  from Graph just before the lock; if that read fails the lock is not
  attempted. The result says why: locking an administrator could lock the
  clinic out of its own tenant. This is not "every administrator": other
  roles, roles held through a group, and roles a person is only eligible
  for are not seen (see "Not built").
- **Refused** when the user has no linked Microsoft 365 account, or the
  clinic's link is not `connected` (including `unverified`, and `error`:
  after a failed sync, account actions are refused until a sync succeeds).
- **Checked again at the last moment.** The claim tells the connector which
  tenant and which directory account to act on. `connector_command_started`
  takes the clinic's audit lock, which a disconnect, a verification and a
  sync also take, and compares both with what is linked at that moment. If
  the clinic is no longer connected to that tenant, or the user is no longer
  linked to that account, the command gets the final result `refused`
  (audited with `refused_at_start` and the reason) and no Graph write is
  made. A change that commits after that point is not seen: the window is
  the action itself, at most the deadline below.
- **At most once.** The connector records the command as started
  (`connector_command_started`) before its first Graph write and does not
  call Graph if that fails. A Graph write is never retried after a gateway
  error or timeout, only after an explicit 429 or 503.
- **A deadline well inside the lease.** Starting a command renews its lease
  (`command_lease_seconds`, default 120), so the lease measures the work and
  not the time the command waited behind others of its batch. From the
  start, the whole action, retry waits included, has one deadline: 60
  seconds, and never more than half the lease the database reported with
  the claim. The Graph client sends no request after the deadline, cuts a
  request's timeout to the time left, and gives up a `Retry-After` wait that
  would pass it; the result then says what was and was not done. The read
  of role memberships before a lock has the same budget, before the start.
- **A late result is accepted from the connector that started the command.**
  If the lease still runs out (a frozen process, a clock jump), the next
  claim gives the command the result `failed`, "interrupted before
  completion; not run again", and it is never handed out again. When the
  connector process that started it then reports what happened, that report
  replaces the interrupted result, once: it is audited as
  `command.late_result`, a `succeeded` completes the action request, and the
  stored account's `enabled` follows. Each connector process names itself
  with a random ID when it starts (`commands.started_by`); a late result
  from any other process is refused. If the process died, the record stays
  "interrupted": whether the action took effect is then unknown until the
  next sync, which overwrites `identity_accounts.enabled` with what the
  tenant says. The action request itself stays `failed`.
- **Kill switch.** At claim, and again when a command is marked started, the
  clinic and global AI kill switches are checked with the rule of
  `gateway_checkin` (0005/0006): commands requested by the AI operator are
  cancelled with `command.cancelled_by_kill_switch`. A result that arrives
  for a cancelled command is recorded as `command.result_after_cancel`.
- **Results** use the statuses of device results (succeeded, failed,
  refused, simulated) with the same effect on the action request:
  succeeded completes it, failed and refused fail it, simulated leaves it
  dispatched. The first result is final. `succeeded` is only accepted for a
  command that was marked started. The detail is a short sentence written by
  the connector: printable ASCII, at most 512 bytes, with anything that
  looks like a token removed; never a Graph response body. The function
  enforces the character set and length again.
- The connector checks its database login when it starts and refuses to
  start if the login (`services/connector/src/dbrole.ts`): is a superuser,
  has BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION; owns the tables, the
  database, a schema, or anything in schema `public`; can switch to or
  inherits from any role other than `cyreva_connector`; holds ADMIN option
  on any role, `cyreva_connector` included; has a privilege of its own on
  any table, column or sequence in schema `public`; may itself execute any
  function or procedure in schema `public`; or may create objects in the
  database or in any schema but its own temporary one.
  **Not checked:** privileges on objects outside schema `public` (other
  schemas, large objects, foreign servers, types, languages), anything in
  other databases of the cluster, and what `PUBLIC` is granted in system
  schemas. So this is a list of checks, not a proof that the login "can do
  nothing but `SET ROLE cyreva_connector`".
  `CYREVA_ALLOW_PRIVILEGED_DB=1` overrides the refusal for development and
  logs what was found.

Lock order: every function in migration 0007 that changes a link, a synced
row or an account command takes the clinic's audit lock
(`pg_advisory_xact_lock(hashtextextended(clinic_id::text, 0))`) before any
row lock, as ADR 0008 describes for the rest of the system.

Stored reasons and details are cut to printable ASCII in the database as
well. The database is expected to be UTF8 (`create database ... encoding
'UTF8'`); the function that does the cutting (`printable_ascii`) gives the
same result in an SQL_ASCII database, and a test runs it in one.

If the lock disables the account and the session revocation then fails, the
result is `failed` and says the account is disabled but sessions were not
revoked. Nothing is rolled back in the tenant. The connector reports the
half that happened, and `connector_command_result` then sets the stored
account's `enabled` to false and writes `account_disabled: true` into the
audit entry, so the account list agrees with the tenant at once and not
only after the next sync. The flag is believed only for a lock that was
marked started and is reported `failed`; the action request stays `failed`.

## Graph client

`packages/m365`. Token by client credentials at
`https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token` with scope
`https://graph.microsoft.com/.default`. With a certificate the client sends
a signed assertion (RS256, built with `node:crypto`; header `x5t#S256` by
default, `x5t` as a code option); with a secret, `client_secret`. Paging
follows `@odata.nextLink` only when it points at `https://graph.microsoft.com`,
up to 200 pages. 429 and 503 (and, for reads only, 502 and 504) are retried
at most three times, waiting for `Retry-After` capped at 30 seconds. Every
request has a 10-second timeout. Without a deadline, one call can therefore
wait up to 90 seconds on throttling alone, and a lock (two calls) up to 180;
the connector and the API always pass a deadline (`CallOptions.deadline`),
which bounds the whole call. The same client redeems a sign-in's
authorization code and validates the ID token
(`verifyAdministratorSignIn`). `fetch` is injected. The package writes no log lines at all; errors carry a
status and Graph's error code, never a body.

## Application permissions

**From memory. Check every name against Microsoft's permissions reference
before the app is registered, and prefer the narrowest permission that
Microsoft documents for each call.** We had no access to that documentation.

| Call | Application permission we believe is the least needed |
|---|---|
| `GET /organization` | `Organization.Read.All` |
| `GET /users` (basic properties) | `User.Read.All` |
| `GET /directoryRoles(roleTemplateId='…')/members` | `RoleManagement.Read.Directory` |
| `GET /reports/authenticationMethods/userRegistrationDetails` | `AuditLog.Read.All` (and the tenant needs Entra ID P1 or P2) |
| `GET /deviceManagement/managedDevices` | `DeviceManagementManagedDevices.Read.All` (and an Intune licence) |
| `POST /users/{id}/revokeSignInSessions` | `User.RevokeSessions.All`; if Microsoft does not offer it for applications, `User.ReadWrite.All` |
| `PATCH /users/{id}` `accountEnabled` | `User.EnableDisableAccount.All`; we believe it may need to be combined with `User.Read.All`, or replaced by `User.ReadWrite.All` |

Do not request `Directory.ReadWrite.All`. If only `User.ReadWrite.All` works
for the two write calls, record that here: it lets the app change far more
than this code uses.

## Not built, not verified

- **Never run against real Microsoft 365.** See the top of this record.
- The administrator sign-in is built and tested against the fake only. Its
  endpoints, claims and role ID are listed under "To check against
  Microsoft's documentation". The remaining gaps, and the dispute path and
  second check that are not built, are under "What verification still does
  not prove".
- `account.reset_password`, `account.disable_extended`, `account.delete`,
  offboarding: refused by the connector.
- Last sign-in time. It needs `signInActivity`, which we believe requires
  `AuditLog.Read.All` and Entra ID P1; the column stays null.
- Administrators who hold a role through a role-assignable group, or are
  only eligible for it (Privileged Identity Management), are not seen as
  administrators. Only direct members of Global Administrator, Privileged
  Role Administrator, Privileged Authentication Administrator, User
  Administrator and Security Administrator are. The role template IDs in
  `packages/m365/src/graph.ts` are from memory.
- Whether Microsoft lets an app with these permissions disable an
  administrator at all, which status it returns without an Intune or P1
  licence (we assume 403), and whether it accepts an `x5t#S256` thumbprint
  with RS256 rather than requiring PS256: all unverified.
- National clouds (US Government, China): only the worldwide endpoints.
- Delta queries and change notifications: every sync reads everything.
- Removing Cyreva's app from the clinic's tenant on disconnect. Disconnect
  stops all use of the tenant on our side and marks synced rows removed; the
  clinic's administrator must remove the enterprise application themselves.
- Credential rotation without a restart; alerting on a link stuck in
  `error`; any web page for this; Google Workspace; Defender.
- The callback's rate limit is per API process, not shared between
  processes, and is by address: many addresses can still use up the total.
  With `TRUST_PROXY` unset behind a proxy (the default) all callers share
  one address's allowance; the API only warns about it.
- The command deadline is enforced by the connector's own clock. A process
  that is frozen for longer than the lease in the middle of a Graph call is
  reported as interrupted; its late result is accepted afterwards, but
  between the two the record says `failed` for something that may have
  happened.
- A lease shorter than about 25 seconds leaves less than one request
  timeout of budget; the settings allow it, and commands would then mostly
  fail with "ran out of time".
