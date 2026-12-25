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
  the ID token has been validated, Microsoft's answer has been presented by
  the browser that started the sign-in on our own page, and the clinic's
  own manager has typed in the one-time code that browser was shown (see
  "Connecting a clinic").

## Connecting a clinic

Three steps. The first two come back to the same callback address, which is
the one redirect URI registered on the app; the second starts on a page of
this API next to it. The third is an ordinary API call by the clinic's
manager.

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

The sign-in does not start at Microsoft. It starts on a page of this API,
and Microsoft's answer counts only in the browser that pressed "continue"
on that page.

4. A manager or technician calls
   `POST /v1/clinics/<id>/integrations/microsoft365/verify`. It answers 409
   unless a consent is waiting. The API makes a one-time **start token**
   (192 bits, prefix `m365s_`), stores only its hash with the clinic, the
   caller, the caller's session, the claimed tenant, the hash of the consent
   state it follows (`consent_state_hash`) and a 15-minute expiry, and
   returns `signInUrl`: **an address of this API**,
   `<public address>/v1/integrations/microsoft365/sign-in?t=<start token>`.
   Microsoft's sign-in address is never returned to the manager, and neither
   is a state. A start token is not a state: the callback does not accept it.
5. Somebody opens that address.
   `GET /v1/integrations/microsoft365/sign-in?t=...` shows a fixed page with
   **the clinic's name and the provider's name** the link was made for, what
   continuing will do (a sign-in as Global Administrator, then a code; with
   the code the clinic's manager lets Cyreva Desk and that provider read the
   organisation's accounts and devices and lock, unlock and sign out
   accounts), the instruction to close the window if those are not their
   clinic and provider, and the sentence that the address of this page must
   not be sent to anyone. The GET changes nothing and sets nothing, so a
   mail scanner or link preview does not use the link up. No HEAD route.
6. The page's one button posts back to the same address.
   `POST .../sign-in?t=...` (`integration_sign_in_begin`) exchanges the
   start token, once, for what the sign-in needs: a state (192 bits, prefix
   `m365v_`), a nonce, a PKCE verifier, and a random 256-bit
   **browser-binding cookie**. The row then holds the hash of the state in
   place of the start token's, the hash of the nonce, the verifier, and the
   SHA-256 of the cookie, and expires **5 minutes** later (two table
   constraints refuse a begun sign-in that lives longer, and a start later
   than 15 minutes after the link was made). `integration.sign_in_begun` is
   audited. The answer is a `303` to **the claimed tenant's own authority**,
   `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize`, with
   `response_type=code`, `response_mode=query`, `scope=openid`, `state`,
   `nonce`, `code_challenge` (S256) and `prompt=select_account`, and a
   `Set-Cookie`:
   `__Secure-cyreva-m365-sign-in=<value>; Path=/v1/integrations/microsoft365; Max-Age=300; HttpOnly; SameSite=Lax; Secure`.
   (When `M365_REDIRECT_URI` is `http://`, which `server.ts` accepts for
   127.0.0.1 and localhost only, the cookie is named `cyreva-m365-sign-in`
   and has no `Secure`, because it would otherwise never come back.)
   `common` and `organizations` are never used: at those, an administrator
   of any tenant could answer. A POST that carries a `Sec-Fetch-Site`
   header with any value but `same-origin` (a form on another site) is
   answered with the page of step 5 and begins nothing. Nothing begins, and the link is spent, when the starter's
   session has ended or the consent has been replaced.
7. The administrator signs in; Microsoft sends the browser to the callback
   with `code` and `state` in the query. For a sign-in state the callback:
   - **spends the state because it was presented**, before anything else is
     looked at (`integration_verify_consume`): a known, open sign-in state
     is used up by a request without the cookie, with another browser's
     cookie, with `error`, with no code, and by a request that arrives
     while the address is over its rate limit, short of the saturating
     flood described under "The browser routes". The
     verifier is erased in the same statement. A request that names
     `state` more than once is never acted on, and **every well-formed
     state it names is spent** (`integration_state_spend`, audited
     `answer_not_in_query`, `via: repeated`), wherever the real one stands
     among them and however many there are. (Before, only the first four
     distinct states were spent: a real state named fifth stayed open and
     the same code and state, presented once afterwards in the starting
     browser, showed the confirmation code.) The states are read from the
     request's address itself, not from the framework's parsed query, and
     are spent in one statement, in the order of their hashes. What bounds
     that work is the size of the request: Node refuses a request head
     over 16 KB with 431 before the API sees it, so an address names at
     most about 360 states. Known limit: such an over-long request is not
     read at all, so a state named in it is not spent; it is in the
     position of an address that was never presented, which is one of the
     cases listed under "What verification still does not prove";
   - goes on **only if the request carries the cookie whose hash was stored
     in step 6**. Otherwise the function hands out neither the verifier nor
     the nonce hash, `integration.verify_refused` is audited with
     `not_the_browser_that_started`, and the answer is the failure page.
     Microsoft is not called;
   - takes the cookie back (`Max-Age=0`) whatever the outcome;
   - refuses the state unless the starter's session is live and the consent
     that is waiting is the very one the link was made after (same consent
     state, not merely the same tenant);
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
     the hashes of the consent state and of this sign-in state, the session
     the link was made with, and the hash of a one-time code.
     `integration.sign_in_verified` is audited with the tenant ID, the
     administrator's object ID and `connected: false`. The link stays
     `unverified`.
   A refusal is audited as `integration.verify_refused` with one of a fixed
   list of reasons (`not_the_browser_that_started`, `answer_not_in_query`,
   `not_global_administrator`, `wrong_tenant`, `bad_signature`,
   `tenant_not_readable`, ...), never with anything from the token.
8. The callback answers with a fixed page for the administrator. It shows:
   - **the clinic's name and the provider's name the sign-in was started
     for**, a second time, read from our database, cleaned (see "Names")
     and HTML-escaped;
   - **a one-time confirmation code**: 8 characters drawn with
     `crypto.randomInt` from 31 (`A`-`Z` and `2`-`9` without `I`, `L`, `O`,
     `0`, `1`), shown as `XXXX-XXXX`; about 40 bits;
   - the instruction to give the code to that clinic's manager only if the
     names are the ones expected, and to close the page otherwise.
   Nothing of the tenant is on the page: not its ID, not its name.

**An answer that does not come in the query is never used.**

- `response_mode=form_post`: `POST /v1/integrations/microsoft365/callback`
  reads `state` from the form, spends that state (`integration_state_spend`),
  audits `answer_not_in_query` (`via: form_post`) and shows the failure
  page. The code in the form is not looked at, with or without the cookie.
  A form that names several states has every well-formed one spent, in one
  statement, as a repeated state in the query has; so has the body sent to
  `.../callback/spend` below. A form is at most 64 KB (about 1,450
  states; the tests spend the last of 1,401); a larger
  one is refused unread with 413 and spends nothing.
  (A cross-site POST does not carry a `SameSite=Lax` cookie anyway.)
- `response_mode=fragment`: the browser keeps `#code=...&state=...` to
  itself and asks the server for the callback with no query. The answer is
  the failure page with one fixed inline script, the only script this API
  serves, allowed by `script-src 'sha256-...'` in that page's
  Content-Security-Policy (`connect-src 'self'`, everything else `'none'`).
  The script reads `state` from the fragment, removes the fragment from the
  address bar and the history entry (`history.replaceState`), and posts the
  state, and nothing else, to
  `POST /v1/integrations/microsoft365/callback/spend`, which spends it,
  audits `answer_not_in_query` (`via: fragment`) and answers 204 with no
  body whatever it was sent. The code is never read from a fragment, by the
  script or by the server.
- The failure page and the "too many requests" page both say: do not send
  the address of this page, or of the page before it, to anyone, whoever
  asks.

The code is stored only as SHA-256 over a fixed label, the clinic ID and the
code. It is not in the audit log, not in any API answer and not in the
request log. A new sign-in replaces the pending confirmation and its code.

What is stored for a sign-in: before "continue", the hash of the start
token, the tenant and the hash of the consent state. After it, the hash of
the state (the start token's hash is overwritten), the hash of the nonce,
the hash of the cookie, and the PKCE verifier in clear text, because it has
to be sent to Microsoft when the code is redeemed. The verifier is not a
credential (it is useless without the authorization code and the app's own
credential), the application role can neither write nor read it (only
`integration_sign_in_begin` writes it), and it is erased when the state is
presented, spent, cancelled by a disconnect, or has expired. No access
token, ID token, authorization code, nonce, start token or cookie value is
stored.

### Step 3: the clinic's manager confirms

9. The manager of that clinic calls
   `POST /v1/clinics/<id>/integrations/microsoft365/confirm` with
   `{"code": "XXXX-XXXX"}` (case, spaces and the hyphen are ignored). Only a
   manager token of that clinic is accepted: a technician and the AI
   operator get 403, another clinic's manager 404, and none of those counts
   as an attempt. A body that is not exactly one `code` that is a string of
   1 to 64 characters gets 400 and is not counted either; every such string
   is counted, also one of only spaces and hyphens.
   `integration_confirm` then, under the clinic's audit lock:
   - refuses when there is no pending confirmation, or it is older than
     **10 minutes** (a table constraint refuses a longer life): 409;
   - refuses when the consent that is waiting is no longer the one the
     confirmation was made for (it compares the tenant and the consent
     state hash): 409;
   - refuses, and discards the confirmation, when **the API session the
     sign-in link was made with has ended**: that token revoked or expired,
     or its holder no longer an active manager of the clinic or a
     technician of its provider. 409, audited with `starter_session_ended`.
     This holds whoever submits the code, another manager of the clinic
     included;
   - on a wrong code counts the attempt: 403 with the attempts left. The
     **fifth** wrong code discards the confirmation; the administrator has
     to sign in again;
   - on the right code links the clinic: `status = 'connected'`, the
     tenant is reserved for it (the reservation trigger refuses a tenant
     another clinic took in the meantime: 409), and `integration.connected`
     is audited with the tenant, the administrator's object ID, who started
     the sign-in and who confirmed (the actor). If the clinic was connected
     to another tenant, what that tenant synced is retired in the same
     savepoint as the new link: a clinic that loses the new tenant to
     another clinic in that moment (409) stays connected to its current
     tenant with every synced account and device as it was.
   Refusals are audited as `integration.confirm_refused` with a reason and
   the attempts left, never with what was typed.
10. The status route shows `confirmation: {expiresAt, attemptsLeft}` while
    one is pending and the session that started its sign-in is live, and
    never the code.

**The chain.** A link is made only when all of these belong to one clinic
and follow one another: the consent state (started with a live session of
that clinic's manager or its provider's technician), the waiting consent
that names that state, the sign-in link that names that consent state, the
"continue" that turned the link into a state and a cookie, Microsoft's
answer presented with that state by the browser holding that cookie, the
validated sign-in for the tenant the consent claimed, the pending
confirmation that names both states and the session, and the confirmation
by the clinic's manager. A newer consent callback, a newer sign-in or a
disconnect breaks it at any point. The end of the session a step was
started with breaks it too: the consent state's session until the consent
callback, and the sign-in link's session from the link until the manager's
confirmation.

### Names

The clinic's and provider's names are the only thing on the two pages that
tells an administrator whom they are connecting to. Migration 0007 puts a
check constraint on `clinics.name` and `providers.name`: not empty, at most
80 characters, no control characters or line and paragraph separators, none
of a fixed list of invisible formatting characters (bidirectional marks,
embeddings, overrides and isolates U+061C, U+200E, U+200F, U+202A-U+202E,
U+2066-U+2069; zero-width and other U+200B-U+200D, U+2060-U+206F; U+00AD,
U+180E, U+FEFF, U+FFF9-U+FFFB, tag characters U+E0000-U+E007F), no run of
spaces and no space at either end. Names stored before are cleaned by the
migration (an empty result becomes "Unnamed clinic" or "Unnamed provider"),
and each changed clinic name is audited as
`clinic.name_normalised_by_migration`. Before a name is written into a
page, `displayName` in `services/api/src/m365.ts` filters it again by
Unicode category (controls and separators to spaces; all of Cf, Cs, Co and
Cn removed) and cuts it to 80 characters. What this does not do: it does
not stop a name that is plain text and misleading ("IT Support", or another
clinic's name), and it does not stop look-alike letters from another
script. Clinic names are set by provisioning, not through any API route.

### The browser routes

`GET` and `POST /v1/integrations/microsoft365/sign-in`,
`GET` and `POST /v1/integrations/microsoft365/callback`, and
`POST /v1/integrations/microsoft365/callback/spend`. None takes a bearer
token.

- A state or start token that does not have the exact shape the API issues
  is refused with 400 before anything else happens: no database work, and
  no use of the rate limit.
- **Rate limit.** Requests are counted per client address and in total, in
  this process only (default 20 per address and 300 in total per minute). A
  request that is turned away does not count towards the total. Within the
  limit a request goes ahead. Beyond it:
  - a `GET` of the callback or the sign-in page is answered 429 **unless
    the state or start token it carries is live** (known, unused,
    unexpired), which the API asks the database in one statement
    (`integration_state_live`). A live one goes ahead as if there were no
    limit, and so is spent in the usual way. Somebody else's flood of
    made-up states therefore does not turn a real answer away or leave it
    unspent, as long as fewer than 5000 over-limit look-ups are waiting
    (see below);
  - a `POST` to the callback or to `.../spend`, and a `GET` of the
    callback that names more than one state, spend every state they name
    all the same.
  A request that names several states counts once against the limit,
  however many it names, and costs one statement.
  These over-limit statements share two database connections and a queue of
  at most 5000 waiting requests. Only when more than that are waiting at
  once is a request answered 429 (or its POST ignored) without the look-up;
  a real answer arriving in that moment is turned away unspent, and can be
  presented again within its five minutes, by the browser holding the
  cookie only. A database error during the look-up also gives 429.
  What the limit still saves is the rest of the work a request with a
  made-up state would cause; what it no longer saves is one indexed look-up
  per such request.
- The client address is the TCP peer unless `TRUST_PROXY` is set
  (`services/api/src/proxy.ts`): a number of proxy hops (1-16), or a
  comma-separated list of at most 32 proxy addresses or CIDR ranges.
  - Behind a reverse proxy without it, every caller has the proxy's address
    and they all share the allowance of one address (20 a minute by
    default): there is no limit per caller, and once anyone has used the
    allowance up, every well-formed request from anyone costs the look-up
    above. Live states and links are still answered. That is still the
    default. The API cannot see a proxy, so it warns in its log at start
    when `M365_REDIRECT_URI` is an `https://` address (it serves plain HTTP
    itself, so something in front of it terminates TLS) and `TRUST_PROXY`
    is unset; it does not refuse to start.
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
- The pages are fixed text: consent recorded and more steps needed (200),
  the sign-in page (200), signed in and waiting for the manager's
  confirmation (200), not connected (400, 403, 409, 502 or 503), not
  connected with the fragment script (400, for a callback `GET` with no
  `state` in its query), and too many requests (429). Nothing from the
  request is put into a page, not even the start token (the sign-in page's
  form posts to the address it was opened with); the sign-in page and the
  confirmation page hold the clinic's and provider's names from our
  database, cleaned and escaped, and the confirmation page the code. Every
  page is sent with `Cache-Control: no-store`, `Referrer-Policy:
  no-referrer`, `X-Frame-Options: DENY` and a Content-Security-Policy of
  `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action
  'none'`, except that the sign-in page has `form-action 'self'
  https://login.microsoftonline.com` and the fragment page allows its one
  script by hash and `connect-src 'self'`.
- The callback never redirects. The one redirect of these routes is the
  303 of `POST .../sign-in`, always to
  `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize`. For a
  consent callback the status depends on the state and the shape of the
  request only (200, 400, or 409 when the state was spent in the same
  moment), never on the tenant named. 403 and 502 are answered only for a
  sign-in state presented with its cookie.
- The form parser these routes need (`application/x-www-form-urlencoded`,
  kept as text) is registered for them alone; every other route of the API
  still refuses that content type.
- **The request log holds no query string, no header and no body.**
  `server.ts` logs each request with its method and path only
  (`services/api/src/logging.ts`): `code`, `state`, `tenant`, the start
  token `t` and every other parameter, on these routes and on all others,
  is cut off before the line is written, and the `cookie` and
  `authorization` headers are not among the fields written. This is true of
  the API's own log; a reverse proxy or load balancer in front of it keeps
  its own access log, and that one must be configured not to record query
  strings for these paths.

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
- A disconnect spends every state and sign-in link still open for the
  clinic and drops a waiting consent and a pending confirmation: a consent,
  link, sign-in or code used after the disconnect does not reconnect the
  clinic.

### To check against Microsoft's documentation

Written from memory, exercised only against the fake. **Check each before
the app is registered:**

- the authorize endpoint `/<tenant>/oauth2/v2.0/authorize` and its
  parameters, including `prompt=select_account` and `response_mode=query`;
- what Microsoft does with `response_mode=fragment` and
  `response_mode=form_post` on a code request for a confidential client
  (we assume it honours both, and built for both), and that it never adds
  parameters to the registered redirect URI that would change its path;
- that the browser sends a `SameSite=Lax` cookie on the redirect back from
  Microsoft (a top-level `GET` navigation), also after an interactive
  sign-in with several steps, in the browsers clinics use. If one does
  not, the sign-in fails closed with the failure page;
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

What the three steps establish, in the order they happen:

1. Somebody opened the sign-in link in a browser and pressed "continue" on
   a page that showed this clinic's and this provider's names. (With one
   exception: see "The first page can be skipped" below.)
2. A Global Administrator of the tenant completed, at Microsoft, the
   sign-in that "continue" started.
3. Microsoft's answer was presented to this API, in the query string, by
   **the browser that pressed "continue"**, within five minutes, and before
   anybody else presented that state. Only that browser was shown the page
   with the clinic's and provider's names and the code.
4. Somebody who has the code passed it to a manager of this clinic within
   ten minutes, while the session that asked for the link was still live.

So the code is no longer given to whoever presents the redirect address. An
address copied out of the administrator's browser, or sent on by the
administrator ("it failed, send me the address"), is worth nothing in
another browser, and has normally been used up by the administrator's own
browser before it can be copied.

What they do **not** establish:

- **That the person who pressed "continue" is the person who signed in at
  Microsoft, when the two cooperate or share a browser.** Steps 1 and 3 are
  tied to one browser; step 2 happens at Microsoft and is tied to it only
  through the state. An attacker who presses "continue" in his own browser
  holds the cookie; he can then send the victim's administrator Microsoft's
  address. Three things have to go his way after that, all inside the five
  minutes: the administrator signs in at an address that did not come from
  our page; the administrator's own browser does **not** deliver the answer
  to this API (if it does, the state is spent and the administrator sees
  the failure page); and the administrator sends the resulting address to
  the attacker, against what the page says. The second happens when
  - the attacker floods the callback hard enough that more than 5000
    over-limit look-ups are waiting when the administrator's answer
    arrives: it is then answered 429 unlooked-at and the state stays open.
    A reviewer reproduced this against the real server process; it needs a
    sustained flood during the administrator's sign-in; or
  - the administrator's browser cannot reach this API at that moment (no
    route, a filter, a proxy error), so the address with `code` and `state`
    stays in the address bar unused; or
  - the address was presented only inside a request too large to be read
    (a request head over 16 KB is refused with 431 by the HTTP server, a
    form over 64 KB with 413), which spends nothing; or
  - the attacker changed `response_mode` to `fragment` **and** the fragment
    page's script did not run or could not reach `.../callback/spend`
    (scripts disabled, an extension that blocks inline scripts, a network
    filter). With the script running, the state is spent and the fragment
    is removed from the address bar before it can be copied.
  In those cases the attacker presents the address in the browser that
  holds the cookie and is shown the code, and the administrator never saw a
  page of ours with the names. We cannot close this without the answer
  reaching us: nothing in a redirect address says which browser Microsoft
  gave it to. What limits it is five minutes, one use, and the sentence on
  our pages. That Microsoft honours `response_mode=fragment` for this kind
  of request is our assumption; the fake does.
- **That the administrator read either page, or did not knowingly go
  along.** This is the case that remains when everything above works as
  built. A manager of clinic A sends clinic B's Global Administrator the
  sign-in link. B's administrator opens it in their own browser, is shown
  "Clinic A, provider X" and what continuing does, presses "continue",
  signs in, is shown "Clinic A, provider X" again with a code and the
  sentence that whoever sent them here would get access to their
  organisation's accounts, and reads the code out to A's manager anyway.
  B's tenant is then linked to clinic A. Nothing in this code stops an
  administrator who does that, whether they were deceived (a clinic can be
  named to mislead; see "Names") or agreed. The two pages are the only
  defence, and the audit log names the administrator's object ID, who made
  the link and who confirmed.
- **The first page can be skipped.** `POST .../sign-in` tells a form on
  another site by its `Sec-Fetch-Site` header and begins nothing for it. A browser that does not send
  that header (old ones) can be made, by a page the attacker controls, to
  post the form without showing our page: the cookie is then set in the
  administrator's browser and it goes straight to Microsoft. The
  administrator still gets the confirmation page with the names and the
  warning before any code exists, in their own browser; they have seen the
  names once instead of twice.
- **That nobody else can use the administrator's browser.** Whoever
  controls that browser (malware, an extension, a shared profile) holds the
  cookie and sees the page.
- **That the consent came from the tenant.** The consent callback is
  unsigned and counts as a claim only. What stands in for it is the
  `/organization` read after the sign-in, which shows that the tenant has
  let our app in at some time, not that it did so for this clinic. A tenant
  that consented for its real clinic can therefore be claimed by another
  clinic without a second consent; the sign-in, the browser binding and the
  code are what stop that.
- **Guessing.** A manager who got a victim administrator to sign in, but not
  to hand over the code, has five guesses at about 40 bits per sign-in.
- **Who of a clinic's managers confirms.** Any manager of the clinic may
  start and confirm, and one may confirm what another (or a technician of
  the provider) started, as long as the starter's session is live; the
  audit log names who started the sign-in, which administrator signed in,
  and who confirmed.
- **Anything about a human signed in to Cyreva Desk.** There is no human
  sign-in yet (API callers use bearer tokens), so the cookie binds
  Microsoft's answer to a browser, not to a person or to the manager.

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

- A callback request with any well-formed sign-in state takes the binding
  cookie back, so a third party who gets the administrator's browser to open
  such an address during the sign-in makes that sign-in fail (it has to be
  started again; nothing is linked). The cookie should be taken back only
  for the state it belongs to.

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
- The browser routes' rate limit is per API process, not shared between
  processes, and is by address: many addresses can still use up the total.
  Using it up no longer turns a live state or link away (see "The browser
  routes"); it makes every further well-formed request cost one database
  look-up, through two connections. With `TRUST_PROXY` unset behind a proxy
  (the default) all callers share one address's allowance; the API only
  warns about it.
- A way to stop a sign-in whose answer never reached us from being
  presented by the person who started it (see "What verification still
  does not prove"), and any binding of the sign-in to a human signed in to
  Cyreva Desk.
- The command deadline is enforced by the connector's own clock. A process
  that is frozen for longer than the lease in the middle of a Graph call is
  reported as interrupted; its late result is accepted afterwards, but
  between the two the record says `failed` for something that may have
  happened.
- A lease shorter than about 25 seconds leaves less than one request
  timeout of budget; the settings allow it, and commands would then mostly
  fail with "ran out of time".
