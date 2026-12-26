# ADR 0012: The manager portal, first slice

Status: accepted for the skeleton. The sign-in is a development sign-in and
must be replaced before any clinic uses the portal; see "What the sign-in is
and is not" and "Before a pilot".

Until now Cyreva Desk had no screen. A manager could approve a wipe, read an
alert or open a ticket only with `curl` and a bearer token. This slice gives
the clinic manager six screens over the existing API, and adds to the API
only what those screens could not do without.

## What was built

`apps/portal` (`@cyreva/portal`), in two parts.

**A server** (`src/server`, plain `node:http`, run with
`node --experimental-strip-types`). It does two things: it serves a fixed
set of static files, and it forwards an allow-list of `/v1` routes to the
API. It holds nothing: no database login, no session, no cookie, no token
store, no secret of any kind.

**A client** (`src/client`, TypeScript compiled by `tsc` to ES modules, no
framework and no bundler), which is the whole user interface.

Screens: Waiting for you (approve or refuse a request), Alerts (list and
one alert), Computers, Help requests (list, one conversation, open, reply),
Updates (daily summaries and security notices), Safety settings (kill
switch, the AI operator's state, the isolation allow-list).

Every screen reads the real API. There is no sample data in the application.

## Decisions

### 1. No framework, no bundler, no new runtime dependency

The design plan names Next.js for the web apps (section 8, "Technology choices"). This
slice departs from it on purpose. The first slice's risk is not in rendering
six screens; it is in putting text from devices, staff and a model in front
of the person who approves a wipe. With no framework, "how can text become
markup here?" has a short answer that a test can check: one file
(`dom.ts`) creates every element, with `createElement`, `createTextNode`
and `textContent`, and nothing in the client parses HTML. The portal's
`package.json` has no runtime dependency at all; its development
dependencies are the database package, `pg` and `@types/pg`, used by the
end-to-end tests.

Revisit when real sign-in lands: a server-held session, an OIDC client and
a second app (the technician console) are where a framework starts to pay
for itself. Nothing here prevents the move: the client is typed modules
over a small API layer.

### 2. Same origin, through a proxy with an allow-list; no CORS on the API

The browser talks only to the portal's own origin. The portal server
forwards these routes and no others (clinic and id segments must be
lower-case UUIDs; the match is made on the request target exactly as sent,
with nothing decoded first):

`GET /v1/me`; `GET alerts` (`status`, `limit`, `after`), `GET alerts/:id`;
`GET devices`; `GET actions` (`status`, `limit`, `after`), `POST actions/:id/approve`,
`POST actions/:id/decline`; `GET tickets` (`status`, `limit`,
`beforeNumber`), `POST tickets`, `GET tickets/:id`,
`POST tickets/:id/messages`; `GET manager-updates`;
`GET` and `PUT ai-kill-switch`; `GET ai-operator`;
`GET` and `PUT isolation-allow-list`.

Rules of the proxy, each with a unit test against a stub upstream
(`apps/portal/test/server.test.ts`):

- One fixed upstream (`PORTAL_API_URL`, which must be https or a loopback
  http address). Redirects are not followed. 15 seconds for an answer.
- Of what the browser sent, only `authorization`, the fact that the body
  is JSON (`content-type`) and the body itself go upstream; `accept` is set
  by the portal to `application/json` whatever the browser asked for. A
  `cookie` header is never forwarded, nor any `x-forwarded-*`, nor any other
  header of the client's. The upstream request is made with Node's `fetch`,
  which adds headers of its own that say nothing about the client:
  `accept-encoding`, `accept-language: *`, `sec-fetch-mode: cors`,
  `user-agent: node`, `host`, `connection` and, for a write,
  `content-length`.
- Only JSON comes back, with its status and `retry-after`. Everything else
  the upstream sent, `set-cookie` above all, is dropped.
- A request with no `Authorization: Bearer` header is answered 401 by the
  portal itself and never reaches the API.
- A write must be `application/json` and at most 64 KB (the API's limit).
- A request whose `Origin` is not the portal's own, or whose
  `Sec-Fetch-Site` is not `same-origin` or `none`, is refused (403); a
  request whose `Host` is not the portal's own is refused (421), which is
  what stops a page that has re-pointed its own DNS name at 127.0.0.1.
- The order of the checks is: the form of the target (an absolute-form or
  scheme-relative target is 400), then `Host` (421), then `..`, `%2e`,
  `%2f`, `%5c` or a backslash anywhere in the target (404), then the static
  files, then the allow-list of routes. For a route that is forwarded, an
  unknown query key, a repeated key or a value that is not a plain word is
  refused (404) before the origin, the token or the body is looked at. One
  key is not a plain word: `after`, the cursor of the alert and action
  lists, must be a lower-case UUID, like an id in a path.
- **A static file's query is ignored**, not refused: `GET /?x=anything`
  and `GET /app.css?zzz=1&zzz=2` answer 200 with the file. Nothing of the
  query is read, logged or put in the answer, and the client reads only
  the fragment (`#/...`), which it reduces to one of its fixed routes.
- Static files are read into a map when the server starts and looked up by
  exact path: there is no file system access at request time.
- The log line for a request is its method, its path without the query, the
  status and the duration. No header, no body.

**The proxy is not the tenancy boundary. The API is.** The allow-list only
keeps this origin from being a way to reach a technician's or the
operator's routes; which clinic a token may see is decided by the API and
by row-level security, exactly as before (ADR 0001).

**The proxy does not look at whose token it forwards.** It checks that an
`Authorization: Bearer` header is there and nothing more about it. So a
technician's or the AI operator's token works through the portal's origin
on the allowed routes exactly as it does against the API directly: a
technician's token reads `GET /v1/me`, and the devices, alerts and tickets
of every clinic of its provider; the operator's token reads what the API
lets it read. Only the client's sign-in screen refuses a token that is not
a manager's. This was reviewed and left as it is, on purpose: the portal
gives such a token nothing it does not already have at the API, a check at
the proxy (one `GET /v1/me` per token) would make the portal hold state
about tokens, which it does not, and the sign-in is to be replaced before
a pilot in any case. Until then the manager's origin is a working path for
provider-wide tokens, and must be treated as one: it is not to be exposed
where the API itself would not be.

The API sends no CORS headers, and a test now holds it to that.

### 3. Text from outside is text

The API already marks what a device, a directory or a person wrote as
`{"untrusted": true, ...}` and what a model wrote as
`{"modelWritten": true, ...}`. The client:

- decodes every answer in one module (`decode.ts`) into `Untrusted`,
  `ModelWritten` or a `Phrase`. A fixed value (a status, a severity, an
  action code) is looked up in a table of the portal's own words; a value
  that is not in the table is shown as "Not recognised" with the raw value
  beside it as untrusted text. The **names** of detail fields are
  device-chosen and are treated as untrusted too. A bare string where
  marked text was expected is treated as untrusted, never as more;
- renders `Untrusted` in a `<bdi>` (so that right-to-left characters cannot
  reorder the label beside it), clamped in length, and `ModelWritten`
  inside a bordered block headed "Written by the AI assistant. Check before
  acting on it.";
- never builds a link from data (the element builder has no `a`), never
  sets a `style`, `href` or `src`, and makes routes only from fixed words
  and UUIDs.

Behind that, on every response the portal server writes: a file, a
forwarded answer, a refusal of its own, and also the answer to a request
Node's parser gives up on before the portal's code sees it (a malformed
header line is 400, headers that are too large are 431, a request that
takes too long is 408). Node would answer those bare; the server answers
them itself (`clientError` in `server.ts`), and a unit test sends both
kinds over a raw socket and checks the full set:

```
content-security-policy: default-src 'none'; script-src 'self'; style-src 'self';
  img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none';
  frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'
x-frame-options: DENY
x-content-type-options: nosniff
referrer-policy: no-referrer
cross-origin-opener-policy: same-origin
cross-origin-resource-policy: same-origin
permissions-policy: camera=(), microphone=(), geolocation=()
cache-control: no-store
```

and `strict-transport-security` when the portal's origin is https. With
Trusted Types set to allow no policy at all, `innerHTML = "<...>"` throws
in the page: the end-to-end tests show it.

Two independent tests: a scan of the client's source for every way a page
turns a string into markup, script or a link (`test/scan.test.ts`), and
Playwright runs over a clinic whose every name, fact, ticket, parameter,
result and model-written text is `<img src=x onerror=...>`, `<script>`,
`javascript:` and markdown links (`e2e/security.e2e.ts`).

The portal does not rely on upstream checks. The database refuses some
hostile text (alert detail names outside a closed list, for one), so the
tests also replace the API's answer on its way to the page with a hostile
one. Worth recording: the API **accepts** markup in what the AI operator
writes. `operator_text_ok` refuses addresses and text-hiding characters,
not `<` or `>`, so `<script>` in an incident notice travels the whole real
path. That is right: escaping belongs where text is put on a page, and it
is there.

### 4. Approval: one object is shown and sent

The API dispatches a stored request only if the approval echoes its action,
target and parameters exactly (ADR 0002). The portal builds one frozen
object `{action, targetId, params}` from the row it shows. The card renders
it. Before a dialog opens, the request is fetched again (looked for through
every page of the waiting list) and compared; if it is gone, or the object
differs, or the **name** of its target differs, the page says "This request
changed" and stops, and both lists are read again. The name is not part of
the object and is not sent, but it is what a person reads, so a request
whose computer is now called something else is not the request the card
showed. The dialog is then drawn from the row just fetched (its name, its
`executable` and `supported`) and from the same object, and the request
body is `JSON.stringify` of that object. For an action that will have an
effect the confirm button does nothing until "I understand this cannot be
undone." is ticked. Focus starts on Cancel.

After a decision that got a definite answer, both lists are read again and
the request is shown under "Decided requests" with its `decision`,
`decidedAt`, `status`, `commandStatus` and `resultStatus` as the API
reports them. A decision that got **no** definite answer (the portal's
15-second limit, a broken connection, a 5xx) is a different case, see
decision 12. The agent still refuses `device.wipe`, so an approved wipe
truthfully ends as "It did not work / The computer refused", and the card
says beforehand that it will. A tier 3 action that is not a device action
has nothing to carry it out at all: since the review its approval ends as
`approved_not_run` with no command ("After the review", decision 7), and
the card and the dialog say so instead of promising an effect
(decision 13).

### 5. A manager can now refuse

Before this slice a request could only be approved; one nobody approved
stayed `pending_approval` for ever. `POST .../actions/:id/decline`:

- manager only; the same echo body as approve;
- runs through the same `decide` path as approve, so in the lock order of
  ADR 0008: decision lock, audit lock, the row `FOR UPDATE`, then the audit
  entry. `locking.test.ts` races an approve against a decline of one
  request, in both orders and simultaneously: exactly one wins;
- an echo that does not match is 409 and audited `action.approval_refused`
  (with `decision: "decline"`);
- the decider must be an active manager of that clinic;
- sets status `declined`, records who in `action_declines`, audits
  `action.declined`.

The word is "declined", not "refused": `refused` is already a device's
answer to a command, and `action.approval_refused` already means an
approval attempt that was not accepted. The screen says "Refuse".

Differences from approve, on purpose: the policy engine is not consulted
(declining causes nothing to happen), and a manager may decline a request
they made themselves (the rule against approving one's own request exists
to stop one person causing an action alone; declining causes none).

Migration `0012_action_declines.sql` widens the status check and adds the
table, with the same row-level security policy, grants and same-clinic
composite foreign key as `action_approvals`. Readers of
`action_requests.status` were checked: the daily brief counts by outcome
and by `pending_approval`; the operator's context lists recent requests by
their own statuses; the alert and command triggers act only on
`dispatched`. None needed a change.

### 6. Other API additions

- `GET /v1/me`: there was no way to learn from a token which clinic it is
  for. Returns the kind, the ids, and for a manager the clinic's name and
  the user's display name, role and status, read under the token's own
  scope. A technician gets `clinic: null`.
- `GET .../ai-kill-switch`: only `PUT` existed, so the state could not be
  shown. Returns `{on, platformOn}`. Not for the AI operator's token.
- `GET .../actions`: `?status=`, and per row `target: {kind, name}` with
  the device's hostname, the user's display name or the clinic's name,
  marked untrusted. The existing keys are unchanged. The route now refuses
  unknown query keys with 400. As first built the list was the newest 100
  of a status and no more, so with more than 100 waiting requests the
  oldest could not be reached at all; "After the review" gives it pages.
- `cache-control: no-store` on every API response that sets none.

## After the review

Two reviews of the slice found things the API itself had to change. Each has
a test that fails on the code as first built. Schema: migration
`0013_portal_followups.sql`; 0001 to 0012 are as they were.

### 7. An action nothing can carry out is not "dispatched"

The catalogue says what may be requested and who must agree. Whether
anything exists that takes an agreed action and carries it out is a
different fact, and it was written down nowhere: approving
`breach.notify_regulator` set the request to `dispatched` and queued a
command whose "device" was the clinic, for nothing to collect, and the
manager was told a report would be sent.

`services/api/src/executors.ts` now holds that fact. There are two
executors:

- **The agent** takes every device action. The API cannot know what the
  agent on a given computer can do, so the agent has the last word: this
  version carries out `device.restart`, `device.lock`, `device.isolate`
  and `device.release` (a test holds that list to `agent/actions.go`) and
  answers `refused` to `device.wipe` and `device.patch`.
- **The Microsoft 365 connector** is the platform's own code of the same
  release, so its list is known exactly: `account.revoke_sessions`,
  `account.lock`, `account.unlock` (`SUPPORTED_ACCOUNT_ACTIONS`). No other
  account action is sent to it.

Nothing takes anything else: `account.delete`, `account.offboard_permanent`,
`account.reset_password`, `account.disable_extended`, every clinic-level
action (`data.delete`, `breach.notify_regulator`,
`breach.notify_individuals`, `clinic.change_policy`) and every message
action.

One rule follows, in the one place a command is queued: **a command is
queued only for an action that has an executor.** Otherwise the decision is
recorded and audited, and the request's status says nothing was sent.

| What happened | `outcome` (the engine's, stored as made) | `status` | command |
|---|---|---|---|
| A manager approved an action with an executor (`device.wipe`) | `require_approval` | `dispatched` | queued |
| A manager approved an action with none | `require_approval` | `approved_not_run` (new) | none |
| The policy let an action with an executor run at once | `execute`, `execute_pending_confirmation` | `dispatched` | queued |
| The policy let an action with none run at once | `execute`, `execute_pending_confirmation` | `not_run` | none |

`approved_not_run` is a new value of `action_requests.status`: the
approval row exists, the audit entry `action.approved` carries
`executable: false, command_queued: false`, and nothing else happens. It is
final, like `declined`. From `dispatched` a request goes on as before
(`completed`, `failed`, `cancelled`).

Three keys say it on every row of `GET actions`:

| Key | Meaning | `device.isolate` | `device.wipe` | `breach.notify_regulator` |
|---|---|---|---|---|
| `executable` | a command for the action has somewhere to go | true | true | false |
| `executor` | where: `agent`, `connector`, null | `agent` | `agent` | null |
| `supported` | that executor carries it out in this version | true | false | false |

The answers to `POST actions` and to an approval carry `executable`.

The policy engine is untouched. A tier 3 action still waits for a clinic
manager whoever asks, the approval still passes through `evaluate` with the
approver's role read in the same transaction, a manager still cannot
approve their own request, and autonomy still cannot lower any of it. The
engine decides whether an action MAY run; `executable` says only whether a
command for it has anywhere to go.

Considered and not done: treating `device.wipe` as having no executor,
since the agent refuses it. That would be one list instead of two keys. It
was left as it is because the command does reach something that answers
truthfully ("refused", "not supported by this agent version"), because the
API cannot know that a newer agent on some computer would not carry it
out, and because the approve, queue, hand over and report path is tested
end to end with exactly that command (the smoke test and the portal's
end-to-end tests). The cost is that `executable: true` does not mean "this
will happen"; `supported: false` is what says the agent will refuse. If a
wipe should not be queued until an agent can carry one out, the change is
one line in `executorOf`.

What the portal does with it is decision 13: where `executable` is false
an approval card and dialog promise no effect and say nothing of a computer
checking in, and where `supported` is false they say that the program on
the computer will refuse.

### 8. Lists have pages, and alerts are ordered by severity

- `GET alerts`: ordered by severity (critical, high, medium, low), then
  newest first. With the old order (newest first), 201 open alerts hid the
  oldest, a critical one. `?after=<alert id>` gives the page after that
  alert; the answer has `total` (what matches the filters, on every page),
  `hasMore` and `nextAfter`. The default page stays 50, the largest 100.
- `GET actions`: `?limit=` (default and largest 100), `?after=<request
  id>`, and `total`, `hasMore`, `nextAfter` in the answer. `?status=decided`
  lists the requests that needed a manager's decision and no longer wait
  for it (`outcome = require_approval` and `status <> pending_approval`),
  the latest decision first (a request closed without a person's decision is
  placed by when it was asked), so the page no longer filters the newest 100
  of everything and a request just decided is always at the top.
  Rows carry `decision` (`approved`, `declined`, null) and `decidedAt`.

A cursor is the id of a row, not a position: the page starts after that
row as it stands now, compared inside the database, so it survives the row
leaving the filtered list (an alert dismissed between two pages) and loses
no precision. An id that is not a row of the clinic is 400. The existing
keys of both answers are unchanged, so a client that ignores the new ones
works as before, except that alerts now come most severe first.

### 9. The allow-list has a version

`GET isolation-allow-list` returns `version`: 0 while nobody has set a
list, then one more at each change, counted by a trigger so that no writer
can forget. `PUT` takes `basedOnVersion`; if the list has changed since,
the answer is 409 with `code: "allow_list_changed"` and the current
version, and nothing is written. The version is read under the clinic's
audit lock, which every change of the list holds first (ADR 0008), so two
saves cannot both pass the check. A count and not `setAt`: `setAt` is a
transaction's start, which two changes can share. `basedOnVersion` is
optional, so that a technician's script that replaces the list keeps
working; the portal must always send it.

### 10. Names in `GET actions` are for people

`target.name` (a hostname, a staff member's display name, the clinic's
name) is returned to a manager and a technician and is `null` for the AI
operator, which is given names only inside the alert it works on
(ADR 0011). `target.kind` and the ids are unchanged for all three.

### 11. A device's name is one line

The gateway refuses an enrolment whose hostname holds a control character
(which covers every line break and tab) or U+2028 or U+2029, with 400, and
before the token is looked at. The database refuses the same through a
trigger on `devices` (`CY028`), on an insert and on a change of the name.
A trigger and not a check constraint: a constraint is evaluated on every
update of a row, so a device already enrolled under such a name could no
longer check in. Existing rows are untouched, which means the screens must
go on treating a name as untrusted text that may hold anything.

## After the review: the portal

The same two reviews found more in the page than in the API. Each change
below has a unit test or an end-to-end test that fails on the client as
first built (`e2e/honest.e2e.ts` and `e2e/steady.e2e.ts` are new;
`test/client.test.ts` and `test/api.test.ts` grew).

### 12. A write with no definite answer is never "nothing was changed"

As first built, every failure but a few read "Something went wrong. Nothing
was changed. Try again." A slow approval showed exactly that, 15 seconds
after the API had approved and queued the wipe.

`api.ts` now names failures by what is known:

| Kind | When | Sentence |
|---|---|---|
| `unconfirmed` | a **write** answered 502 or 504 by the portal, any other 5xx, an answer that is not a refusal, or no answer at all (the connection broke after the request was sent) | "We could not confirm whether this went through. Check below before trying again." |
| `invalid`, `conflict`, `other` | a write the service refused with a definite answer (400, 413, 415; 409; another 4xx) | these, and only these, say "Nothing was changed" |
| `notAnswering` | a **read** answered 502 or 504 | "Cyreva Desk is not answering right now. Wait a moment and try again." |
| `readFailed` | a read that failed otherwise | "This could not be loaded. Try again." |
| `network` | a read that never got an answer | "Cannot reach Cyreva Desk. Check your connection and try again." |

No read says anything about change. 429 and 503 are still "busy": the API
answers those before it does anything, with one exception. Switching the
kill switch on commits first and can then answer 503 or 429 with
`{on: true, cancelPending: true}`; the Safety settings page handles that
answer separately and says the stop is in force.

What each screen does after an unconfirmed write:

- **A decision** (approve, refuse): while the request is on its way the
  card shows "Sending your decision…", is `aria-busy`, and its two buttons
  are `aria-disabled` and do nothing (not `disabled`: a disabled button
  loses the focus the dialog gave back to it). One decision at a time on
  the page. After **any** failure, not only a 409, both lists are read
  again, so the card is either gone and under "Decided requests" with what
  the API recorded, or still there to decide.
- **A help request**: the page reads the newest 50 requests and looks for
  one with the same subject, opened since the send began. Found: it opens
  that request and says the answer was slow. Not found: it says it could
  not confirm, that the request is not in the list so far, and keeps the
  form. There is no idempotency key (Known limits).
- **A reply**: the conversation is read again and the text is kept.
- **The kill switch**: the state is read again, and the message says the
  state shown was read just now. A failure message is cleared by the next
  successful read of the state.
- **The allow-list**: the list is read again and shown above the editor.

### 13. Nothing is promised that the system cannot carry out

Where a row says `executable: false`, the card and the approval dialog
replace the red consequence ("A report will be sent to the regulator…")
with, in plain ink: "Cyreva Desk cannot carry this out yet. Approving only
records your decision: nothing is sent and nothing is changed. If it has to
be done, it has to be done another way." The box to tick reads "I
understand that my decision is recorded and cannot be changed." After the
approval the message is "Approved. Your decision is recorded. Cyreva Desk
cannot carry this out yet, so nothing was sent and nothing was changed.",
and the decided card reads "Not carried out: Cyreva Desk cannot do this
yet" and "Delivery: Nothing was sent", with no line of result.

Where a row says `supported: false` (`device.wipe` today) the consequence
stays, since the API does queue the command, and a note beside it says the
program on the computer does not carry this out in this version and will
answer that it refused.

Where the API does not say (`executable` absent, an older API), the worst
is assumed: the consequence is shown.

The phrases that speak of a computer ("Waiting for the computer to check
in", "The computer refused", "What the computer said") are used only for a
command that goes to the agent (`executor: "agent"`, or failing that an
action whose code begins `device.`). An account action's command reads
"Waiting to be carried out", "Being carried out", "It was refused".

**The refuse dialog** no longer shows what approving would do above
"Nothing will be done". It shows the request and then, per action:
"Refusing closes this request. The computer will not be erased. To erase it
later, a new request is needed."

### 14. What was decided is not what was done

On an alert, "What was done" now begins with one sentence about what has
actually happened so far, worked out in `outcome.ts` from the result where
there is one and from the request's state where there is none: "Nothing has
been done yet. The request is waiting for the computer to check in.", "It
did not work. The computer reported a failure.", "Practice run only.
Nothing was changed.", "Done. The computer reported that it carried this
out.", and so on; a state the page does not recognise reads "Not known".
Then the computer's state now, then the decision.

- A policy outcome is worded as a decision: `execute` is "Cyreva Desk
  decided to act automatically", `execute_pending_confirmation` is "Decided
  to act; to be reviewed by a person" (the portal has nothing with which to
  confirm it, so it does not ask a manager to), `shadow` is "Practice mode:
  decided only to record what it would have done".
- `dispatched` is "Sent on". "Approved by a manager" is said only where an
  approval is on record: the row's `decision` in the list of requests, and
  on an alert (whose answer has no `decision`) a request whose outcome was
  `require_approval` and whose status is one only an approval leads to.

### 15. A silent computer is not shown as well

"Connected as normal" with a green dot is gone. The network column says
"Not cut off by Cyreva Desk" in plain ink with a hollow ring, which is all
the API knows. Beside the time last seen, a computer that has never
reported reads "Has never reported", and one silent for two days or more
reads "Not heard from for N days" (whole days, rounded down), in words with
a shape. The same two states appear under "The computer now" on an alert.
Two days is the portal's own threshold; the API has none.

In the narrow layout the tables stack, and every stacked cell now carries
its column's name before it ("Network: …", "Last seen: …").

### 16. A list the page could not read is not an empty list

`decode.ts` throws when the list an answer is for (`alerts`, `actions`,
`devices`, `tickets`, `updates`) is missing or is not an array, and the
screen shows "The service sent an answer this page could not read." instead
of "No open alerts. Nothing needs your attention here." A row that cannot
be decoded (no usable id, for one) is still left out, but counted, and the
list says "N entries could not be shown: this page could not read them.
Tell Cyreva." The empty sentence is shown only when the list is empty and
nothing was dropped.

### 17. Lists longer than a page

The client uses the API's pages (decision 8). A screen keeps a number of
pages; every load reads that many again from the first, so an old page is
never kept beside a new one.

- **Alerts**: read per status (open, being handled, contained), 100 at a
  time, most serious first and then newest, and merged in that order. When
  more exist the page says "Showing 100 of 205 alerts. The 105 not shown
  are the least serious and oldest of each status." with "Show older
  alerts", which reads one more page of each status.
- **Waiting for you**: 100 at a time, newest first, with "Showing the 100
  newest of 120 waiting requests. 20 older ones are not shown." and "Show
  older requests". Before a decision the request is looked for through
  every page, so one that has moved down the list can still be decided.
- **Decided requests**: asked of the API with `status=decided`, ten at a
  time, with "Show older decided requests". A decided card shows the
  settings, the manager's decision, and when it was decided.
- **The counts in the navigation** are the API's `total`, asked with
  `limit=1`: exact however long the lists are. The alert count is of alerts
  that are not closed (open, being handled or contained), and is announced
  as "N alerts not closed"; the daily summary's "N alerts are open now" is
  the API's sentence and counts only status `open`, so the two numbers can
  differ, and the words now say why.

### 18. The page refreshing itself leaves the reader where they were

Every 30 seconds, while the tab is visible and no dialog is open, each
region is read again. Now:

- a region that holds the keyboard focus is not refreshed at all;
- a load that brings the same data draws nothing: the elements stay, and
  only the "… ago" of each time is brought up to date;
- a load that brings different data draws the list again and puts back the
  focus and every opened "Show what it reported", by the id of the row they
  were in. If that row is gone, the focus goes to the region's Refresh
  button and not to the top of the page;
- the allow-list is not read underneath its open editor, and a list is not
  refreshed underneath a decision that is on its way.

### 19. The allow-list editor works from the list as it is now

The editor remembers the `version` it opened on. "Review changes" reads the
list again; if the version differs the review is not shown, the page says
someone else changed the list, shows the current list above, keeps what was
typed, and the next review compares with the current list. "Save the list"
reads it once more and stops the same way, and the `PUT` carries
`basedOnVersion`, so a change in the instant between that read and the save
is refused by the API (409) and handled the same way. An answer without a
`version` is not used.

### 20. Smaller things

- **Names are one line.** Untrusted text shown inline (a name, an id, a
  parameter, a reported value) has every run of white space, line breaks,
  control characters, U+2028 and U+2029 collapsed to one space, and
  `white-space: normal`. Only the body of a message and what a model wrote
  keep their line breaks. Rows from before decision 11 can still hold such
  names, so this stays.
- **A banner on every screen while automatic actions are stopped**, from
  the same `GET ai-kill-switch` the Safety settings read, refreshed with the
  counts: "Automatic actions are stopped for this clinic…" or "Cyreva has
  paused automatic actions for everyone…". A failed read leaves the banner
  as it was.
- **A sign-in that ends by itself** (a 401, the idle limit) remembers the
  route, and what was typed into "Ask for help", in the page's memory only.
  The same manager of the same clinic signing in again in that tab is taken
  back to the screen with the text. Anyone else starts at the start and
  sees none of it; "Sign out", a reload or a closed tab drops it. Nothing
  is written to storage or the address.
- Each alert's "Open" button is named for a screen reader ("Open alert: A
  decoy file was touched, FRONT-DESK-01").
- "Last set today 06:24, 8 minutes ago, by a Cyreva technician."

## What the sign-in is and is not

It is: a field into which a manager pastes an API bearer token. The client
calls `GET /v1/me` with it; a token that is not a manager's is refused with
"This sign-in is not a clinic manager's." and dropped. The token then lives
in one module variable. It is cleared by "Sign out", by any 401, by 15
minutes without input, and by a reload or closing the tab.

It is not in `sessionStorage`: browsers write that to disk to restore
sessions. It is never in a URL: the field has no `name`, the form is
`method="post"`, the page's policy forbids form submission
(`form-action 'none'`), and the server answers `POST /` with 405.

It is **not**:

- authentication of a person. There is no password, no second factor, no
  single sign-on. Whoever holds the token is the manager;
- a session. Nothing is held on a server; "Sign out" clears one tab and
  revokes nothing; there is no list of sessions and no remote sign-out;
- short-lived. The token is valid until someone revokes it in the database;
- protected from the page. A script running in the page could read it. The
  Content-Security-Policy and the text-only rendering exist so that no
  foreign script runs; that is a mitigation, not a boundary;
- safe on a network. It runs over plain HTTP on a loopback address;
- convenient. Every reload asks for the token again, by design.

The sign-in screen and the header both say "Development sign-in".

### Why there is no CSRF token

No cookie is set, read or forwarded, so a page of another site has no
credential to ride on: the browser cannot attach the token for it, and
without CORS headers it cannot send an `Authorization` header or read an
answer. The `Origin`, `Sec-Fetch-Site`, `Host` and content-type checks at
the proxy are a second layer. **This reasoning ends the day a session
cookie is introduced**, and the section must be redone then.

## Tests

- **Unit** (`apps/portal/test`, 160 tests, no browser, no database, part of
  `pnpm test`): the decoders, including a missing list and counted rows; the
  phrase tables; the approval object (member order, exact JSON, frozen);
  what approving and refusing are said to do; what has happened so far for
  each state of a request; silence; paging; the allow-list editor's parsing
  and the mapping of the API's "entry N" to a line; routes; the idle timer;
  the API layer (token only in `Authorization`, one retry for a busy read,
  never for a write, the 401 handler, the kinds of failure); the server's
  static map, the full header set on six kinds of response and on Node's
  own 400 and 431, every allowed route, 55 refused ones, and the proxy's
  rules; and the source scan.
- **API** (`services/api/test`): each change above; `locking.test.ts` for
  the approve and decline race; `packages/db/test/retest.test.ts` for the
  new table's same-clinic key.
- **End to end** (`apps/portal/e2e`, 95 tests in 8 files): global setup creates a
  database, migrates it, builds the client, starts the real API process and
  the real portal server on free loopback ports, and seeds four clinics
  (realistic, another tenant, empty, hostile) through the API wherever the
  product has a path: tickets, requests, approvals, the AI operator's claim,
  notice and reply with its own token (no model: the script plays it), and
  alerts through the gateway's own database function with the running API's
  responder answering them. Flows: sign-in (good, wrong, technician's and
  operator's token, revoked in mid-session, idle, keyboard only); each
  screen with data, empty and failing; approve a wipe (parameters shown
  twice, body equal to the stored request, command queued); refuse; three
  kinds of stale approval; kill switch on and off including the API's
  "clean-up pending" answer; allow-list review, save and a bad line; a
  ticket opened and answered, checked in the database; the hostile clinic
  on every screen; framing from another origin; cross-site requests; the
  token in no URL, storage, cookie, page or log; two-clinic isolation; and
  layout at 320 px. Since the review, on clinics of their own made for the
  purpose (`honest.e2e.ts`, `steady.e2e.ts`): an approval the API carried
  out and the portal answered 504, a refusal whose connection broke, and a
  500, each with the card busy and never "Nothing was changed"; a
  regulator report approved with nothing promised and no command; an
  alert whose isolation is queued, then failed, and one that was a practice
  run; silent and never-seen computers; stacked cells with labels; every
  list answered without its list; unreadable rows counted; a renamed
  target; a name with line breaks; the 30-second refresh with the focus in
  and out of a list and an opened detail; the stopped banner on every
  screen and for a second manager; a sign-in that ends in the middle of a
  help request; the allow-list changed by someone else before the review
  and between the last read and the save; and 120 waiting requests, twelve
  requests decided before them and 205 alerts, each read to the last.
- `scripts/smoke.sh` builds and starts the portal and checks its page's
  policy, `GET /v1/me` through it, a refused technician route, and a
  refusal of a waiting wipe through it.
- CI: the `typescript` job type-checks the portal and runs its unit tests
  with everything else; `smoke` covers the lines above; a new parallel job
  `portal-e2e` runs the end-to-end tests.

Playwright is not in `package.json` or the lockfile. The tests load it with
`createRequire`, so it resolves through `NODE_PATH`; CI installs 1.63.0
for the `portal-e2e` job alone. This keeps `pnpm install` unchanged for
every other job and for the product. The cost: the version pin lives in the
CI file, and the tests carry a hand-written declaration of the part of
Playwright's API they use (`e2e/playwright-types.ts`). If that becomes a
nuisance, make it a devDependency.

## Known limits

- **The sign-in**, as above.
- **No notifications.** A manager learns of an alert, a waiting request or a
  reply only by opening the portal. The lists refresh every 30 seconds
  while the tab is visible; nothing is pushed, emailed or sent by text.
- **Dates are in the browser's time zone**, not the clinic's: the API does
  not carry a clinic's time zone yet.
- **Long lists are shown a page at a time** (decision 17): the first 100
  alerts of each status, the newest 100 waiting requests and the newest 10
  decided ones, each with a count of what is not shown and a button that
  reads one page more. Nothing is searched, filtered or sorted on the page.
  One load reads at most 50 pages (5,000 rows of a list); beyond that the
  note still says how many are not shown, and they cannot be reached.
  "Show older alerts" reads one more page of each of the three statuses, so
  it can add up to 300 rows. Manager updates are the newest 50 the API
  returns, with no pages. Tickets page 50 at a time; a conversation shows
  what the API returns in one answer and says when there are more messages.
- **A silent computer** is called silent after two days, a threshold the
  portal chose; the API has none and raises no alert for silence. "Not cut
  off by Cyreva Desk" still says only what Cyreva Desk did: a computer whose
  isolation failed or is still queued reads so, correctly, and the alert's
  "Result so far" is where the failure is said. The count of days in "Not
  heard from for N days" is brought up to date when the list next changes
  or is refreshed by hand, not every 30 seconds.
- **A list with the focus in it does not refresh itself** (decision 18). A
  manager who leaves the focus on a card's button sees that list as it was
  when it was last read, until they move the focus out or press Refresh;
  "Last updated" above the list says when that was. A decision always reads
  the request again first, so a stale card cannot be approved.
- **A write with no definite answer is not repeated and not resolved for
  the manager** (decision 12). The page says it could not confirm, reads
  the lists again and leaves the judgment to the person. For a help
  request it looks for a request with the same subject among the newest 50
  made since the send began; there is no idempotency key, so a request that
  the API files later than that look, or a second request with the same
  subject, can still end as a duplicate. The API has no such key to send.
- **`device.wipe` is still sent to a computer that will refuse it**
  (decision 7). The card says so; the approval is recorded, a command is
  queued and the request ends as "The computer refused".
- **The daily summary's words are the API's.** "N alerts are open now" counts
  status `open` only, while the navigation counts every alert that is not
  closed; and the summary says requests wait "in the list of actions",
  which the portal calls "Waiting for you". The portal shows the summary as
  the platform wrote it.
- **The banner for stopped automatic actions** is read with the counts,
  every 30 seconds and after a change on Safety settings. Another manager's
  stop can therefore take up to 30 seconds to appear, and a failed read
  leaves the banner as it was.
- **No warning before the idle sign-out.** After 15 minutes without input
  the sign-in ends without notice. What was typed into "Ask for help" comes
  back after signing in again in the same tab; a half-written **reply** to
  an existing request, and the text in the allow-list editor, do not.
- **A decided card does not name who decided.** It shows the settings, the
  decision and the time; the API's list does not carry the decider.
- **The proxy forwards any bearer token** on its allowed routes, a
  technician's and the AI operator's included (decision 2).
- **A device's hostname can still hold line breaks** in rows from before
  decision 11; the page shows such a name on one line.
- **The kill switch's clean-up.** When the API answers "on, cancelling is
  pending", the page repeats the same request up to three more times, a
  second apart, then says the actions are stopped and offers the button
  again. It does not keep trying in the background.
- **Accessibility was tested, not audited.** Structure, labels, focus
  movement, keyboard-only sign-in, approval and reply, 320 px width and
  44 px targets have tests. Contrast was chosen to meet 4.5:1 but was not
  measured by a tool, no screen reader was used, and there is no automated
  accessibility checker in the tests.
- **English only.**
- **`eval` under test.** Playwright evaluates through the debugger, which
  is exempt from the page's policy, so the tests show Trusted Types
  refusing `innerHTML` but do not show `script-src` refusing `eval`. It can
  be shown (an `eval` called from a page timer is not exempt); no test does it yet.

## Not built

Real sign-in; notifications; the technician console; dismissing or closing
an alert and resolving a ticket (the API allows a manager both); switching
the AI operator off; the Microsoft 365 screens; staff users who are not
managers; French; an audit-log view.

## Before a pilot

1. Replace the sign-in: OIDC with Microsoft or Google, or passkeys, with
   mandatory multi-factor authentication (design plan, sections 7 and 8).
2. A server-held session in a `__Host-` cookie (HttpOnly, Secure,
   SameSite=Strict), CSRF protection, and short-lived API credentials
   minted per session and revoked on sign-out. The portal server then
   stops being "holds nothing", and decision 2 and "Why there is no CSRF
   token" must be redone.
3. TLS with HSTS, and a rate limit on sign-in.
4. An accessibility audit with assistive technology, and a reading of
   every sentence in `strings.ts` by someone who manages a clinic.
5. Notifications for a waiting request and for a critical alert.
6. The clinic's time zone in the API.

## Found in the last re-test and not fixed

All low severity.

- **An alert that becomes more serious while a manager pages through the
  list** moves ahead of the cursor and is in none of the pages read; the
  next refresh shows it on the first page.
- **Hostnames** with direction overrides, zero-width characters or only
  blank characters are still accepted. The name is shown inside `<bdi>`, so
  it cannot reorder other text, but a blank name shows as an empty cell.
- **A reply whose answer was slow** stays in the box after the conversation
  is read again; pressing Send again posts it twice. The page tells the
  manager to look for the reply first.
- **A half-written reply and the allow-list editor text** are lost when the
  sign-in ends. The "Ask for help" form is kept.
- **Keyboard focus** falls to the top of the page after stopping automatic
  actions, saving the allow-list and sending a reply.
- **A list that holds keyboard focus** is not refreshed, and nothing on it
  says that newer entries exist; the count in the navigation does change.
- **"Reason given"** on an alert shows the policy engine's own words
  ("3 devices isolated in one window"), which count requests, not results.
- **"Allow automatic actions again"** shows no sign of being sent while the
  answer is on its way.
- **The daily summary** names "the list of actions", which is not a screen
  name in the portal.
- **`device.wipe` and `device.patch`** are still sent to the agent, which
  refuses them. The approval card says so before the manager decides.
