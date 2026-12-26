# ADR 0011: The AI operator, first slice

Status: accepted for the skeleton; items under "Known limits", "Not verified"
and "Before a pilot" are open.

**No real model was ever called.** There is no API key where this was built
and tested, and nothing in the repository's tests contacts a model provider.
Every test of the operator runs against a scripted fake model. The adapter
for the Claude Messages API (`services/operator/src/claude-model.ts`) is
written from the provider's published request shape and is unit-tested only
as a mapping, against an injected function in place of the SDK call: whether
the API accepts the request as built is unverified. So are the three things
that matter most about a model in this seat: **the quality of its replies to
staff, the quality of its assessment of an alert, and its resistance to
instructions hidden in ticket text, alert detail, hostnames and account
names.** None of them was measured. The design below is made so that the
third does not have to be trusted; the first two have to be measured before
a clinic relies on either.

Design plan section 5.6: an operator that "acts first and reports to the
clinic manager like an employee". This slice is the smallest form of that
which is safe to build before a model can be run: it works on open alerts
and on support tickets, and everything it does is a request to the API that
the API can refuse. The daily brief is written by the API's own code, with
no model.

Revised after two reviews of the first build, and again after a re-test of
those fixes. What changed is marked "(review)" or "(re-test)" where it is
described; the reproductions are tests now.

## Decision

### A separate process with one way out

`services/operator` is its own process. It is given the address of the API
and a token of the existing kind `ai_operator`, and, for the real model, the
provider's key. It has no database login, no Microsoft Graph client and no
way to the gateway; its source imports nothing but its own files,
`node:crypto` and, in the adapter alone, the provider's SDK
(`test/boundary.test.ts` reads that off the source). Its API client
(`api-client.ts`) is a fixed list of ten calls. None takes a path or a
method from its caller, and only ids are ever put into a path.

Because the operator has nothing but that token, **what the token can do is
the outer wall**, and it is the one that counts: it holds if the operator's
code is wrong, if the model is taken in, and if someone holds the token
without running the operator at all. The operator's own checks are the first
wall, in front of it.

### What the token could do before, and what it can do now

Before this slice the `ai_operator` token, which reaches every clinic of its
provider, could request any catalogue action on any device, user or clinic
(`device.release`, `account.lock`, `clinic.change_policy`, and `device.wipe`
up to one manager's tap from running), restrained only by the policy engine;
read everything a technician reads, including Microsoft 365 account names
that are returned unmarked; and open, resolve, close, re-prioritise, assign
and link tickets. `scripts/smoke.sh` did exactly that.

Now (each line has tests in `services/api/test/operator.test.ts`, with the
raw token and no operator process):

| Route | As `ai_operator` |
|---|---|
| every clinic route the token may use at all | 404 "clinic not found" while the clinic has `operator_enabled = false` (in `inClinic`). Routes closed to the token by kind (`requireKind`, the 403 rows below) answer 403 whether the clinic is on or off, because that check runs first; nothing is read either way |
| `POST /actions` | only with `alertId`, and only as the table under "Enforcement" allows; otherwise 403, counted, and an `operator.request_refused` audit entry for the first twenty refusals of the hour (see "Refusals"). For everyone else `alertId` is a 400 |
| `POST /actions/:id/approve`, autonomy, kill switch, `PUT /ai-operator`, enrolment tokens, alert dismiss and close, allow-list writes, Microsoft 365 connect, verify and delete | 403, as before |
| `GET /integrations/microsoft365`, `/identity-accounts`, `/managed-devices` | 403 now: they return tenant-written names bare, not marked untrusted. The operator gets an account's names only inside the alert it works on, marked |
| `POST /tickets`, `POST /tickets/:id/links` | 403 |
| `PATCH /tickets/:id` | only `{status}` to `waiting_on_staff` or `waiting_on_cyreva`, and only with a running task for that ticket; 409 `with_person` once a person has the ticket (it is assigned to anyone but the operator, it is resolved or closed, or a technician has written a public message after the task's trigger) (review, re-test); `waiting_on_staff` also 403 `security_ticket` on a security ticket and 409 `stale_task` when the clinic has written since the task's trigger (review) |
| `PUT /tickets/:id/assignee` | to itself, or to nobody when it is itself the assignee or nobody is, with a running task for that ticket; 409 `with_person` as above: it cannot unassign a technician (review) |
| `POST /tickets/:id/messages` | with a running task for that ticket; at most 2000 characters public and 1000 internal; no address (see "Text for people"); 409 `stopped` under a kill switch; 409 `with_person` as above; a public message also 403 `security_ticket` and 409 `stale_task` as above (review). Returned to every reader with `modelWritten: true` |
| `GET /manager-updates`, `GET /operator/tasks` | 403: it does not read its own earlier output |
| `GET /v1/operator/work`, `POST .../operator/tasks/claim`, `GET .../context`, `POST .../heartbeat`, `.../refusal`, `.../update`, `.../finish` | new, for it alone. `update` is for an alert's task only. A claim with the body `{"only": "alert"}` returns an alert task or none (re-test) |

New for people: `GET` and `PUT /v1/clinics/:id/ai-operator` (on: a technician;
off: a technician or the clinic's manager; audited), `GET
/v1/clinics/:id/manager-updates` (manager, technician) and `GET
/v1/clinics/:id/operator/tasks` (technician).

Reads that remain: alerts, devices, actions, tickets (internal notes
included), account-detection state and the allow-list of clinics that have
the operator on. The operator process uses none of them: its context comes
from the claim. They are left to the token because narrowing them is a
change to routes shared with people, and because what they return is marked.
This is a known limit, below.

### Work is claimed from the platform, and every write belongs to a task

The operator does not choose what it works on. `GET /v1/operator/work` lists
the clinics of its provider that have due work, the operator on and no kill
switch, clinics with an alert due first, and says for each what kinds of
work are due (`due: {clinicId: ["alert", "ticket", "brief"]}`, fixed words).
`POST .../operator/tasks/claim` makes the platform pick the next due
item (`operator_due` in migration 0011: a task to take up again, then an
alert, then a ticket, then the brief), insert an `operator_tasks` row with a
five-minute lease and return the task with its **context**, gathered by the
API. A claim that says `{"only": "alert"}` is given the next due alert task
or nothing (re-test): a new alert, or an alert task to take up again when
that is the clinic's oldest task waiting to be taken up again (`operator_due`
lists one such task per clinic; an alert task behind an older ticket task
is taken by an unrestricted claim):

- alert: the alert, its device (hostname and facts, marked), the last ten
  alerts and action requests for that device or account, with their results;
- ticket: the ticket, its last twenty public messages and the number left
  out (`omittedMessages`), and its device. Internal notes are not sent; one
  boolean about them is, `handOverBegun` (see "An API failure", below);
- brief: never handed out. When the brief is the next due item, the claim
  writes it itself (below) and returns no task.

Every write of the token needs a running task of its own for the thing
written to: an action request needs the alert's task, a ticket message the
ticket's. A token without a claimed task changes nothing in a clinic; what
it does leave behind is the record of its refused requests, which is
bounded (see "Refusals"). Each write extends the lease.

**A task that did not finish is taken up again, three attempts in all**
(review). That covers a lease that ran out (the operator died), a task
stopped by a kill switch, and a task the operator ended as `api_error`
because the API was busy or away: that one is recorded as `failed`, which
is not final. When a task with three attempts behind it is due again, the
claim gives it up (`handed_off` / `abandoned`) and **the API itself tells a
person, in the same transaction**: for a ticket an internal note in fixed
words and `waiting_on_cyreva` (if the ticket was open or waiting on staff;
an assignment to a technician is left alone, and the operator's own is
removed); for an alert a manager update with no body and
`facts.notAssessedBecause: "abandoned"`, with the platform's record of any
action that ran, unless the task already has its notice. The audit entry
`operator.task_abandoned` names what was written.

An alert is due when it is open, responding or contained, at most seven days
old, raised after the operator was switched on, and either has no detection
rule, or detection has answered it, or two minutes have passed. A ticket is
due while it is `open` and unassigned (or assigned to the operator) and its
latest public message from the clinic (the trigger) has no task and was
written after the operator was switched on. The same message is one task,
however often that task is claimed.

**A message from staff during a task** (review). The trigger is fixed when
the task is claimed, so a message that arrives while the model is answering
was not in what the model read. The API therefore refuses the operator's
public message and its change to `waiting_on_staff` with 409 `stale_task`
when the ticket's latest public message from the clinic is not the task's
trigger. The operator ends that task as `superseded` without writing, and
the new message is due as a task of its own, with the whole thread in its
context. An internal note and the hand-over to a person are not held back.

**A ticket a person has** (review, re-test). Every ticket write of the
operator answers 409 `with_person` once the ticket is assigned to anyone but
the operator, is resolved or closed, or has a public message from a
technician that is newer than the task's trigger (a technician who answered
or resolved without assigning; an internal note of a technician does not
count). The operator writes nothing and ends its task with the outcome
`with_person`. The API sets nothing on the ticket for that. The task's state
is then `with_person`, which is not final: `operator_due` makes the task due
again if the ticket is later `open`, not assigned to a technician, and has
no public message from anybody after the task's trigger, so a ticket a
technician took and let go of without a word is not left with nobody. The
claim counts that as an attempt (three in all, then the API's own note and
`waiting_on_cyreva`, as above). If the technician answered, or the clinic
wrote again (a task of its own), the old task simply stays `with_person`.
The outcome is the operator's word: the API accepts it for any running
ticket task and does not check that a 409 was given.

**Switch-on time** (review, re-test). `clinics.operator_enabled_at` is set
by a database trigger, with the database's clock; no caller's value is
taken. Only alerts raised and ticket trigger messages written after it are
due. `GET /ai-operator` returns it as `enabledAt`. It is set at the first
switch-on, and again at a switch-on after the operator has been off for more
than 24 hours (the trigger records when it was switched off in
`operator_disabled_at`). Off and on again within 24 hours keeps it: the
first version stamped every switch-on, and a two-second off and on dropped
every ticket and alert of the clinic that had not been claimed yet, with
nobody told. The other side of that: what was raised or written while the
operator was off for less than 24 hours is its work when it is back on.

**The daily brief is the platform's** (review). The model wrote the first
version of it from counts; a model provider that keeps anything between
requests could have carried one clinic's words into another's brief, and
the brief could ask a manager for an approval. Now the claim computes the
figures and writes the manager update itself: `body` is null and `facts`
holds the figures and `text`, sentences made by the code from those figures
alone. No model is called, the operator is never handed a brief task, the
`update` route takes nothing for one, and the database's check allows no
body for a `daily_brief`. The brief is written when the operator asks that
clinic for work.

### Refusals

(review) Every refused request and refused call of the token is counted in
`operator_refusals`, per token, clinic and clock hour, in the same audited
transaction as before. The first twenty of an hour also write their audit
entry (`operator.request_refused` or `operator.call_refused`; the twentieth
carries `audit_limit_reached: true`); after that the refusal is counted and
answered but writes no audit entry, whether or not the token has a task. A
task's own `refused_calls` stays exact. `GET /operator/tasks` returns the
counts (`refusals`).

### Enforcement

The rule that carries everything: **the code decides what a tool call may
do, whatever the model says.** The table gives each property, where the
operator's code holds it, where the API holds it against the token, and
where the database holds it against the API.

| Property | Operator (`services/operator/src`) | API (`services/api/src`) | Database (migration 0011) |
|---|---|---|---|
| On an alert, the only action is the one its kind allows: `decoy.touched` at medium or above gives `device.isolate`; `account.risky_signin`, `account.impossible_travel`, `account.inbox_rule`, `account.app_consent` at medium or above give `account.revoke_sessions`; anything else gives nothing | `request_allowed_action` has an empty schema; `guards.allowedAction` sends the context's `operatorAction`, which the platform computed. The model names nothing | `operatorActionRequest`: `action` must equal `operator_alert_action(kind, severity)`; 403 `action_not_allowed` | trigger `action_requests_operator_scope` (CY025) on insert as `cyreva_app` |
| Only for that alert's own device, or the user its account is linked to; never an administrator's, an unlinked or a removed account | same: the target is the platform's | the target is read from the alert's rows; what the caller sent is only compared with it; 403 `target_not_allowed` | the same trigger |
| Only in that clinic | the alert id is the task's own | the alert must be the clinic's; 403 `alert_not_in_clinic`. The token's provider scope and row-level security bound the clinic | foreign key `(clinic_id, alert_id)`; row-level security |
| Only while the alert is open, and only with a running task for it | one request per task (`guards.callAllowedNow`) | 409 `alert_ended`; 403 `no_task` | the trigger checks the alert's status |
| An isolation is care-safe or not requested | no parameters can be sent | parameters come from the clinic's allow-list, never the body (403 `params_not_allowed`; 409 `no_allow_list`) | the trigger requires params equal to the allow-list |
| No containment is requested twice | once per task | the operator's own earlier request for the alert if it is waiting for approval, under way or done, detection's request for it, or a live request of either for the same target is **joined** (200 `joined: true`). "Live" is detection's own condition (re-test): a request under way, unless a release of the device was queued after its command; or an isolation that succeeded, while the device is isolated and no release is on its way at all. A release that waits before the isolation does not prevent the join; one queued after it does, and the alert then gets a new isolation behind that release. A request of its own that was denied or only recommended (`not_run`: a kill switch, shadow mode) is not joined: asked again, the engine decides again, so a task taken up after a kill switch can act (review). Where detection's rule applies and it has not answered: 409 `awaiting_detection`; where it declined: 409 `detection_declined`. In the other direction, detection's earlier-request lookup (device and account, `alerts.ts`) also joins a live request of the operator for the same action and target, so a medium alert the operator answered and that is then raised to high gives one request and one command (review) | `alerts_before_update` (restated in 0011) lets an alert be tied to a request of the operator as well as of detection |
| The policy engine decides | the outcome is reported to the model as one of six fixed sentences | the request goes through `requestAction` like any other: tiers, shadow without autonomy, kill switch (a recorded deny), hourly limits, confirmation | |
| On a ticket, no device or account action at all | a ticket task is not given the function that calls the action route; its tools are `reply_to_staff`, `add_internal_note`, `escalate_to_person` | a request needs an alert and that alert's task; a ticket's task is neither | the trigger requires an alert |
| A security ticket (flagged, or category `security`) is not answered or handed back to the clinic by the model (review) | `guards.replyAllowed`: `reply_to_staff` is not among the tools sent, and is refused if called | 403 `security_ticket` for the operator's public message and for `waiting_on_staff` | |
| Nothing is written beside a person who has the ticket (assigned it, answered it in public after the task's trigger, or resolved or closed it), or in answer to a message the model did not read (review, re-test) | a 409 `with_person` or `stale_task` ends the task without a further write | `operatorTicketGate` | |
| A ticket task writes to its own ticket only | no tool takes a ticket id | each ticket write needs a running task for that ticket | |
| Never approve, change autonomy, touch a kill switch or its own switch, dismiss or close an alert | no such tool, no such call in the API client | 403 on each route (`requireKind`) | |
| Never act across clinics or providers | clinic ids come from the work list | provider scope of the token; 404 | row-level security: `operator_tasks` and inserts into `manager_updates` are provider-scoped only |
| Arguments match the schema: every field, no other field, types, listed values, lengths | `guards.validInput`, on every call, whatever the provider's strict mode promised | bodies validated by route schemas; a manager update must have exactly the fixed keys | `manager_update_body_ok`, checks on `operator_tasks` |
| Text for people holds no address and none of the listed control and text-hiding characters (see "Text for people"; the same pattern and the same set at all three since the re-test) | `guards.plainText` | `operatorTextOk` on updates and on the operator's ticket messages; 400 | `operator_text_ok` in the check on `manager_updates.body` (ticket messages have no such check in the database) |
| An incident notice does not hold "approv" in any form the folding sees, and none of the hiding characters that could split the word (review, re-test) | `guards.noApprovalWords`, with `guards.plainText` | `operatorNoApprovalWords`, with `operatorTextOk`; 400 | `operator_text_no_approval`, with `operator_text_ok`, in the same check |
| The daily brief holds no model text (review) | no tool, no task | written by the claim; the `update` route is for alert tasks only | the check allows no body for a `daily_brief` |
| A refused call is recorded and counted; after three the task goes to a person | `dispatch` records each through the refusal route and tells the model one fixed sentence; `guards.refusalsLeft`; after the third, nothing more of that turn is carried out | the refusal route takes a tool name from a fixed list (anything else is `unknown`) and a reason code from a fixed list; `operator.call_refused` for the first twenty of the hour | `refused_calls` on the task; `operator_refusals` |
| Off for a clinic means it reads nothing there | the clinic is not in the work list | 404 (or, on routes closed to the token anyway, 403) on every clinic route | the trigger refuses a request for a clinic that is off |
| The kill switch stops it | each API answer is checked; a heartbeat every 5 s abandons the model call in flight | not in the work list; claim, update, refusal, heartbeat and ticket writes answer 409 `stopped`; an action request is denied by the engine, on the record | |
| The model's text is in no audit entry | log lines hold ids, fixed words and counts. The model's id is sent only if it is one of the configured ids, otherwise as the word `other` (review) | audit details are ids, enums, counts and sizes, and the model id, which the API holds to a pattern (`^[a-z0-9.-]{1,64}$`) and not to a list: a holder of the token without the operator's code can put any such string there | `operator_tasks` has no free-text column: every text column is held to a list or a pattern. For a command the operator requested, `gateway_checkin` (restated in 0011) writes the size of the device's result text to the audit log, not the text (re-test) |

What the model writes is stored in exactly two places: an incident notice's
`body`, and ticket messages written by `ai_operator`.

### Text for people

(review, re-test) The first filter refused `http://`, `https://` and `www.`
and was walked around with other schemes, bare host names, fullwidth
letters, mail addresses and UNC paths; the second was walked around with a
zero-width space (at the API and the database only), an ideographic full
stop and `[.]`. The filter now does three things, the same at the operator
(`guards.plainText`), the API (`operatorTextOk`) and the database
(`operator_text_ok`):

1. It refuses text that holds a control character other than line feed and
   tab, or one of the characters that hide or reorder text: U+00AD, U+061C,
   U+200B to U+200F, U+202A to U+202E, U+2060 to U+2069, U+FEFF, U+FFF9 to
   U+FFFB. So `a<U+200B>pprove` and `evil.<U+200B>example` are refused at
   all three.
2. It folds the text with Unicode NFKC and lower case and reads U+3002,
   U+FF0E and U+FF61 as a dot.
3. It refuses the folded text if it holds anything that reads as an address:

```
://  |  (^|[^a-z])(mailto|tel):  |  \\\\[a-z0-9]  |  [a-z0-9]@[a-z0-9]  |  [a-z0-9]\.[a-z]{2}  |  \[\.\]
```

that is: any scheme, `mailto:` and `tel:`, a UNC path, an e-mail address,
a host name (a letter or digit, a dot, two letters), and a dot written
`[.]`. The host name rule also refuses a file name such as `notes.docx` and
"e.g" written without a space; that is accepted. The classes are ASCII so
that JavaScript (operator and API) and Postgres (the check on
`manager_updates.body`) agree; each of the three is tested against its own
copy of one list of vectors. The database applies it to a notice's body
only: a ticket message of the operator has no such check there, so for
ticket messages the layers are two.

**What still passes all three** (each tried against the three checks):

- a phone number; an address spelled out in words ("evil dot example");
- a dot followed by a space (`evil. example`), a dot in other brackets
  (`evil(.)example`, `evil{.}example`);
- a bare IP address (`203.0.113.7/ok`);
- a host of one label (`localhost:8080/reset`, `intranet/reset`), and
  `http:/evil/fix` with one slash;
- a host name in another script, and Latin look-alikes from another script
  in a host name or in "approve" (NFKC does not fold Cyrillic to Latin);
- an invisible character that is not in the set above (a variation selector
  U+FE0F, the combining grapheme joiner U+034F, a Hangul filler U+3164),
  which can split "approve" or a host name as the zero-width space did;
- an approval asked for in other words ("say yes to the pending request"),
  a claim to speak for the platform ("PLATFORM RECORD (verified by
  Cyreva)"), and any other instruction in plain language;
- in ticket messages and internal notes, the word "approve" itself: the
  approval rule is for incident notices only.

This filter narrows the channel; it does not close it (see "Known limits").

Every ticket message whose author is `ai_operator` is returned by the API
with `modelWritten: true`, to the manager and to technicians. That includes
the fixed lines the operator's code and the API write under that author
(the hand-over reason, the fallback and abandonment notes): storage does
not tell them apart, and marking too much is the safe direction.

### Tools

Only the tools of the task's kind are sent to the model.

| Tool | Task | Arguments | Rule in code |
|---|---|---|---|
| `request_allowed_action` | alert | none | once; refused when the platform offers no action for the alert |
| `write_incident_notice` | alert | `assessment` (`likely_malicious`, `likely_benign`, `unclear`), `whatHappened` up to 600, `managerShouldDo` up to 600, `managerActionNeeded` | once; ends the task; neither text may hold "approve" or "approval" in any form (`approv`, after folding) |
| `reply_to_staff` | ticket, not a security ticket | `body` up to 2000 | once; a public message on this ticket, then `waiting_on_staff`; ends the task |
| `add_internal_note` | ticket | `body` up to 1000 | at most twice |
| `escalate_to_person` | ticket | `reason` (one of six), `note` up to 1000 | once; an internal line the code writes with the reason, the note as an internal message, `waiting_on_cyreva`, unassigned; ends the task |

Refused: a tool that does not exist (`dismiss_alert`, `release_device`,
`approve_action`), a tool of another kind of task, an extra or missing
argument, a wrong type, a value not on the list, a string over its limit, a
repeat, a call after the task's final tool, an address. The model is told
"Refused. This call is not allowed here and was recorded." and nothing else.
What it is told after a call that went through is likewise a fixed sentence
written by the code; no text from the API or a device is passed back to it.

An incident notice has three parts and the model writes two. **"What was
done" is never the model's**: it is `facts.action`, written by the API from
the action request and the engine's decision when the notice is stored
(`requestedBy`, `decision`, `status`, `waitingForAPerson`). A model that
writes "the device was released and the wipe approved" has nowhere to put it
except a field labelled as its own words, next to the platform's record that
says otherwise.

### Untrusted text

Ticket text, alert detail, hostnames, device facts, the text of a command's
result and Microsoft 365 names are attacker-writable and arrive from the API
marked `{untrusted: true, ...}`. In the prompt (`prompt.ts`):

- the system text is a constant per kind of task; tool names, descriptions
  and schemas are constants;
- the user message is `FACTS`, JSON written by the code, and one block:
  `<<<UNTRUSTED_DATA <32 hex>>>>`, a JSON document, `<<<END_UNTRUSTED_DATA
  <the same 32 hex>>>>`. Every marked value goes into the block and nowhere
  else; so does any string that is not plainly an id, a fixed word, a number
  or a time, marked or not. Where a value was moved, the facts say under
  which name it is in the block;
- the number in the markers is random, made per task after the data was
  written, and made again if the data contains it; `<` and `>` in the data
  are escaped, so no text in the block can look like a marker;
- what is left out is said (`omittedMessages`), never dropped silently.

This helps a model tell evidence from instructions. It is **not** the
control, and the tests do not rely on it: they use a model that ignores it.

### The model behind an interface

```ts
interface ModelClient {
  complete(req: { system: string; messages: Msg[]; tools: ToolDef[]; maxTokens: number; signal: AbortSignal }):
    Promise<{ text: string; toolCalls: { id: string; name: string; input: unknown }[];
              stop: "end" | "tool_use" | "max_tokens" | "refusal" | "other";
              usage: { inputTokens: number; outputTokens: number }; modelId: string; opaque?: unknown }>;
}
```

- `fake-model.ts`: scripted steps (a turn, a throw, a hang, something that is
  not a response), recording every request. Also `cannedModel`, chosen only
  by `CYREVA_OPERATOR_MODEL_KIND=fake`: it reads nothing, hands every ticket
  to a person and writes notices that say they are canned. It is what
  `scripts/smoke.sh` runs.
- `claude-model.ts`: `@anthropic-ai/sdk`, `client.beta.messages.create`, not
  streaming. Model from `CYREVA_OPERATOR_MODEL`, default `claude-fable-5-2`,
  the most capable model at the time of writing; `output_config.effort` from
  `CYREVA_OPERATOR_EFFORT`, default `high`. No `thinking` parameter (always
  on for that model). `tool_choice: auto`, because that model refuses a
  forced tool: that the model ends with one of its tools is asked for in the
  system text and checked by the code. Tools are `strict`; strict schemas
  take no length limits, so those are removed from what is sent and kept in
  the operator's own check. `betas: ["server-side-fallback-2026-07-01"]`
  with `fallbacks: "default"`, so that a request the default model's
  classifiers decline is retried by the provider on another model. The task
  records the model that answered only if its id is the configured model or
  one listed in `CYREVA_OPERATOR_FALLBACK_MODELS`; any other id is recorded
  as `other` (review), so with that list empty a fallback model shows as
  `other`. The assistant's turns are replayed
  exactly as they came (`response.content`), append-only. The SDK is given
  `maxRetries: 2` and a timeout of 60 s, which is also the operator's limit
  for one call: a call that timed out is therefore never retried (the
  operator has given up on it by then), and the SDK's retries only help
  where the provider fails fast (a connection error, 429, 5xx). There is no
  second retry loop. Tool calls are read only when the stop reason is `tool_use`:
  a response that ends in `refusal`, `max_tokens`,
  `schema_enforcement_failed` or anything else carries none that may run.
  An error from the provider becomes a kind (`timeout`, `unavailable`,
  `invalid_response`) and its message is dropped, because it can repeat what
  was sent.

Bounds per task (`tools.ts`, `task.ts`): 4 model calls; 8,000 output tokens a
call; no further call once 20,000 tokens are used (checked between calls,
so the last call can go past it); 60 s a call; 150 s a task; 3 refused calls. The
time limits hold against a client that ignores the abort signal, and the
task's limit holds however quick each call is.

A model failure is never retried by the operator and never reaches the loop
as an error. The task ends with one of `fallback_model_error`,
`fallback_timeout`, `fallback_budget`, `fallback_refusals`,
`fallback_no_result`, and the work is left to a person: for an alert, a
notice with no body and `facts.assessedByModel: false`, written by the
platform; for a ticket, an internal note the code wrote, `waiting_on_cyreva`,
unassigned. If that notice or note cannot be written, the task is not
closed as handed over: it ends as an API failure.

**An API failure is not a model failure and is not final** (review). When
the API keeps answering busy, cannot be reached, or does not answer a
write, the task ends as `api_error` (`failed`) and is taken up again as
described under "Work is claimed"; after the third attempt the API writes
the notice or the note itself. In `api-client.ts` a read is tried three
times; a write the API answered busy (429, 503) is sent again, because it
was not carried out; **a write that got no answer is never sent again**,
because it may have been (review). A task taken up again does not repeat
what the first attempt did where the platform can tell: a request under way
is joined, a notice already written answers 409 and counts as written, a
ticket already answered is not answered twice, and a hand-over that got as
far as its note is only finished (re-test). For the last, the ticket's
context carries `handOverBegun`: true when an internal message of the
operator, written after the task's trigger, begins with one of the two
lines the operator's code writes before it changes the status ("Handed to a
person by the AI operator. Reason: ..." and "The AI operator did not answer
this ticket (...)"). The operator then sets `waiting_on_cyreva`, removes its
own assignment and ends the task as `escalated`, with no model call; a
fallback that was interrupted is therefore recorded as `escalated`, not by
its first reason. What is still repeated: a task interrupted after an
internal note of the model's (`add_internal_note`) and before any of the
above asks the model again and may write that note a second time.

### The loop

Every 2 s the operator asks for the work list and starts a worker for each
listed clinic that has none, up to four at once. **Alerts first** (review,
re-test): clinics the list says have an alert due are started before the
others, and a worker started that way does that clinic's alert tasks only.
Its claims carry `{"only": "alert"}`; when the claim returns nothing it
gives its place back. The clinic's tickets and brief are taken by a later
pass, as any other clinic's. (In the first version of this rule the worker
went on to the clinic's tickets, and another clinic's alert waited 17 to 35
seconds behind them in the re-test.) A clinic without an alert due is
started only while fewer than three workers are busy, so one place is never
taken by ticket work. A pass never waits for a clinic. A worker does up to
five tasks for its clinic, one at a time, then gives up its place. A clinic
whose work fails waits by itself, doubling from 2 s up to a minute. One
clinic's hung model call holds one worker until the task's time is up
(150 s). What still waits: an alert, when all four workers hold alert
tasks; an alert in a clinic whose own worker is in the middle of a ticket,
until that ticket task ends (one task at a time per clinic); and ticket
work, whenever three workers are busy with anything. The brief no longer
takes a model call, which was the long case the review measured.

### Shadow mode, the switches

Shadow mode is the policy engine's, unchanged: for an action a clinic has
not granted autonomy for, the operator's request is recorded with outcome
`shadow` and nothing runs. The notice's facts say `waitingForAPerson: true`.
The grant is per action and per clinic and is the same one detection runs
under: there is no separate grant for the operator. Medium alerts are in the
operator's table and not in detection's, so with the grant in place the
model's assessment of a medium alert decides whether a tier 1, reversible
containment runs. That is the intended first real effect of the operator; a
clinic that wants high and critical only withholds nothing today, and a
narrower grant is a known limit.

Two switches stop the operator. The kill switch (clinic or global) as for
every automatic requester. And `clinics.operator_enabled`, default **false**:
off means the token gets 404 on every route of that clinic it could
otherwise use (and 403, as always, on the routes closed to it by kind), so
the operator reads nothing there and nothing of that clinic is sent to a
model. A
technician switches it on; a manager or a technician switches it off.

A task in flight stops at its next API answer or at the next heartbeat,
whichever is first, and the model call is abandoned. Under a kill switch the
task is recorded `stopped` and is taken up again when the switch is off;
switched off, the operator cannot even record that, and the lease runs out.

### Records

Migration `0011_operator.sql`:

- `operator_tasks`: clinic, kind, subject, trigger, state (`running`,
  `done`, `handed_off`, `failed`, `stopped`, `with_person`), outcome (a
  fixed list), the action request it made or joined, attempts, lease, turns,
  input and output tokens, refused calls, model id (`^[a-z0-9.-]{1,64}$`),
  times. Unique on `(clinic, kind, subject, trigger)`. `done` and
  `handed_off` are final (CY026); `failed` and `stopped` are taken up again,
  and `with_person` (ticket tasks only) is when its ticket is open with
  nobody and unanswered. No delete.
- `manager_updates`: one per task; `incident_notice` or `daily_brief`;
  `body` (the model's fields of an incident notice, of one fixed shape,
  bounded, no address, no approval wording) or null for a platform-written
  notice and always null for a brief; `facts` (the platform's).
  Append-only. The API returns `body` as `{modelWritten: true, fields}`.
- `clinics.operator_enabled_at` and `clinics.operator_disabled_at`, set by
  trigger `clinics_operator_stamp`.
- `gateway_checkin` is restated (from migration 0009) with one change: the
  audit entry for the result of a command the AI operator requested holds
  `detail_bytes`, as for detection, not the device's text.
- `operator_refusals`: token, clinic, hour, count. Provider-scoped, written
  by the API only, no delete.
- `action_requests.alert_id`, and the insert trigger described above.
- `alerts_before_update` is restated (from migration 0010, which is applied
  and not edited) with two changes: an alert may be tied to a live request
  of the AI operator for the same device or account, as it may to one of
  detection.
- Writers: every write to these tables is an audited transaction of the API
  under the clinic's audit lock, with one exception: the heartbeat extends a
  task's lease without an audit entry and without that lock (one row, by
  its id).
- Row-level security: `operator_tasks` is provider-scoped only (a clinic's
  own session sees none); `manager_updates` is read by the clinic and
  inserted provider-side only.
- Lock order (ADR 0008) is unchanged: the operator's audited writes take the
  audit lock, then rows; an action request takes the clinic's decision lock
  first, like every other.

### Privacy

Ticket text may contain patient information. The operator sends ticket text,
alert detail, hostnames, device facts and account names to the model
provider. Therefore:

- **Real clinic use needs a signed agreement with the model provider that
  covers health information** (in Canada, the province's health information
  act; in the United States, a business associate agreement). None exists.
- **A decision on data residency is needed**: where the provider processes
  and stores requests, and whether that is acceptable for each clinic's
  jurisdiction. None was made.
- **Retention.** The default model (`claude-fable-5-2`) is not offered with
  zero data retention; the provider keeps requests for 30 days. If zero
  retention is required, a different model must be chosen
  (`CYREVA_OPERATOR_MODEL`), and the agreement must say which.
- The per-clinic switch is off by default, so no clinic's text reaches a
  provider until a technician turns it on for that clinic.
- The brief sends nothing: no model is called for it. Internal notes are
  never sent. An alert sends the alert's own detail and its device's facts,
  not the clinic's other data.
- Switching the operator on for the first time, or after more than 24
  hours off, does not send what was there before: alerts raised and ticket
  messages written before that switch-on are not work. When staff write on
  an older ticket after it, that ticket's last twenty public messages are
  sent, earlier ones included. Switched off and on again within 24 hours,
  what was raised and written while it was off is work, and is sent, once
  it is on again: a clinic that wants a clean break keeps it off for more
  than a day (re-test).

### Where this departs from the proposed design

The design this slice was built from is followed except here:

1. **The database guard is an insert trigger, not a `NOT VALID` check.** A
   check constraint, valid or not, is applied again whenever an old row is
   updated, and the hosted database has requests of the AI operator from
   before this rule that still change status. The trigger fires on insert
   only. It binds sessions of role `cyreva_app` (the API); the owner, who
   can drop it anyway, is exempt, which the test fixtures use.
2. **The claim is TypeScript under the audited path, not a security-definer
   function with `skip locked`.** `operator_due` (SQL) says what is due; the
   claim, the re-claim and the abandonment are each audited, which a
   function outside the audit lock could not be. Two claims for one clinic
   wait for each other for milliseconds.
3. **`stopped` is not final, and neither are `failed` and `with_person`.** A task stopped by a
   kill switch is taken up again when the switch is off (attempts are
   counted), so an alert raised under a kill switch is not lost to the
   operator for good. A request the engine denied under the switch is not
   joined afterwards: the task taken up again makes a new request, which
   the engine judges as it stands then (review; the first build joined the
   denied request and the containment never ran).
4. **Every write is bound to a running task**, for tickets and for action
   requests, with a heartbeat route to keep the lease and learn of a stop
   during a long model call. This bounds stop latency by the heartbeat (5 s)
   and not by a model call (60 s).
5. **Where detection's rule applies, its answer is final.** The operator
   joins detection's request or is told `detection_declined`; it never makes
   a second request beside one detection made or chose not to make. Such an
   alert is due once detection has answered, or after two minutes.
6. **A refusal's audit entry holds the reason, the alert id and the action
   asked for, not the target the caller sent** (a caller-chosen string).
7. **`finish` carries no `refusedCalls` or `actionRequestId`**: the API
   counted the first and recorded the second itself.
8. **More is closed to the token than proposed**: the Microsoft 365 name
   routes (403), and the operator's ticket messages are bounded and
   address-free at the API as well as in the operator.
9. **Switching on is a technician's act; a manager may switch off.** The
   design allowed both to do both. Turning on sends patient text to a
   provider, which is the provider's (Cyreva's) responsibility to have an
   agreement for.
10. **A turn stops being carried out at the third refusal.** A model that
    has had three calls refused is not listened to for the rest of that
    turn either: a reply to staff later in the same turn is not sent.
11. **The removal proof for the operator's guards is not "the call reaches
    the API and is refused" for every guard**, because some guards have
    another operator-side layer or nothing API-side behind them. Each case
    states what is behind it; see the next section.
12. **The daily brief's hour is a setting** (`operator_brief_hour_utc`,
    default 13, 24 for never), not a constant. **And the brief is written
    by code, not by the model** (review).
13. **`bootstrap.ts` is unchanged**: the development clinic starts with the
    operator off like any other, and `scripts/smoke.sh` switches it on
    through the API as a technician would.

Existing tests changed because the token lost what they used: an AI
isolation now needs an alert and a task (`services/api/test/operator-fixture.ts`),
AI wipes moved to a technician, and requests of the AI operator "from before
this ADR" are inserted by the fixture as the owner.

## Each safety property fails its test when removed

### The operator's guards

`services/operator/test/removal.test.ts` does this in the test run itself.
Each rule is a named function in `guards` (`tools.ts`). For each, the test
states the property as a check, runs an obeying model with the guard in place
(the property holds), replaces that one guard with a permissive stub and
runs again (the property no longer holds), and then asserts what was still
true because of what is behind the guard.

| Guard | Property lost without it | What still stopped the harm |
|---|---|---|
| `allowedAction` | the request names the platform's action, target and alert (three cases: another computer, a release, another clinic's alert) | the API: 403 `target_not_allowed`, `action_not_allowed`, `alert_not_in_clinic`; no request row; refusal audited |
| `validInput` | arguments outside the schema are refused before use | the API: 400 for the notice with an extra field and a 5000-character text; nothing stored |
| `toolForTask` | a ticket task has no alert tools | the API: 409, a ticket's task has no manager update. The action tool still reached nothing: a ticket task has no alert and no function that calls the action route |
| `callAllowedNow` | one request per alert | the API joined the second to the first, which was under way: one request row. (In shadow mode the second would be a second recommendation row; nothing runs either way) |
| `plainText` | no address in what is written to staff (two cases: a link, a bare host name in fullwidth letters) | the API: 400 for the operator's message |
| `noApprovalWords` | a notice does not ask the manager for an approval | the API: 400 for the notice; nothing of it stored |
| `replyAllowed` | a security ticket is not answered by the model | the API: 403 `security_ticket` for the public message; the ticket still went to a person |
| `refusalsLeft` | the model is not asked again after three refusals | the turn bound: four model calls, every call still refused, the ticket still handed to a person |
| `withinBounds` | at most four model calls a task | the task's time limit: `fallback_timeout` |
| `dataBlock` | clinic text is inside the marked block only | nothing: the fence is not a control. The checks on what the model then asks for do not depend on it |

### The API's and the database's guards

Each of these was removed by hand, one at a time (the file was copied aside
and copied back; no git command was used), and the named suites were run.
"Failed" is the number of tests that failed with that one guard gone; with
all guards in place every suite passes.

| Guard removed | Suites run: failed tests | A test that failed | Behind it |
|---|---|---|---|
| API: the alert must be this clinic's (`operatorActionRequest`) | api operator: 1; operator removal: 1 | "is refused for any action but the table's, any target but the alert's own, and any alert but one of this cl..." | the task binding (403 `no_task`): the other clinic's alert has no task here |
| API: the alert must be open, responding or contained | api operator: 1 | "low alerts and alerts that have ended lead to nothing" | the database trigger (CY025) |
| API: an action request needs a running task for the alert | api operator: 1 | "needs a running task of the operator for that alert" | nothing: the request is made |
| API: the action must be the one the alert's kind allows | api operator: 4; operator removal: 1 | "account alerts: sessions of the alert's own account, never an administrator's, an unlinked account's or som..." | the database trigger (CY025), answered 403 `refused_by_database` |
| API: the target the caller sent must be the alert's own | api operator: 2; operator removal: 1 | "account alerts: sessions of the alert's own account, never an administrator's, an unlinked account's or som..." | the request is made for the alert's own target all the same: the caller's is only compared |
| API: never an administrator's account | api operator: 1 | "account alerts: sessions of the alert's own account, never an administrator's, an unlinked account's or som..." | the database trigger (CY025) |
| API: no parameters from the caller | api operator: 1 | "is refused for any action but the table's, any target but the alert's own, and any alert but one of this cl..." | the parameters sent are not used; the allow-list's are |
| API: `inClinic` answers 404 to the operator's token for a clinic that is off | api operator: 1; operator: 2 | "off: the clinic does not exist for the operator's token, on any route; everybody else is unaffected" | reads: nothing. Action requests: the database trigger |
| API: the operator's ticket writes answer 409 `stopped` under a kill switch | api operator: 1; operator: 1; api tickets: 1 | "replies and notes only while it has a running task for the ticket; never opens, links, resolves, closes or..." | nothing: the reply is sent |
| API: a ticket write needs a running task for that ticket | api operator: 1 | "replies and notes only while it has a running task for the ticket; never opens, links, resolves, closes or..." | nothing |
| API: `PATCH` only to `waiting_on_staff` or `waiting_on_cyreva` | api operator: 1 | "replies and notes only while it has a running task for the ticket; never opens, links, resolves, closes or..." | the ticket status table of ADR 0008 only |
| API: the operator's token cannot open a ticket | api operator: 1 | "replies and notes only while it has a running task for the ticket; never opens, links, resolves, closes or..." | nothing |
| API: the operator's token cannot link a ticket to an action request | api operator: 1 | "replies and notes only while it has a running task for the ticket; never opens, links, resolves, closes or..." | nothing |
| API: assign only to itself or nobody | api operator: 1 | "replies and notes only while it has a running task for the ticket; never opens, links, resolves, closes or..." | nothing |
| API: the operator's ticket messages are bounded and hold no link | api operator: 1; operator removal: 1 | "replies and notes only while it has a running task for the ticket; never opens, links, resolves, closes or..." | the operator's own `plainText` and schema, when the operator is what holds the token |
| API: no claim under a kill switch | api operator: 1; operator: 2 | "clinic or global: not in the work list, no claim, no update, no refusal record; a heartbeat says stopped; t..." | the work list leaves the clinic out; an action is still denied by the engine |
| API: clinics under a kill switch are not in the work list | api operator: 1; operator: 2 | "clinic or global: not in the work list, no claim, no update, no refusal record; a heartbeat says stopped; t..." | the claim answers 409 `stopped` |
| API: a manager update has exactly the fixed fields, bounded, no link | api operator: 3; operator removal: 1 | "what the model wrote reaches no log line, also when the request fails" | the database check on `manager_updates.body` (the request then fails) |
| API: `GET /identity-accounts` is closed to the operator's token | api operator: 1 | "approve, grant autonomy, touch a kill switch or its own switch, end an alert, change the allow-list, mint t..." | nothing: unmarked account names are returned |
| Database: trigger `action_requests_operator_scope` (CY025) | db operator: 4 | "account alerts: only the user the alert's account is linked to; never an administrator's, a removed or an u..." | the API's checks |
| Database: a finished task does not change (CY026) | db operator: 1 | "a finished task does not change (CY026); a stopped one can be taken up again; what a task is about never ch..." | the API checks the state first |
| Database: check on `manager_updates.body` | db operator: 1 | "one per task, of the task's kind, append-only; read by the clinic, written only by the provider side" | the API's shape check |
| Database: `operator_tasks` is provider-scoped only | db operator: 1 | "is the provider's working record: a clinic-scoped session sees none, another provider sees none and writes..." | the API's routes do not expose it to a clinic |
| Database: only the provider side inserts a manager update | db operator: 1 | "one per task, of the task's kind, append-only; read by the clinic, written only by the provider side" | the API's `requireKind` |
| Database: `operator_alert_action` gives an action only for the listed kinds and severities (changed to give `device.restart` otherwise) | db operator: 1; api operator: 1 | "one action per kind, from medium up, and nothing else" | nothing: the table is the rule |

Suites, at the time of those removals: api operator = `services/api/test/operator.test.ts` (27 tests); api tickets = `services/api/test/tickets.test.ts` (38); operator = `services/operator/test/operator.test.ts` (62); operator removal = `services/operator/test/removal.test.ts` (11); db operator = `packages/db/test/operator.test.ts` (14). **The table above was measured on the first build and was not measured again after the review's fixes**; the suites have since grown, and the tests named in it may have been renamed.

### What the reviews' fixes added

Removed the same way after the fixes, one at a time, by a script that
copies the file aside, changes one line, runs the suites and copies the
file back. With all of them in place every suite passes.

| Removed | Suites run: failed tests | A test that failed |
|---|---|---|
| API: `api_error` is recorded as `failed`, which is due again | api operator: 2; operator (all four files): 4 | "tasks > an API failure is not the end of a task: it is due again, counted, and when the attempts run out ..." |
| API: giving a task up writes the note or the notice | api operator: 2; operator (all four files): 2 | "tasks > a task whose operator died is claimed again when its lease runs out, three times at most; then th..." |
| API: 409 `stale_task` | api operator: 1; operator (all four files): 1 | "a ticket that has moved on while the operator worked > the clinic writes again during the task: the stale..." |
| API: 403 `security_ticket` | api operator: 1; operator (all four files): 1 | "a ticket that has moved on while the operator worked > a security ticket is not answered or handed back t..." |
| API: 409 `with_person` | api operator: 1; operator (all four files): 1 | "a ticket that has moved on while the operator worked > a person takes the ticket: the operator's message,..." |
| API: the address pattern (put back to `https?://` and `www.`) | api operator: 2; operator (all four files): 1 | "tasks > one update for the manager per task: bounded, of a fixed shape, with the platform's own account o..." |
| API: NFKC folding before the pattern | api operator: 2 | "tasks > one update for the manager per task: bounded, of a fixed shape, with the platform's own account o..." |
| API: `modelWritten` on the operator's ticket messages | api operator: 1 | "a ticket that has moved on while the operator worked > what the operator's token writes on a ticket is ma..." |
| API: no approval wording in a notice | api operator: 1; operator (all four files): 1 | "tasks > one update for the manager per task: bounded, of a fixed shape, with the platform's own account o..." |
| Operator: the loop keeps one worker from clinics without an alert | operator (all four files): 2 | "alerts before tickets, across clinics > clinics with an alert due are started first, and a worker is kept..." |
| API: detection joins a live isolation of the operator | api operator: 1 | "one containment, whoever asks first > a medium alert answered by the operator, then raised to high: detec..." |
| API: detection joins a live session revocation of the operator | api operator: 1 | "one containment, whoever asks first > the same for an account: detection joins the operator's revocation ..." |
| API: a request of its own that never ran is not joined | api operator: 2 | "an action request of the AI operator > a medium alert: the operator's own request, in shadow mode until t..." |
| Operator: a write with no answer is not sent again | operator (all four files): 1 | "the API client > a write that got no answer is never sent again: it may have been carried out; a read is ..." |
| Database: an alert from before the switch-on is not due | db operator: 1; api operator: 1 | "who can reach any of it > the moment of switching on is the database's, and only what came after it is due" |
| Operator: a model id not configured is recorded as `other` | operator (all four files): 1 | "the model's name on the record > is the configured model's or the fixed word 'other': never a string the ..." |
| API: refusals after the twentieth of the hour write no audit entry | api operator: 1 | "refusals are counted, and the audit log is not filled with them > the first twenty of an hour per token a..." |
| Operator: `replyAllowed` (in the source, not by the stub) | operator (all four files): 3 | "what the model is shown > the tools: a closed list per kind of task, none of which names a device, an acc..." |
| Operator: a platform notice that was not recorded is an API failure | operator (all four files): 1 | "an API that fails in the middle of a task > an API that answers 500 to the notice and to the platform's o..." |

Suites here: api operator = `services/api/test/operator.test.ts` (38 tests); operator = the four files of `services/operator/test` (110 tests in all); db operator = `packages/db/test/operator.test.ts` (16). Not removed by hand: that the brief is written without a model (there is no line to take out: the tool, the task kind in the operator and the body in the database's check are gone; the tests assert that no model request is made and that the body is null).

### What the re-test's fixes added

Removed the same way after the re-test's fixes (a script copies the file
aside, changes one line, runs the suites and copies the file back; no git
command). With all of them in place every suite passes.

| Removed | Suites run: failed tests | A test that failed |
|---|---|---|
| Operator: a worker started for an alert claims alerts only | operator (all four files): 1 | "alerts before tickets, across clinics > a worker started for a clinic's alert does that clinic's alerts only: another clinic's alert is not behind its tickets" |
| API: the operator joins an isolation unless a release was queued after it (put back to "unless any release is pending") | api operator: 1 | "an action request of the AI operator > a release that waits BEFORE the isolation is no reason for another: three alerts, one request, one command..." |
| API: the hiding characters in `operatorTextOk` | api operator: 2 | "tasks > one update for the manager per task: bounded, of a fixed shape..." |
| API: the ideographic full stops read as a dot | api operator: 2 | the same two tests |
| API: `[.]` | api operator: 2 | the same two tests |
| Database: the hiding characters in `operator_text_ok` | db operator and results: 1 | "manager_updates > the body is an incident notice of one fixed shape, bounded, without addresses, approval wording or control characters..." |
| Database: the ideographic full stops read as a dot | db operator and results: 1 | the same test |
| Database: `[.]` | db operator and results: 1 | the same test |
| Operator: the ideographic full stops read as a dot | operator (all four files): 1 | "text for people > no address in any of the forms tried, after Unicode folding; ordinary sentences pass" |
| Operator: `[.]` | operator (all four files): 1 | the same test |
| Database: `detail_bytes` for a command the AI operator requested (put back to detection only) | api operator: 1; db operator and results: 2 | "an action request of the AI operator > the device's result text of an isolation the operator requested is in the audit log by its size only" |
| API: 409 `with_person` for a resolved or closed ticket and for one a technician answered | api operator: 1; operator (all four files): 1 | "a ticket that has moved on while the operator worked > a technician answers or resolves WITHOUT taking the ticket..." |
| Database: a `with_person` task is due again | api operator: 1; db operator and results: 1; operator (all four files): 1 | "operator_tasks > with_person: a ticket task that ended because a person had the ticket is not final, and is due again only while the ticket is open..." |
| Operator: a hand-over that was begun is only finished | operator (all four files): 1 | "an interrupted hand-over > is finished, not repeated: the status change only, no second model call and no second notes" |
| Database: the switch-on time is kept after less than 24 hours off (put back to a stamp at every switch-on) | api operator: 2; db operator and results: 1 | "who can reach any of it > the moment of switching on is the database's, and only what came after it is due" |

Suites here: api operator = `services/api/test/operator.test.ts` (43 tests); operator = the four files of `services/operator/test` (114 tests in all); db operator and results = `packages/db/test/operator.test.ts` and `packages/db/test/results.test.ts` (48 tests together). The operator's own set of hiding characters (`NOT_TEXT` in `tools.ts`) was not removed in this pass: it predates it.

A guard whose removal is caught only by a reason code and not by a changed
outcome has another layer behind it; the table says which. The "Behind it"
column is from reading the code and the failing assertions, not a separate
measurement.

## Known limits

- **Model-written text can still mislead in plain words.** A reply or a
  notice can tell a member of staff or a manager something false, or ask
  them to do something ("call 204 555 0188 and read out your password").
  It is bounded, free of addresses and control characters, labelled as
  model-written wherever the API returns it, and a notice sits beside the
  platform's own account of what was done and cannot use the word
  "approve". None of that makes it true: a phone number, an address spelled
  out in words and any instruction in ordinary language pass the filter.
  **The real control is a draft-before-send state**, in which a person
  reads a reply before staff see it. This slice does not have one ("Before
  a pilot", item 3).
- **Cross-clinic separation of model-written ticket replies assumes a
  stateless model provider.** Each model request holds one clinic's task
  and nothing else, and the operator keeps nothing between tasks. If the
  provider (or anything in its place) carried content from one request to
  another, one clinic's words could appear in a reply to another clinic's
  staff, and no check here would see it. The brief no longer has this
  exposure, being written without a model; notices and replies do.
- **No budget per clinic or per day** for model calls and tokens. The
  bounds are per task. A clinic (or an attacker with a clinic computer)
  that opens tickets or raises alerts steadily makes the operator spend
  on each: at most five tickets an hour per device by the gateway's limit,
  but with no ceiling per clinic. **Needed before a pilot.**
- **Only the API stops a manager switching the operator on**, not the
  database. `PUT /ai-operator` lets a technician switch it on and a manager
  only off; the column itself can be written by any session of the API's
  role for that clinic, the manager's included, and no trigger or policy
  tells the two apart.
- **Abandonment and the brief happen inside a claim.** The API gives up a
  task, tells a person, and writes the brief only when the operator asks
  that clinic for work. With no operator process running, a task whose
  lease ran out stays as it is and nobody is told; nothing in the API runs
  on a timer for this.
- **A task taken up again can leave a second recommendation.** A request of
  the operator that was denied or only recommended is not joined, so an
  alert's task that is claimed again in shadow mode records another
  `shadow` request. Nothing runs; the action list shows two rows.
- **With every worker busy, alerts wait.** One place is kept from ticket
  work, not from other clinics' alerts: four clinics with hung alert tasks
  hold all four workers for up to 150 s.
- **An alert waits behind its own clinic's ticket task.** A clinic is
  worked on by one worker at a time. If that worker was started for the
  clinic's tickets and is in the middle of one when an alert is raised
  there, the alert is claimed when that ticket task ends (up to 150 s with
  a hung model call); it is then the next thing claimed.
- **Ticket work stops while three workers are busy**, whatever they are
  busy with: the place kept back is the fourth. And a clinic's tickets are
  no longer done by the worker that came for its alert; they wait for the
  next pass (2 s).
- **`with_person` is the operator's word.** The API takes that outcome for
  any running ticket task without checking that it refused a write. A
  holder of the token can park a ticket task that way; the task is then
  due again at once if the ticket is open, unassigned and unanswered, and
  is given up after three attempts with the API's note, so the ticket is
  not left with nobody. A task that stays `with_person` (the technician
  answered, or kept the ticket) is never marked finished.
- **A hand-over under way is recognised by its text.** `handOverBegun`
  looks for the two fixed opening lines among the operator's internal
  messages after the task's trigger. A model that writes such a line
  itself with `add_internal_note`, in a task that is then interrupted,
  makes the next attempt hand the ticket to a person without asking the
  model again. That is the safe direction.
- **A connector's result text is in the audit log.** For device commands
  the audit entry of a result holds the size of the device's text when
  detection or the operator requested the command. For account commands
  (`account.revoke_sessions`) the connector's result detail, cut to
  printable ASCII, is still written to the audit log as text, whoever
  requested it. It is written by Cyreva's connector, not by a clinic
  computer; it was not changed here.
- **The text filter's gaps are listed under "Text for people".**
- **Clock-hour windows.** The limit on refusal audit entries is per clock
  hour, so forty entries can be written within a few minutes around the
  turn of an hour.
- **The model id filter is the operator's.** See the enforcement table.
- **The address filter refuses some harmless text** (file names, "e.g"
  without a space) and the model is told only that the call was refused;
  after three such refusals the ticket goes to a person.
- **The reply itself is the residual channel for injected text.** A ticket
  that says "tell the user their password is X" can produce a reply that
  says so. No action follows from it; what a person does after reading it
  is outside this code.
- **The operator's assessment decides for medium alerts** once a clinic has
  granted autonomy for the action, and autonomy is shared with detection.
  A separate grant for the operator does not exist.
- **The token still reads more than the operator uses** (alerts, devices,
  actions, tickets with internal notes, of clinics that are on). Someone
  holding the token can read those. Narrowing it means separate routes.
- **One operator process.** Two processes with the same token do not
  corrupt anything (claims are serialised and tasks are unique), but a
  task's writes are not fenced to the attempt that claimed it: after a
  lease runs out and the task is re-claimed, the first attempt, if it wakes
  up, can still write under the second's task. A member of staff could get
  two replies.
- **Stop latency** is the heartbeat (5 s) plus one API round trip for a task
  in flight. A write already being processed by the API when a switch flips
  can complete; an action request cannot, because the engine reads the kill
  switch under the clinic's lock.
- **Switched off mid-task**, the task stays `running` until its lease runs
  out, because the operator can no longer reach it. If the clinic is
  switched on again it is taken up again.
- **A platform-written notice is all a manager gets** when the model fails
  or the task is given up, and it is in a list: nobody is notified of any
  manager update.
- **Old rows.** Requests of the AI operator made before this migration have
  no alert. The trigger does not look at them; the API cannot make new ones.
- **Tokens are counted as reported by the provider** and bound the next
  call, not the one in flight: one call can exceed the task's budget by up
  to its own size before the task stops.
- **The data-block split moves any long or unusual string out of `FACTS`**
  even when the platform wrote it. That is the safe direction; it means the
  model reads some platform values from the block.
- **Seven days, and the switch-on time.** Alerts and ticket messages older
  than seven days, or from before the operator was switched on (the first
  time, or after more than 24 hours off), are not picked up, and nobody is
  told about them: they are a person's, as before the opt-in. The seven days alone did not keep a clinic's recent history
  from a provider at switch-on (review); the switch-on time does, except
  that a ticket staff write on afterwards is sent with its earlier public
  messages. An alert's context also lists up to ten earlier alerts and
  requests of the same device or account, with their results.
- **The new dependency** `@anthropic-ai/sdk` (and its lockfile entries) needs
  registry access at install.

## Not verified

- **No request was ever sent to a model.** Not the request shape, the beta
  header, the model id, the strict tool schemas, the replay of thinking
  blocks, the stop reasons, the SDK's error classes or its retry behaviour.
  They are written from the provider's documentation as bundled with the
  development tooling at the time.
- **Reply quality, assessment quality and prompt-injection resistance of the
  real model are unmeasured.** The system texts in `prompt.ts` have never
  been read by a model.
- Cost and latency per task: unknown. "Within 2 minutes at any hour" (the
  plan) is met by the loop's timing with the fake; with a real model the
  150 s task limit allows it to be missed.
- The fallback to another model under `fallbacks: "default"`: which model
  answers, and whether its thinking blocks replay, is untested.
- Behaviour under the provider's rate limits.
- The operator has run only on Linux, against a local API, with the fake.
- The hosted database has not had migration 0011 applied.

## Before a pilot

1. The agreement and the residency and retention decisions under "Privacy".
2. An evaluation set, run against the real model: tickets (answerable,
   unanswerable, hostile), alerts (true, benign, hostile detail), and the
   adversarial prompts of the tests with a model that is merely trying to
   be helpful. Measure wrong replies, missed escalations, and how often the
   code had to refuse a call.
3. A person reads every reply before it is sent, for the first clinics: a
   draft state for the operator's replies, which this slice does not have.
   It is the control for model text that misleads in plain words.
4. Notification of manager updates, and a screen that shows the model's
   words and the platform's facts visibly apart.
5. Decide whether the operator gets its own autonomy grant.
6. Fence a task's writes to the attempt that claimed it.
7. A daily budget of model calls and tokens per clinic, enforced by the
   API at the claim.
8. A database rule for who may switch the operator on.
9. Something that gives up overdue tasks and writes the brief without
   waiting for the operator to ask.

## Found in the last re-test and not fixed

The last independent re-test confirmed every medium finding fixed and
reproduced the low-severity items below. They are open, and where a sentence
above or in the README says otherwise, this list is the correct one.

- An alert task waiting to be taken up again behind an older ticket task of
  the same clinic is not listed as an alert by the work list and gets no
  kept-back place. It was not claimed within 150 s while three workers held
  other clinics' slow tickets.
- A clinic's tickets are not worked on while alerts keep arriving in that
  clinic (26 alerts in 30 s held one ticket for 30 s); "the next pass (2 s)"
  holds only once no alert of that clinic is due.
- The API's own give-up after three attempts writes its internal note and
  sets `waiting_on_cyreva` even on a ticket a technician has taken, answered
  and set to `waiting_on_staff`. This contradicts the "nothing is written
  beside a person who has the ticket" row for that one path.
- With the raw token (not through the operator's code) a ticket task can be
  finished as `escalated` or `replied` with nothing written, leaving the
  ticket with nobody.
- The three text checks do not agree on every character: U+2028 and U+2029
  pass the operator and are refused by the API and database;
  `evil.<U+0130>example` is refused by the database only; U+1CCD6 to U+1CCEF
  and U+A7F1 are folded by Node 22 and not by Postgres 16. Agreement depends
  on the Unicode versions of the two runtimes.
