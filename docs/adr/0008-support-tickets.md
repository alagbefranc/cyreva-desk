# ADR 0008: Support tickets

Status: accepted for the skeleton; items under "Not built" and "Before a
pilot" are open

## Decision

### Model (migration 0008)

- `tickets`: clinic, a number that runs from 1 per clinic, subject (at most
  200 characters; see "Text rules"), category (`it_support`, `security`, `access`,
  `other`), priority (`low`, `normal`, `high`, `urgent`), status, the
  requesting user and the device (both optional, both in the same clinic by
  composite foreign key), how it was opened (`agent`, `manager`,
  `technician`, `ai_operator`), who opened it (`<kind>:<id>`, where the kind
  is `device` for `agent` and otherwise the kind that opened it), a security
  flag, an assignee (see "Identities"), and three times: created, first
  response, resolved.
- `ticket_messages`: author kind (`staff`, `manager`, `technician`,
  `ai_operator`, `system`), author id, body (at most 8000 bytes; see "Text
  rules"), visibility
  (`public` or `internal`). Append-only: the application role may only
  insert, and triggers refuse update, delete and truncate for everyone.
  `system` is reserved; nothing writes it yet.
- `ticket_links`: a ticket and an action request of the same clinic, and who
  linked them (`manager:`, `technician:` or `ai_operator:` and an id).
- `ticket_counters`: the last number per clinic. No grants; written by the
  insert trigger.
- `platform_settings.agent_tickets_per_hour`, default 5.

Status changes a caller may ask for are one fixed table,
`ticket_transition_allowed`, enforced by a trigger and read by the API:

| From | To |
|---|---|
| `open` | `waiting_on_staff`, `waiting_on_cyreva`, `resolved` |
| `waiting_on_staff` | `open`, `waiting_on_cyreva`, `resolved` |
| `waiting_on_cyreva` | `open`, `waiting_on_staff`, `resolved` |
| `resolved` | `open`, `closed` |
| `closed` | nothing |

The same table applies to managers, technicians and the AI operator.

What a message does to its ticket is decided by a trigger from the author
kind and the visibility, never from the text:

- The first public message from a technician or the AI operator sets
  `first_response_at`. An internal note does not. A direct update cannot set
  or clear it. A ticket a technician or the AI operator opens with details
  therefore has its first response at once.
- A public message from the clinic side (staff or a manager) reopens a
  ticket that is `waiting_on_staff`, `resolved` or `closed`. This is the
  only way out of `closed`.
- A technician or the AI operator cannot post publicly on a closed ticket.
  They can still add an internal note.
- `resolved_at` is set when the status becomes `resolved`, kept on `closed`,
  and cleared when the ticket is reopened.

Rights are in the database, not only in the API:

- Row-level security scopes all three tables to the clinic or provider.
- A clinic-scoped session is a manager's. It cannot read an internal note
  (the select policy), cannot write one, and can write only messages with
  author kind `manager` and tickets opened `manager`. A provider-scoped
  session writes as `technician` or `ai_operator`. The database cannot tell
  those two apart; the API takes the author kind from the token.
- No clinic-side author can be stored on an internal note at all (a check
  constraint).
- Column grants: the application role cannot set a ticket's number, its
  times, or change its subject, device, requester or origin.

### Text rules

One rule each for a subject, a body and a request nonce, written three times
(`internal/protocol/protocol.go`, `services/api/src/tickets.ts`, the
functions `ticket_subject_ok`, `ticket_body_ok` and `gateway_nonce_ok` in
migration 0008) and tested from one list,
`services/gateway/testdata/ticket_text_vectors.json`, which the Go, API and
database tests all read. The table constraints and `gateway_open_ticket` call
the same SQL functions. The rules are fixed code point ranges, not Unicode
properties, so the three cannot differ by Unicode version.

- A subject is 1 to 200 characters and contains none of: the C0 and C1
  control characters (U+0000-001F, U+007F-009F, which includes tab, CR, LF,
  ESC, U+0085 and U+009B), the line and paragraph separators (U+2028,
  U+2029), and the bidirectional embedding, override and isolate controls
  (U+202A-202E, U+2066-2069). It must also contain at least one character
  that shows: one outside spaces, the characters above, soft hyphen,
  zero-width and joiner characters (U+200B-200F, U+2060-206F, U+FEFF),
  combining grapheme joiner, Arabic letter mark, Hangul and Braille fillers,
  Mongolian and Khmer invisible characters, variation selectors, interlinear
  annotation and shorthand format controls, musical format controls and the
  tag block. The full list is `ticketInvisible` in `protocol.go`.
- A body (the details of a new ticket, or a message) is 1 to 8000 bytes and
  refuses the same characters as a subject, except that tab and line feed are
  allowed, and a carriage return is allowed directly before a line feed. A
  body made only of spaces or zero-width characters is accepted; only the
  subject must show something. Details may be absent or empty, which means
  no first message.
- Left alone in both: the left-to-right and right-to-left marks (U+200E,
  U+200F) and the zero-width joiner and non-joiner, which Arabic, Hebrew,
  Persian and emoji text need, and every other character, including ones
  that look like others (no confusable or mixed-script check, no
  normalisation). Unassigned code points and private-use characters are
  accepted.
- Otherwise the text is stored as given: not trimmed, not escaped, not
  normalised.
- A nonce is 1 to 64 characters of `A-Z a-z 0-9 _ -`. The agent sends 32 hex
  digits.

These rules keep a subject to one visible line and keep terminal control
sequences and direction overrides out of stored text. They do not make the
text trustworthy; see "Ticket text is untrusted".

### Identities

Who opened, wrote, linked or is assigned is platform data, so the database
does not take it as free text:

- `opened_by` matches `(device|manager|technician|ai_operator):<id>` with the
  kind that `opened_via` names; `linked_by` matches
  `(manager|technician|ai_operator):<id>`; an id is 1 to 100 of
  `A-Z a-z 0-9 . _ @ -`. `author_id` is 1 to 128 of the same characters and
  `:`. These are check constraints and hold for every role.
- A clinic-scoped session (a manager's) can store only a manager of that
  clinic: the row-level security policies require `opened_by` to be
  `manager:<id>`, `author_id` to be `<id>` and `linked_by` to be
  `manager:<id>` where the id is a user of the clinic with the role
  `manager`. Whether it is the manager whose token made the request the
  database cannot tell; the API takes it from the token.
- `assigned_to` is null, `technician:<id>` or `ai_operator:<id>`. A trigger
  accepts a new value only if an API token of that kind and principal id
  exists for the clinic's provider, not revoked and not expired (`CY014`
  otherwise; the API answers 400). A ticket is created unassigned. A
  clinic-scoped session cannot change the assignee at all (`42501`). The
  check is made when the assignment is made: an assignee whose token is
  revoked later stays on the ticket.
- For a provider-scoped session the database checks the form of `opened_by`,
  `author_id` and `linked_by`, not that the id is the caller's. The API sets
  them from the token. An API token whose principal id does not fit the id
  pattern gets 403 on the ticket routes that record it.

Audit events: `ticket.opened`, `ticket.message`, `ticket.status_changed`
(with `cause`: `request` or `clinic_reply`), `ticket.updated` (priority,
category, security flag), `ticket.assigned`, `ticket.linked`.

### Opening a ticket from a clinic computer

`POST /v1/tickets` on the gateway, signed with the device key exactly like a
check-in (same headers, same signing input, which binds the path, so a
check-in signature does not open a ticket). The gateway calls
`gateway_open_ticket`, a security definer function only `cyreva_gateway` may
execute; the gateway role still has no table access.

- The nonce shares the check-ins' 15-minute replay table and the check-ins'
  rule (see "Text rules"). One Go function, `protocol.ValidNonce`, is used by
  the handler and by both stores, on the check-in and the ticket route; the
  database functions check it again (`CY006`). The handler authenticates
  first: a request from an unknown device or with a bad signature is a 401
  whatever its nonce. From an authenticated device, a nonce that does not
  fit is a 400 on both routes, before anything is written. The stores and
  the database functions, called directly, check the nonce before they look
  up the device. A test runs the same requests against the in-memory store
  and the Postgres store and compares the answers.
- The request body is one JSON object with `nonce`, `subject` and, if wanted,
  `details`, all strings. A member with any other name, a name in different
  case (`Subject`), or a name given twice is a 400. Nothing may follow the
  object. This is stricter than the check-in and enrolment routes, which
  still use Go's default decoding (unknown members ignored, names matched
  without regard to case, the last duplicate wins).
- At most `agent_tickets_per_hour` tickets per device in any hour; the
  gateway answers 429. Tickets opened for the device by other callers do not
  count.
- The subject and the details must pass the text rules above. The agent,
  the gateway handler, both stores, the function and the table each check.
  One thing is changed on the way in: Go's JSON decoder replaces invalid
  UTF-8 with U+FFFD before the gateway sees it.
- The ticket is linked to the device and to the device's assigned user if it
  has one. The message's author is `staff`, `device:<device id>`: the gateway
  knows which computer sent it, not who was sitting at it.
- Opening a ticket is not a check-in. It does not move `last_seen_at`, hands
  over no commands and is not held back by the check-in interval.
- A refused request writes nothing, not even an audit entry, so a device
  cannot fill the audit log by being refused.

`cyreva-agent ticket -subject ... -details ...` sends one, after checking the
text rules itself so that a refusal needs no round trip. With `-` either
text is read from standard input (subject from the first line), because
command-line arguments are visible to other users of the machine. This is
the call the tray "Get help" button will make. It prints the ticket number
and never the text.

### API

Under `/v1/clinics/:clinicId`: `GET /tickets` (filters: status, category,
priority, securityFlag, assignedTo, deviceId; `limit`, `beforeNumber`),
`GET /tickets/:id` (with messages and links), `POST /tickets`,
`POST /tickets/:id/messages`, `PATCH /tickets/:id` (status, priority,
category, securityFlag), `PUT /tickets/:id/assignee`,
`POST /tickets/:id/links`.

- A manager reaches only their clinic; technicians and the AI operator reach
  the clinics of their provider. A ticket is addressed through its own
  clinic. Anything else is 404.
- Only a technician or the AI operator may write an internal note (403 for a
  manager) or assign a ticket. A manager is never sent an internal note.
- Writes run under a per-clinic cap of four in flight (429 beyond it). The
  cap is counted apart from the cap on action decisions, so ticket writes
  that are stuck do not use up the action routes' allowance. Enrolment
  tokens and autonomy changes share a third cap of four, and the audited
  steps of the kill switch a fourth (see "Consequences").
- `assignedTo` is `technician:<id>`, `ai_operator:<id>` or null; see
  "Identities".

### Lock order

Every audit entry of a clinic is written under one advisory lock,
`pg_advisory_xact_lock(hashtextextended(clinic_id::text, 0))`, the audit
lock. The trigger on `audit_log` takes it when an entry is written. Taking it
only there, after rows were already locked, is what deadlocked: one
transaction held the clinic row or a device row and waited for the audit
lock, another held the audit lock and waited for that row. So every audited
transaction now takes the audit lock itself, first:

1. The clinic's decision lock (the same function with key 1), only where an
   action request is decided or read: `POST /actions`, an approval, and
   `POST /tickets/:id/links`.
2. The audit lock.
3. Rows. The clinic row (`FOR SHARE` by a decision, `FOR NO KEY UPDATE` by an
   autonomy change and by turning the kill switch off), the enrolment token
   row (`gateway_enrol`), the device row `FOR UPDATE` (`gateway_open_ticket`,
   `gateway_checkin`, `gateway_enrol`), action request, user and command
   rows, the clinic's ticket counter, the ticket row, messages and links.
   Foreign keys take key-share locks on the clinic, device, user and action
   request rows at this point, under the audit lock.
4. The audit entry, which takes the audit lock again (already held).

To learn which clinic's lock to take, the API reads the clinic, and the
gateway functions read the device or the enrolment token, without a lock.
After taking the lock the gateway functions check that what they read still
holds (the device is still in that clinic; the token is still unused).
The gateway itself asks the same question before an enrolment waits for
anything: `gateway_enrol_clinic` (migration 0008, section 7) returns the
clinic `gateway_enrol` would enrol into, or nothing where it would refuse
the token. It only reads and takes no lock.

Who does this, and where:

- The API: `locked` and `audited` in `services/api/src/app.ts` take the
  decision lock if asked and then the audit lock, before the route's own code
  runs. `POST /actions`, the approval route, both audited transactions of the
  kill switch (the cancel step of "on", and "off"), autonomy changes,
  enrolment tokens and every ticket write (`write` in
  `services/api/src/tickets.ts`) go through them.
- `gateway_open_ticket`, and `gateway_checkin` and `gateway_enrol` as
  migration 0008 redefines them (`create or replace`; migrations 0005 and
  0006 are unchanged). Their behaviour is otherwise as it was, except that a
  nonce outside the nonce rule is refused with `CY006` before anything else.
- The Microsoft 365 routes and the connector's functions are described in
  ADR 0007. The tests named below do not drive them.

One transaction is outside the order on purpose. Turning the kill switch on
is two transactions, and the first only sets the switch on the clinic row and
commits. It writes no audit entry and takes no audit lock, so that the switch
is on without waiting behind the clinic's audited work. It takes one lock and
then commits, so it never waits for a second lock while holding the first and
cannot be part of a deadlock. The second transaction (cancel the AI's
commands that are not yet delivered, write the audit entry) follows the
order.

So the two steps can end differently, and the answer says which:

- 200 with `on` and `cancelledCommands`: both steps are done.
- 503 or 429 with `"on": true, "cancelPending": true`: the switch is on and
  committed; the second step was not done. The AI's undelivered commands are
  not cancelled yet and **there is no audit entry for the switch yet**. 503
  means the step could not get the clinic's locks (it is tried up to five
  times, each waiting up to 5 seconds, so this answer takes about 26 seconds
  when the audit lock is stuck); 429 means four kill switch calls of the
  clinic were already in progress. Sending the request again does the second
  step. Until then the switch still holds where it matters: a decision reads
  it and refuses the AI, and `gateway_checkin` reads it and cancels the AI's
  commands instead of handing them over. What is missing is the audit entry,
  and the cancellation of commands for devices that do not check in.
  Turning the switch off also sweeps and audits.
- 503 without `on`: the first step failed (the clinic row was locked for
  longer than five lock waits, or the database was unreachable). The switch
  was not set by this request.

Nothing repeats the second step by itself. A caller that gets
`cancelPending` and never calls again leaves a switch that is on and
unaudited; see "Before a pilot".

Consequences:

- A clinic's check-ins, device tickets, enrolments, decisions, approvals,
  kill switch steps and ticket writes run one at a time. They were already
  serialised from the point where they audited; now they are from their
  start. Reads take none of these locks.
- A decision holds the audit lock from its start, so turning the kill switch
  off or changing autonomy waits for the decisions in progress, and the
  other way round. Turning the switch on still waits only for the one
  decision that holds the clinic row.
- Bounds on waiting, API (`inClinic` in `services/api/src/app.ts`): a
  transaction waits at most 5 seconds for any one lock (`lock_timeout`) and
  one statement runs at most 15 seconds (`statement_timeout`). Those two
  bound a single wait and a single statement, not the transaction: several
  waits of under 5 seconds each used to add up (17 seconds in the
  reviewer's run, answered 201). The transaction as a whole now has 15
  seconds, kept by the API, not by Postgres: once it is that old no further
  statement is started and it is not committed, it is rolled back and
  answered 503. The statement that is running when the time is up still
  ends by its own two bounds, so the hard limit for a transaction is 15
  seconds plus one statement, 30 seconds at the outside. (Postgres 17 has
  `transaction_timeout`; it is not used, the code runs on 16.) A ticket
  write, once it holds the audit lock, waits at most 1 second for a row,
  because nothing in the product holds a ticket row without the audit lock
  but an administrative session could. A lock wait that runs out is a 503
  with `Retry-After: 1`, as is every other 503 the API gives because the
  database was busy or unreachable. A 503 from these routes has written
  nothing, with the one exception described above: turning the kill switch
  on.
- One clinic's share of the API. Per clinic and per process, four decisions
  (actions and approvals), four ticket writes, four administrative changes
  (enrolment tokens and autonomy) and four audited kill switch steps may be
  in flight; a further one of the same kind is answered 429. Whatever a
  clinic's requests are, at most eight of them hold a connection of the
  handler pool (10 connections) at a time; the others wait in memory for up
  to 5 seconds and are then answered 503. So a clinic whose audit lock is
  stuck holds at most eight handler connections, each for at most the lock
  timeout, and leaves two; two clinics stuck at once can fill the pool. On
  the kill switch's own pool (4 connections) a clinic holds at most two: one
  for setting the switch and one for an audited step (the cancel step of
  "on", or "off"); further kill switch calls of that clinic wait in memory.
  Three things are outside these shares: token look-ups have a pool of their
  own; the Microsoft 365 pages a browser opens (sign-in and callback, ADR
  0007) are not addressed through a clinic and take handler connections
  without a turn; and all of it is per API process.
- Bounds on waiting, gateway: the gateway functions set no timeout
  themselves. The gateway sets `lock_timeout` (5 seconds) and
  `statement_timeout` (12 seconds) on each of its database sessions. Each
  gateway function is one statement, so the second bounds the whole call. A
  request has 15 seconds to get its turn (below) and then a pooled
  connection. That deadline ends the waiting only. Once the call has been
  sent, the gateway waits until Postgres answers, and what ends the call is
  one of the two timeouts. A request is answered 503 with `Retry-After: 5`,
  on the check-in, ticket and enrolment routes, when it got no turn or no
  connection in time, when Postgres ended its call for a lock wait or the
  statement timeout, or when the call was still a deadlock victim after
  three attempts. In each case nothing was written, and the nonce or the
  enrolment token can be used again: the call was either never sent or
  rolled back by Postgres, which said so. The slowest answer therefore takes
  15 + 12 seconds. Before this, the 15 seconds also applied to a running
  call: the gateway walked away from it and answered 503, and the call could
  still commit (in 7 of the reviewer's 9 runs one did). If the connection to
  Postgres breaks during a call the gateway does not know the outcome and
  answers 500, which promises nothing.
- One clinic cannot take every database connection of the gateway. At most
  two check-ins and tickets of one clinic are in the database at a time; up
  to 256 more wait in the gateway process, holding no connection, and beyond
  that a request is answered 503 at once. Of those waiting or running, at
  most four belong to one device; a fifth is answered 503 at once, so one
  device, which holds a valid key, cannot fill its clinic's queue and keep
  the clinic's other devices out. Enrolments wait per clinic too, apart from
  the clinic's check-ins: one in the database, eight waiting, and at most
  four with the same token. The pool has at least 8 connections unless the
  connection string sets `pool_max_conns`. So a clinic whose audit lock is
  stuck holds three connections (two and one), each for at most the lock
  timeout per call, and other clinics' check-ins, tickets and enrolments are
  served meanwhile. The bound is per clinic: three clinics stuck at the same
  moment, with enrolments waiting too, want nine connections and fill a pool
  of 8 until their lock waits run out. The numbers are `Limits` in
  `services/gateway/server.go` and `PGOptions` in `pgstore.go`; nothing sets
  them from the environment yet.
- Enrolment needs no credential to try, so two things stand in front of the
  per-clinic wait. First, a limit per source address: 30 enrolment requests
  a minute (the allowance comes back evenly; IPv6 is counted by /64), then
  429 with `Retry-After`. A request beyond the limit is still looked at,
  two at a time and for at most two seconds each: if its token is a live
  one it goes ahead, anything else is the 429. Callers behind one address
  (a reverse proxy that is not named below, a shared office address)
  therefore cannot stop each other enrolling; what a flood costs is one
  token read per request in that lane of two. The gateway logs a warning at
  start when no proxy is named. The source is the connection's address. `X-Forwarded-For` is read only when the connection
  comes from a proxy listed in `GATEWAY_TRUSTED_PROXIES` (addresses or CIDR
  ranges, none wider than /8, no IPv4-mapped forms), from the right, up to
  the first address that is not such a proxy; there is no hop-count form.
  Second, the token is looked up (`gateway_enrol_clinic`) before the request
  waits: a token that is unknown, expired, or used by another key is a 401
  there and takes no place. The look-up uses a pooled connection for one
  read. What this does not do: the count is kept in memory per gateway
  process, is lost on restart, and remembers 50,000 sources (when that many
  are active, further ones are not limited); many addresses at once are not
  stopped by it; and it counts successful enrolments too, so more than 30
  machines enrolling in one minute from behind one address are slowed down.
- Second layer. If Postgres still ends a transaction as a deadlock victim
  (`40P01`), which under this order needs a session from outside the
  product, the API runs an audited transaction and the gateway a function
  call again, up to three times in all, after a pause of random length (20
  to 80 ms, times the attempt number). The kill switch steps are run up to
  five times and also after a lock wait that ran out. If the last attempt
  fails the answer is 503 with `Retry-After` (for the kill switch, see above
  for what that 503 says). Only the error code is logged.

Tests:

- Lock order, API (`services/api/test/locking.test.ts`,
  `tickets.test.ts`): with the audit lock held by another session, each
  audited route (actions by a technician, a manager and the AI operator, an
  approval and a refused approval, kill switch on and off, autonomy granted
  and revoked, an enrolment token, and each kind of ticket write) is shown to
  wait for it while the clinic's clinic, device, user, action request,
  command, autonomy and enrolment token rows (for a ticket write: clinic,
  device, user, ticket, counter and action request rows) can still be locked
  by someone else; a decision is shown to hold the decision lock while it
  waits; turning the switch on is shown to have committed the switch while
  its second step waits.
- Lock order, gateway (`services/gateway/tickets_test.go`,
  `locking_test.go`): the same for a check-in, a device ticket, a repeated
  enrolment and a first enrolment.
- Twenty seconds of everything against one clinic, with the throttles
  lowered: three devices checking in, taking commands and acknowledging them
  or reporting results; device tickets; API tickets that name those devices,
  with links; messages, status changes, assignments; tier 1 actions by the AI
  operator, a manager and a technician; wipe requests and their approvals;
  two callers turning the kill switch on and off out of step; autonomy
  changes; enrolment tokens and enrolments with them. It must produce no
  deadlock (the change of `pg_stat_database.deadlocks`), no 5xx and no
  failed gateway call, and it checks that commands were handed over, results
  recorded, approvals made, and that no AI command is left deliverable once
  the switch is on. Shorter runs in Go cover the gateway functions alone.
- Second layer: a deliberate deadlock, made by a session that takes locks in
  the wrong order, is shown to be retried on the action, approval and ticket
  link routes and on the gateway's check-in and ticket routes; the gateway's
  retry count and pause have a unit test.
- Gateway bounds: with one clinic's audit lock held, twelve requests and an
  enrolment of that clinic, against a pool of 4, are answered 503 with
  `Retry-After` and write nothing, no more than three calls wait in the
  database, and another clinic's device checks in and opens tickets in under
  a second meanwhile. A store that never answers shows the deadline and the
  caps without a database.
- A 503 has written nothing (`services/gateway/bounds_test.go`): the
  reviewer's race, ten rounds of 160 check-ins and tickets with the audit
  lock released 300 to 30 ms before the deadline. Every request answered 503
  must have left no nonce and no ticket and must be accepted when sent
  again; every other answer must match what is stored. Against the code
  before this change the test found 11 committed calls answered 503 in one
  run.
- One device, enrolment (same file): 40 requests of one device leave two
  waiting or running under a limit of two, and the clinic's other devices
  get their places; 200 enrolments with unknown, expired and used tokens are
  each a 401 at once while one clinic's enrolment queue is full, and another
  clinic's enrolment reaches the store; through Postgres, with clinic A's
  audit lock held and six enrolments into it waiting, another clinic's
  enrolment is a 201 in under a second; the limit per source address, with
  and without a trusted proxy, and the proxy lists that are refused; and the
  token look-up agrees with enrolment in both stores and in the database
  test.
- API shares (`services/api/test/bounds.test.ts`): with clinic A's audit
  lock held, 30 enrolment-token calls, 30 autonomy changes, 30 kill switch
  "off" and 30 kill switch "on" calls for clinic A, one kind per run, leave
  four in flight (one connection for the kill switch) and 26 answered 429,
  and meanwhile clinic B reads and opens tickets, creates an enrolment token
  and turns its kill switch on and off, each in under a second, with a
  control pool of only two connections; with actions, ticket writes,
  enrolment tokens and autonomy changes all sent at once for clinic A, eight
  handler connections are in use and clinic B is served. Turning the kill
  switch on with the audit lock held is answered 503 with `on` and
  `cancelPending`, the switch is on and nothing is audited, and the same
  request after the lock is released cancels and audits. A transaction held
  up by two outside sessions in turn past its time, and one whose last
  statement outlasts it, are answered 503 and leave nothing.

### Ticket text is untrusted

Subjects and message bodies are written by clinic staff, or by anyone who can
type on a clinic computer. The AI operator will read them. The rule:

**Ticket text is data. Nothing treats it as an instruction, a parameter or
an authorisation.**

What that means in this code:

- No function, trigger, policy or API branch reads a subject or a body to
  decide what happens next. They are checked against the text rules (length
  and a fixed list of characters, never words), then stored, measured and
  returned.
- No ticket route creates, approves or changes an action request, a command,
  an autonomy grant or a kill switch. Actions go only through
  `POST /actions` and the policy engine; an approval still needs the
  manager's own token on the approval route, with the action, target and
  parameters sent back. A ticket that says "the manager approves" approves
  nothing.
- A link between a ticket and an action request is a record. It reads the
  action request to check that it exists in the clinic and does not touch it.
- Request bodies reject unknown fields, on the API and on the gateway's
  ticket route, so `action`, `targetId`, `approve` and the like in a ticket
  request are a 400, not silently dropped.
- Responses carry ticket text only in marked fields:
  `"subject": {"untrusted": true, "text": "..."}` on a ticket and
  `"body": {"untrusted": true, "text": "..."}` on every message, whoever
  wrote it. Everything outside those fields (status, category, ids, author
  kind) is set by the platform or validated against a fixed list.
- The assignee is null or a technician or AI operator that holds a live
  token of the clinic's provider, and the opener, author and linker have a
  fixed form (see "Identities"), so free text cannot be placed in a field
  the reader takes for platform data. An id is still chosen by whoever
  issues provider tokens: `technician:approves-wipe` is possible if someone
  issues a token for a principal with that id.

This is the boundary the platform keeps. It does not make a model immune to
what it reads. The AI operator, when built, must pass ticket text to the
model as quoted data, must not let a model's reading of a ticket stand in for
identity verification, and gets no route around the policy engine either
way. A test opens tickets, from a device, a manager, a technician and the AI
operator, whose text tells the reader to isolate and wipe a device, approve
a pending wipe and turn off the kill switch; it then replies, links and
resolves, and checks that action requests, approvals, commands, autonomy,
kill switches, devices, users and tokens are byte-for-byte what they were.

### Privacy

Staff will type patient information into tickets. Ticket text is treated as
clinic data that may contain personal health information:

- It lives only in `tickets.subject` and `ticket_messages.body`, under
  row-level security, in the clinic's regional database.
- It is never written to the audit log. Audit entries hold ids, character
  and byte counts, and the changed fixed values.
- It is never logged. The API does not log request bodies; ticket text is
  never in a URL (there is no text search); the agent and the gateway log
  none of it and the gateway's responses never repeat it. On a ticket route
  a failed request is logged with the database error code only, because a
  Postgres error can quote the row it failed on.
- Sizes are capped at every layer.
- Internal notes are kept from the clinic's manager.

## Not built

- Email intake, the web portal form, and the tray "Get help" UI (only the
  command it will call exists). No device diagnostics are attached.
- Attachments and screenshots.
- SLA timers, breach alerts and reminders. `first_response_at` and
  `resolved_at` are recorded and nothing watches them.
- Knowledge base, canned replies, satisfaction ratings, the service
  catalogue.
- The AI operator itself. Its token can use these routes; nothing reads
  tickets and answers them.
- Notifications of any kind: nobody is told that a ticket or a reply exists.
- Replies from staff at a clinic computer. A device can open a ticket; it
  cannot read or answer one. Only a manager can reply for the clinic.
- Text search, merge, delete, redaction or retention of tickets. A message
  with patient data typed by mistake cannot be removed through the product.
- Unlinking, links to alerts or incidents, and paging through the messages
  of one ticket (the first 500 are returned, with `moreMessages`).
- Encryption of ticket text beyond what the database deployment provides.

## Not verified

- The agent's `ticket` command is tested on Linux only. It compiles for
  Windows; it has not been run there.
- The request-log test covers the paths it exercises. It is not a proof
  that no future error path can carry ticket text.
- The text rules are tested against the shared list, about 170 cases. That
  is a list of examples, not a proof that the three implementations agree
  on every string.
- The stress test runs for twenty seconds on one machine against a local
  Postgres, through the API in process and the gateway's functions called
  as the gateway role, not through the two services over HTTP. It shows that
  the paths it drives do not deadlock at that load; it is not a proof for
  paths it does not drive (the Microsoft 365 routes, the connector, the
  migrations) or for other timings.
- The lock order is checked route by route by holding the audit lock and
  looking at what the waiting request holds. A route added later is not
  covered until it is added to those tests.
- The retry after a deadlock is tested on the API's action, approval and
  link routes and the gateway's check-in and ticket routes, not on every
  route that has it, and only for one deadlock in a row.
- The gateway's limits are tested with a pool of 4 and a lock timeout of 1.5
  seconds. The defaults (pool of at least 8, 5 seconds) have not been run
  against a stuck lock, and nothing has been tried with several clinics
  stuck at once.
- "A 503 has written nothing" rests on two things: the gateway does not
  abandon a sent call, and an error code from Postgres (`55P03`, `57014`,
  `40P01`) means the statement was rolled back. The race test exercises the
  first with a deadline of 1.2 seconds, not the default 15. The statement
  timeout ending a gateway call has no test of its own. A gateway that is
  killed, or a client that disconnects or gives up, while a call runs still
  leaves a committed call without an answer; only the 503 is covered.
- The API's limits and its transaction time are tested with shortened
  timeouts (lock waits of 0.3 to 1.5 seconds, a transaction time of 0.6 and
  1.2 seconds), in process, with pools of 10, 3 and 2. The defaults have not
  been run against a stuck lock. The 30-second outside limit of a
  transaction is argued from the two database timeouts, not measured.
- The per-address limit on enrolment is tested from loopback and through
  `X-Forwarded-For` as a trusted proxy would send it, not behind a real
  proxy. The 50,000-source ceiling is not tested.
- Two checks are doubled and tested as a pair, not singly: the API's filter
  that leaves internal notes out for a manager sits on top of the row-level
  security policy, and the API's status check sits on top of the trigger.
  Removing only the API half does not fail a test; removing the database
  half does.

## Before a pilot

- Decide retention and a redaction procedure for ticket text, and state both
  in the privacy documentation given to clinics.
- Put the gateway's per-device limit behind a per-clinic limit as well: 100
  devices can still open 500 tickets an hour.
- Size the gateway's pool and its per-clinic cap for the number of clinics
  served, make them settable, and try the gateway with several clinics'
  audit locks stuck at once. The same for the API's pools and shares.
- Decide who finishes a kill switch "on" whose second step was left pending
  (`cancelPending`) when the caller does not come back: today nothing does,
  and the switch stays on without an audit entry until the next kill switch
  call for the clinic.
- Check the caller's access to the clinic before a kill switch call takes
  the clinic's turn: today a technician of another provider is answered 404
  only after taking a turn, and about 2,000 such requests a second delayed a
  clinic's own "on" by seconds in review.
- Put the enrolment limit where every gateway instance sees it (the reverse
  proxy or a shared store); in the gateway it is per process.
- Have the prompt-injection suite for the AI operator (design section 5.6)
  use real ticket routes, not only fixtures.
