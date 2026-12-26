# ADR 0010: Account takeover detection

Status: accepted for the skeleton; items under "Known limits", "Not verified"
and "Before a pilot" are open. **Nothing here has run against a real Microsoft
365 tenant.** Every Graph endpoint, field, filter and permission name was
written from memory and is listed under "To verify against Microsoft's
documentation".

Design plan section 5.3: "many small-clinic breaches start with a stolen
Microsoft 365 account rather than malware". This slice reads four things
from each connected clinic's tenant, turns what it finds into alerts about an
account, and answers the serious ones by ending that account's sign-in
sessions through the same decision path as every other action.

Revised after two rounds of two reviews (a security lens and a
detection-quality lens). The first version acted on any single signal; the
response policy below replaces that. The second round narrowed what acts
alone (only a rule that deletes security mail, not one that marks it as
read), stopped one sign-in from counting as two signals, and made one
failing mailbox its own affair.

## Decision

### The response policy

The rule, decided by the product owner's delegate: **signing a healthy member
of staff out by mistake is a real cost, and a single heuristic signal is not
enough to act on.** Only Microsoft's own verdict and a rule that deletes
security mail act alone. Everything else is recorded for a person, and acts
only when a second, different kind of signal for the same account, from a
different event, lies within a day of it.

This is one table. In code it is `account_signal_severity(kind, detail)` in
migration 0010 (the comment above it is this table); `alert_response_action`
maps high and critical to `account.revoke_sessions` and everything else to
nothing.

| | Signal | Kind | Severity | Response |
|---|---|---|---|---|
| **Acts alone** | A successful sign-in Microsoft records as `confirmedCompromised` | `account.risky_signin` | critical | revoke sessions |
| | A successful sign-in Microsoft records as `atRisk` at level `high` | `account.risky_signin` | high | revoke sessions |
| | An enabled inbox rule that **deletes or permanently deletes** mail, one of whose text conditions (listed under "Inbox rules" below) contains one of `SECURITY_PHRASES` as a whole word or phrase (in the names and addresses of its "from" and "sent to" lists: only a phrase of more than one word) | `account.inbox_rule` | high | revoke sessions |
| **Recorded, no action alone** | A sign-in Microsoft records as `atRisk` at level `medium` | `account.risky_signin` | medium | none |
| | Impossible travel (below) | `account.impossible_travel` | medium | none |
| | A sign-in from the country a travel alert was about, after the account's sessions were revoked | `account.impossible_travel` (`after_revocation`) | medium | none |
| | An enabled rule that forwards, forwards as attachment or redirects to a domain that is not one of the tenant's verified domains | `account.inbox_rule` | medium | none |
| | An enabled rule that marks mail matching our phrases as read, or moves it to a folder (known to hide mail or not): what staff do to tidy away one-time codes and reset mail | `account.inbox_rule` | medium | none |
| | An enabled rule that deletes or permanently deletes with **no condition at all** (`all_mail`): every message, the security mail with it | `account.inbox_rule` | medium | none |
| | A rule, or a mailbox's list of rules, too large to read to its end (`oversize`) | `account.inbox_rule` | medium | none |
| | One user's consent of mail or file scopes to an application with no verified publisher | `account.app_consent` | medium | none |
| **Correlation** | Any "recorded" row above **that would be a new alert** (not a repeat of an open one, not a baseline finding, not an `oversize` notice alone), when an alert of a **different kind** exists for the same account with its signal within 24 hours, **and the two are not one event**: not raised from the same sign-in, and not a medium `account.risky_signin` beside an `account.impossible_travel` about the same country within the travel window | the later alert's kind | high | revoke sessions |
| **Recorded, by that exception** | An intruder whose sign-ins Microsoft rates only medium, all from one new country: one medium travel alert and one medium risky sign-in alert (counting the sign-ins), **not signed out** until another kind of signal arrives (an inbox rule, a consent) or Microsoft's verdict becomes high or confirmed compromised | both kinds | medium | none |
| **Never above medium** | Anything found before the baseline of its mailbox or of the tenant's consents (`baseline: true`), whatever it is | | medium at most | none, and never correlated |
| **No alert at all** | A consent to an application registered in the clinic's own tenant, in one of Microsoft's own, or with a verified publisher; a consent of sign-in, profile, calendar or contacts scopes only; a tenant-wide grant | | | |
| | A forward or redirect whose recipients are all inside the tenant's verified domains | | | |
| | An edit of a rule that changes neither where mail goes nor what is hidden (a new name, a changed condition that matches the same phrases and leaves the rule with some condition, a recipient inside the tenant added or removed) | | | |
| | A sign-in at low or no risk, or one Microsoft records as `remediated`, `dismissed` or `confirmedSafe`; a failed sign-in; a rule that is switched off | | | |

There is no score and no model.

**Correlation, exactly** (`account_signal_raise`). A signal that the table
puts at medium, and that would be a new alert, becomes high when another
alert exists that

1. is about the same account and of a different kind;
2. is not a baseline finding and is not an "oversize" notice (those say
   something about our reading, not about the account), and neither is the
   new signal (`account_signal_correlates`);
3. has not been dismissed by a person;
4. has its `signal_at` within 24 hours of the new signal's `signal_at`,
   before or after: sign-ins, rules and consents are read by different
   requests, so the order in which they are stored is not the order in which
   they happened;
5. is not the same event as the new signal. Two things make a pair one
   event:
   - both were raised from the same sign-in. Each sign-in alert keeps the
     id of the sign-in it was raised from (`alerts.signin_id`; for a travel
     alert, the sign-in from the new country, whichever of the pair was
     read first), and a partner with the same id is passed over;
   - one is Microsoft's **medium** verdict (`account.risky_signin`, at
     risk, level medium) and the other a travel alert
     (`account.impossible_travel`) **about the same country, and the two
     sign-ins lie within the travel window** (`account_travel_window_minutes`,
     120) of each other (`account_signals_one_event`). A new country that
     Microsoft also rates medium (which is what we believe it does for a
     VPN or a mobile carrier: an unfamiliar location) is one event that two
     rules noticed, not two signals. One session writes several sign-in
     records and Microsoft may rate any of them, so this is judged by
     country and time, not by which record carries the verdict or which was
     read first. A risky sign-in alert counts every rated sign-in of a day
     on one alert; it is compared by its first sign-in and by its latest.

   This exception is about that pair only. A medium verdict in one country
   and a new country that is a different one still pair, and so do the same
   country more than the travel window apart. A travel alert or a medium
   risky sign-in alert still pairs with an inbox-rule or a consent alert.
   Microsoft's high or confirmed-compromised verdict takes no part in any
   of this: it acts alone.

   **The consequence, decided on purpose.** An intruder whose sign-ins
   Microsoft rates only medium, all from one new country, is recorded (one
   medium travel alert, one medium risky sign-in alert that counts the
   sign-ins) and is **not signed out** until another kind of signal arrives
   (a rule, a consent) or Microsoft's verdict becomes high or confirmed
   compromised. The first revision answered the first such sign-in, and
   signed out every member of staff who switched a VPN on;
6. has not already been used with an alert of the new signal's kind. One
   pair of alerts gives one high alert and so one revocation. The exception
   is a pair whose revocation failed.

The newest such alert is taken. Its kind is written into the new alert's
detail as `correlated_with` and its id into `alerts.correlated_alert_id`
(same clinic, composite foreign key; the API returns `correlatedAlertId`).
The severity is then read from the table, which has one line for
`correlated_with`. **Only the later alert, the one being raised, changes.**
The earlier one stays the medium record it was, so that the response is one
request and the history shows what was known when.

Deduplication of correlation: a repeat of an existing alert is never
correlated, it only counts (`report_count`): a signal becomes high only at
the moment it would be a new alert. Two signals of the same kind
never correlate (ten consents are one kind). A third signal of a third kind
can pair with either earlier alert and give one more high alert; the
responder then joins the revocation under way or, if that one is finished
and the new signal is later, asks again. Only `account_signal_raise` writes
`correlated_with`: a connector that sent it would have it refused with the
rest of an unknown member.

### Signals and how they are judged

The connector reads, for each clinic whose Microsoft 365 link is confirmed
(`connected`, or `error` from a failed sync), **four readings, each on its
own schedule** that the database keeps:

| Reading | What is asked for | Becomes |
|---|---|---|
| `signins` | successful sign-ins from a cursor, oldest first | `account.risky_signin`, `account.impossible_travel` |
| `risk` | the successful sign-ins of the last 48 hours that Microsoft rates `atRisk` or `confirmedCompromised` **now**, newest first | `account.risky_signin` |
| `rules` | the inbox rules of up to 25 mailboxes, round robin, each paged to its end | `account.inbox_rule` |
| `grants` | delegated permission grants, and the application behind each one worth a look | `account.app_consent` |

**Microsoft's verdict.** A verdict is often written after the sign-in. So a
sign-in is not judged once: `account_signins_seen` remembers each sign-in id
with the rank of the risk it was judged at (none, medium, high, critical),
and a sign-in read again with a **worse** verdict is judged again. It is
read again in two ways: the cursor reading overlaps the last two hours, and
the `risk` reading asks every poll for everything Microsoft currently rates
risky in the last 48 hours. Ids are kept for 50 hours behind the cursor, so
neither reading can report a sign-in twice at the same rank.

**Impossible travel**, simple version. Country comes from the IP address.

- *Established history is required.* An account has established history at a
  moment when some country that is not suspect (see below) was first seen
  for it at least `account_travel_history_days` (7) earlier. Until then its
  countries are learned and nothing is raised: the first VPN or mobile
  sign-in of a newly monitored account is not a signal.
- With history: a sign-in from a country that is new for the account (never
  seen, or not for 30 days) while a sign-in of the same account from a
  different country lies within `account_travel_window_minutes` (120) of it,
  before or after.
- *One alert per novelty.* When it is raised, both countries of the pair are
  marked (`flagged_at`), so the same novelty is not raised again when the
  other sign-in is read, in whichever order they arrive. The alert's key is
  `travel:<country>`.
- *The alerted country is not trusted history.* The country an alert is
  about is marked suspect (`suspect_at`). A suspect country does not
  establish history, and it is not "a country in use": **a successful
  sign-in from it after the account's sessions were revoked (by detection or
  by a person) is a new signal**, a new alert with `after_revocation`, by
  the same rule as everything else after a revocation. It is medium: the
  first response already signed that person out once, and a healthy member
  of staff who really is abroad should not be signed out at every sign-in.
  Together with an inbox-rule or a consent alert in 24 hours it acts; with
  a medium verdict of Microsoft's it acts only when that verdict is about
  another country or more than the travel window away (correlation, item
  5), which still happens to staff who really are abroad: see "Known
  limits". A
  country stops being suspect when a person dismisses the alert (their
  judgement that the travel was real), or after 30 days without a sign-in
  from it. Closing the alert does not clear it.

**Inbox rules** (`classifyInboxRule` in `packages/m365/src/detections.ts`).

- `SECURITY_PHRASES` is a tight list (29 entries: "phishing", "security
  alert", "password reset", "verification code", "mfa", ...). A phrase
  matches when its words appear in a condition **as whole words, in order
  and next to each other**, ignoring case and punctuation. Never as a
  substring: "Coronavirus update", "antivirus renewal", "Social Security
  statement" and a `senderContains` word `helpdesk@...` match nothing.
  Single everyday
  words ("virus", "security", "password", "helpdesk", "fraud") are not on
  the list, because a rule that deletes on a match acts alone.
- The conditions read for phrases are the rule's **text conditions**:
  `subjectContains`, `bodyContains`, `bodyOrSubjectContains`,
  `senderContains`, `headerContains`, `recipientContains`, and the names
  and addresses of `fromAddresses` and `sentToAddresses` (an address
  `security-alert@...` reads as the words "security alert"). **In those
  two lists of people only the phrases of more than one word are matched.**
  A single word of the list ("mfa", "2fa", "scam", "hacker", "phishing",
  ...) is part of many ordinary senders' names and domains, and "from this
  sender: delete" is how staff silence a newsletter or a vendor: a rule
  that deletes mail from `newsletter@mfa.org`, or from a sender named
  "Acme 2FA app offers", is no signal at all. A phrase of several words in
  a name or an address (`security-alert@...`, `password.reset@...`) is
  still matched, and a rule that deletes on it acts alone. Other
  conditions (importance, size, has attachments, categories, ...) are not
  read for phrases; they only count as "the rule has a condition".
- **Only delete and permanent delete act alone** on a matching phrase. Mark
  as read and a move to a folder on a matching phrase are medium: "move to
  a folder and mark as read" is what staff do with verification codes and
  reset mail, and signing them out for it was a false alarm of the first
  revision. `move_hidden` (a move to a folder known to hide mail) is medium
  as well; the connector cannot tell such a folder from another today and
  reports every move as `move` (see "Known limits").
- A rule that deletes or permanently deletes with **no condition at all**
  is reported at medium with `all_mail`: it hides the security mail with
  everything else. It is not high, because it names no security phrase and
  is as likely a mistake as an attack.
- A forward is judged by the domains it sends to that are outside the
  tenant's verified domains. Every recipient is looked at, up to 1000 per
  list (`RULE_LIST_MAX`); so is every condition word. A rule with more than
  that is reported at medium as `oversize` ("rule too large to read fully")
  rather than judged on its first part. It **keeps the actions it is known
  to have** (its deleting, marking and moving when the conditions were cut;
  its forwards when the recipients were), so that it is on record with
  them and takes part in correlation. A phrase found in the part that was
  read is judged as usual.
- The fingerprint that makes a rule "new" is SHA-256 over the rule's id,
  every action reported for it (forward, forward as attachment and
  redirect each count, so a forward changed to a redirect is a new rule),
  the outside domains, **a hash of the sorted outside recipient
  addresses**, the matched phrases, the oversize marks, and **whether the
  rule has any condition at all**. So a new alert is raised when a
  recipient is added or swapped at a domain already forwarded to (a
  different person at `gmail.com` is somewhere else for the mail to go),
  and when a rule's conditions are all removed so that it covers all mail.
  A rename, a changed condition that matches the same phrases, or a
  recipient inside the tenant is the same rule and is not reported again.
  Only the hash is kept, inside the fingerprint: no address is stored.

**Consents** (`classifyConsent`). One user's (`consentType` `Principal`)
grant of a mail or file scope to an application that has no verified
publisher, is not registered in one of Microsoft's own tenants, **and is not
registered in the clinic's own tenant** (`appOwnerOrganizationId` equal to
the tenant id: a clinic's or its IT provider's own application normally has
no verified publisher).

What does not act, each with a test (`packages/m365/test/detections.test.ts`,
`packages/db/test/account-alerts.test.ts`, `services/connector/test/detect.test.ts`
"the ordinary life of a clinic does NOT act"): a member of staff travelling
(a new country hours after the last sign-in at home, then more from there);
a VPN switched on and off within the hour, of whose sign-ins from the exit
country Microsoft rates one medium, the first record of the session or a
later one, at once or afterwards, and a second exit country the same day
that Microsoft rates medium as well (one medium travel alert for each
country and one medium risky sign-in alert, nothing requested); a new
starter's first sign-ins
from two countries; a sign-in Microsoft cleared; a rule that files
newsletters, "Coronavirus update" or the helpdesk's mail into a folder; a
rule that deletes a museum's newsletter from `newsletter@mfa.org`, or mail
from a vendor named "Acme 2FA app offers"; a
rule that files verification-code mail and marks it as read (one medium
alert, nothing requested); a rule that deletes by an ordinary word; a
forward to a colleague; a forward of invoices to a partner clinic (one
medium alert, nothing requested, nothing more when the rule is renamed or
gains a colleague, and one more medium alert when it gains a second person
at the partner); the clinic's own application; a common application with a
verified publisher.

### Where each thing is decided

The connector's database role is function-only and is the least trusted part
that writes. So it hands over facts and the database judges:

- the connector sends sign-ins as they are, and for rules and consents the
  facts of the ones `detections.ts` found worth reporting (actions from a
  closed list, outside domains, which of our phrases matched, whether a
  deleting rule has no condition at all, scope names);
- `connector_account_signals` validates every value against a closed list or
  pattern, cleans the free-text values, applies the travel rule against the
  history it keeps, **derives the severity itself from the policy table**,
  correlates, deduplicates, caps and inserts. A connector that sent
  "critical" or `correlated_with` would be ignored.

### Model (migration 0010; 0001 to 0009 untouched)

- `alerts.device_id` becomes nullable; new `account_id` (same clinic, by
  composite foreign key to `identity_accounts`), `signal_at` (when the thing
  the alert is about happened, by Microsoft's clock for a sign-in and by ours
  for a rule or consent first seen), `escalation`, `correlated_alert_id`
  and `signin_id` (Microsoft's id of the sign-in a sign-in alert was raised
  from; set at insert, never changed, not returned by the API).
- Check `alerts_subject`: exactly one of device and account; an account
  exactly when the kind is `account.*` and `alert_account_kind_known` lists
  it; `signal_at` exactly on account alerts; `escalation` only on an account
  alert whose response is `not_requested`.
- No 0009 rule is weakened. `alert_kind_known` is unchanged, so the gateway
  still cannot report an account kind (`gateway_report_alert` refuses it, and
  it has no account to give anyway). The application role still cannot insert
  an alert. `alert_detail_ok` and `alerts_before_update` are replaced with
  the 0009 body plus account branches; the guard against drift is that the
  whole 0009 test file still passes unchanged apart from inventory lists
  (see "Changes to existing tests").
- `action_requests_detection_scope`: detection is (`device.isolate`, any
  requester id but `account`) or (`account.revoke_sessions`, requester id
  `account`). `detection:account` cannot be the requester of anything else,
  in the policy engine (`detectionMay`) and in the table.
- New tables: `account_signal_cursors` (one row per link: the four
  readings' states, failures, next times and errors; the sign-in cursor and
  the last unread gap), `account_signins_seen`, `account_signal_state` (per
  account: rules last looked at, baselined, last cut short),
  `account_signin_countries`, `account_seen_objects`,
  `account_signals_pending`.
- Row-level security: account alerts are rows of `alerts` and fall under its
  existing policy. The new tables have row-level security with the same
  tenant policy; the application role may `select` the cursor table only, and
  the connector role has no grant on any of them.

Detail per kind (flat object of strings, every member optional, validated by
`alert_detail_ok`, at most 4096 bytes):

| Kind | Members |
|---|---|
| `account.risky_signin` | `country` (two capitals), `city`, `ip`, `app`, `risk_level`, `risk_state` (closed lists), `at` |
| `account.impossible_travel` | the same without the risk members, plus `other_country`, `other_at`, `after_revocation` |
| `account.inbox_rule` | `rule_name`, `actions` (closed list), `forward_domains` (domains, never an address), `matched_words` (our phrases, never the rule's conditions), `oversize` (`recipients`, `conditions`, `rules`), `all_mail` (`true`: it deletes and has no condition at all), `baseline` |
| `account.app_consent` | `app_name`, `app_id`, `scopes` (at most 64 names and 2048 bytes; the connector cuts a longer list to fit, mail and file scopes first), `consent_type`, `baseline` |
| all four | `correlated_with` (an account kind; written by the database only) |

### Hostile or broken text never stops detection

`city`, `app`, `rule_name` and `app_name` are written by the tenant or by
whoever took the account over. The first version let one rule name ending in
half an emoji (a lone UTF-16 surrogate, which Postgres refuses inside JSON)
fail the whole batch, at every poll, for as long as the rule existed. Now,
in four layers, each of which is enough for that case:

1. **The Graph client** (`cleanText` in `packages/m365/src/graph.ts`) cuts
   every name on a whole character and replaces a lone surrogate or a NUL
   with `?` as it reads the response.
2. **The store** (`batchJson` in `services/connector/src/store.ts`) makes
   every string of the batch well formed again (`storable`) before it is
   sent, whichever member it is in (a risk level or state that is broken
   text included).
3. If Postgres still refuses the document for its data (SQLSTATE class 22),
   the store sends it once more **without the free-text members**
   (`withoutFreeText`): the alert is raised with its facts and no name.
4. **In the database, one signal cannot fail the batch.** Each sign-in, rule
   and consent is judged in its own sub-transaction. One that raises an
   error is counted (`failed`), written to the audit log
   (`account_signals.rejected`, with the SQLSTATE and no value) and left for
   the next reading; the others are stored and the cursor and schedules
   move on. A time that is not a time (`account_time`) drops that row only.
   `alert_text_clean` replaces control, direction and invisible characters
   by `?` and cuts to size, so the text passes `alert_text_ok`. A member
   that still does not fit its rule is left out. For a name that leaves
   the alert without its name. For a member the policy table reads
   (`actions`, `forward_domains`, `matched_words`, `scopes`, `app_id`, the
   risk members) it can leave nothing to judge, and then **no alert is
   raised** (outcome `none`, see "Polling and bounds"). The connector sends
   these from closed lists and cuts the scope list to fit, so that this
   does not happen for anything it reads today.

### Deduplication: one incident, one alert

- Sign-ins: each sign-in id is judged once per risk rank
  (`account_signins_seen`, kept 50 hours behind the cursor), so the overlap
  between readings and the `risk` reading do not count twice. Risky
  sign-ins use the dedup key `signin`: a burst for one account within 24
  hours is one alert, with `report_count`, the worst severity seen and
  `last_detail`. Travel uses `travel:<country>`.
- Rules and consents: reported once per fingerprint (see above for what a
  rule's fingerprint covers; a consent's is the grant's id and its scopes).
  `account_seen_objects` holds fingerprints only, no names. Each is reported
  once, whatever happens to its alert afterwards: a dismissed alert does not
  come back at the next poll.
- **A signal after a revocation is a new alert.** A signal is a repeat of
  the open alert with its key unless (a) the account's sessions were revoked
  with success after that alert's signal and before this one, (b) that alert
  is contained and this signal is from after its result, or (c) the retry
  rule below applies.
- **After a response that did not run** (decided, reviewer finding): a
  revocation that **failed** is tried again **once**: the next signal with
  that key after the failure is a new alert and a new request, unless
  another alert with that key already failed in the last 24 hours. A
  response that was **paused by the blast radius** (`pause_and_escalate`:
  the sixth account of a clinic in an hour) was held back by a rate limit,
  not by a decision about that account: the first signal with that key
  from **after the limit's window has passed** (one hour from the pause) is
  a new alert, decided afresh, **once** (not if another alert with that
  key was already paused in the last 24 hours). Within the hour, signals
  are counted on the open alert. A response that was **denied by the kill
  switch, recorded only (shadow mode), refused, simulated or cancelled is
  not tried again**: somebody or some rule decided that it should not run,
  and asking again at every poll would undo that decision. Later signals
  are counted on the open alert, which stays open and which a person has
  to end. The consequence is a known limit, listed below.

**Departure from the proposed design.** The proposal ignored a signal when a
resolved alert with the same key existed in the last 30 days. For sign-ins
that would hide a second compromise of the same account for a month, so it is
not done; rules and consents get the same effect from being reported once.

### Baseline

Detection must not open by signing a clinic's staff out over rules they have
had for years. Until an account's rules have been **read to the end once**,
and until the tenant's consents have been read once to the end, what is
found is marked `baseline`, never goes above medium and is never correlated,
so it is shown and leads to nothing.

A mailbox whose list of rules was cut short after some of it was read (the
page limit; its own share of the reading's time; an error part of the way;
or more reportable rules than are handed over, 50) is **not** baselined and
not recorded as read: what was read is judged, and the mailbox is recorded
as partial (`rules_partial_at`), reported once at medium as `oversize:
rules`, counted in `inboxRulesPartialMailboxes`, and read again from the
start at its next turn. A mailbox of which **nothing** could be read (an
error, a refusal, no answer within its share) is not baselined and not
partial: it took its turn and no more. A mailbox whose reading was cut
only because the whole reading's time ended keeps its place in the queue
and is not recorded at all.

Sign-ins have no baseline of alerts, only the travel rule's learning period.
The cursor starts at the moment the link is first polled (`signins_start`),
and **no reading ever asks for anything before that moment**, overlap
included: history is not replayed.

**Departure.** The proposal had one `baselined_at` per tenant. Rules are read
a few mailboxes at a time, so the baseline is per account for rules
(`account_signal_state`) and per tenant for consents.

### Response

Only a high or critical alert is answered (the policy table). A medium alert
is left `open` with no response recorded and no request.

`createAlertResponder` (services/api/src/alerts.ts) keeps its shared head:
decision lock, audit lock, clinic `FOR SHARE`, alert `FOR UPDATE`. It then
dispatches on the alert's subject. The device path is the 0009 code, unmoved.
For an account alert (`respondAccount`):

1. Read the account. If it is gone, is an administrator, or is not linked to
   a clinic user: record `not_requested`, leave the alert `open`, no request.
   `escalation` says which (`account_removed`, `administrator_account`,
   `no_linked_user`).
2. If a revocation that detection requested for an earlier alert of the same
   account is queued and not started, join it (`joined`, `responding`). If
   one finished with `succeeded` and was started at least two minutes after
   this alert's signal, join it as `contained`.
3. Otherwise `requestAction(DETECTION_ACCOUNT, account.revoke_sessions,
   <the user the account is linked to>, {}, {alert_id})`: the function
   `POST /actions` uses. Policy engine, autonomy grant (shadow mode without
   one), kill switch, account blast radius of 5 per clinic per hour. The
   outcome is recorded as it is for a device alert: `execute` makes the alert
   `responding`; `shadow`, `deny` and `pause_and_escalate` leave it `open`
   with the reason.

The command's result moves the alert (`command_account_alert_response`
trigger): `succeeded` contains it; `failed`, `refused`, `simulated` (a
connector in observe mode) and `cancelled` put it back to `open` with the
result. 0007's late result (interrupted, then succeeded) is handled.

**Never a lock.** No rule maps to `account.lock`; `detection:account` may
request only `account.revoke_sessions` (policy engine and table check).

**Never an administrator, in three places**, because an alert, true or
forged, must not be a way to cut a clinic off from the people who can repair
its tenant:

1. the responder does not request (step 1);
2. `alerts_before_update` refuses to tie an account alert to a request when
   the account is an administrator, removed, unlinked, or not the request's
   target (CY022), and sets `escalation` itself from the account's row: the
   application role cannot write that column;
3. `connector_command_started` refuses a detection-requested command at the
   start, before any call to Microsoft, when the account is an administrator
   now. This closes the gap between a request and its execution.

Every poll reads the tenant's privileged role members first and marks them
before anything is judged (the flag is only raised there; the directory sync,
every 900 seconds by default, lowers it). **A poll that cannot read the
administrators stores nothing**, and is the one failure that backs the whole
clinic off.

**At most one response per alert**: the responder's guard under the alert's
row lock, and CY021 in the trigger. **Joining**: a revocation is a moment,
not a state, so the proposal's `signal_at <= result_at` is tightened to
`signal_at <= started_at - 2 minutes` (`account_revocation_covers`): the two
times come from different clocks, and a sign-in that happened while the
revocation ran is not known to be covered.

**Departure.** One `alert.response` audit event carries `escalation`; there
is no separate `alert.escalated` event.

### The kill switch

Decided in the policy engine as for every automatic action. Migration 0010
also restates `connector_claim_commands` and `connector_command_started` so
that the switch withholds and cancels account commands that **detection**
requested (0007 named only the AI operator), with unchanged signatures. The
API's existing sweep on switching on already cancels queued detection
commands of any kind; the alert then shows `cancelled` and stays open.

### Polling and bounds

`services/connector/src/detect.ts`, a third loop in `main.ts`. It only reads,
so it runs in observe mode too.

**Each reading succeeds, fails and backs off on its own.** `signins`, `risk`,
`rules` and `grants` each have a state, a count of failures in a row, a next
time and a last error in `account_signal_cursors`, and each has its own
share of the poll's time, counted from the moment it starts. An error in
one is stored with what the others read; only that reading waits longer
(`account_signal_wait`). The clinic is due again at the earliest of the four.
Three things make a whole poll store nothing: no token, the administrators
being unreadable, and a batch the database cannot store. A `Retry-After`
from Microsoft on a request about the whole tenant (sign-ins, risky
sign-ins, the domain list, consents, an application) is the one thing that
stops the readings not yet made in a poll; what was read before it is
stored. A `Retry-After` on one mailbox's rules is that mailbox's own and
stops nothing else (see "Throttling").

| Bound | Value | Where |
|---|---|---|
| Clinics claimed per pass / read at once | 8 / 4 | `DETECT_LIMITS` |
| Time for one clinic's poll | 30 s: administrators 5 s, sign-ins 6 s, risk 3 s, rules 9 s (one mailbox 3 s of them at most), consents 7 s | `DETECT_LIMITS.*Ms` |
| Sign-in pages / rows per poll | 5 / 500 | client and database |
| Risky sign-in pages / rows per poll | 2 / 200, newest first | |
| Sign-in overlap / furthest back / risk window | 2 h / 7 days / 48 h | `connector_account_polls_due` |
| Mailboxes per poll, pages each | 25, 10 pages | round robin by `rules_checked_at` |
| Reported rules per mailbox / per poll | 50 (the ones that can act alone first) / 200 | |
| Recipients, and condition words, read per rule | 1000 each (`RULE_LIST_MAX`), then `oversize` | Graph client |
| Mailboxes refused (403) in a row before the poll stops asking | 3, with none read | |
| A mailbox throttled with `Retry-After` on its rules is not asked again for | the time asked, 1 h at most | `rules_checked_at` set ahead |
| Consent pages / application look-ups per poll | 10 / 20 (verdicts cached for a day) | |
| Batch handed to the database | 500 sign-ins, 200 risky, 200 rules, 200 consents, 2 MB | CY011 otherwise |
| New **high or critical** account alerts per clinic / per account per hour | 20 / 5 (`account_urgent_alerts_per_*_per_hour`) | `account_signal_raise` |
| Other new account alerts per clinic / per account per hour | 20 / 5 (`account_alerts_per_*_per_hour`) | the same |
| Sign-in signals waiting for allowance | 500 per clinic, 7 days | `account_signals_pending` |
| Countries remembered per account | 64 | |
| Fingerprints remembered per account | 2000, forgotten after 90 days unseen | |
| Poll interval per clinic | 300 s (`account_poll_interval_seconds`) | |
| Wait after a reading | ok: one interval (30 s at most while the sign-in cursor is catching up); unavailable: three intervals; error: the interval doubled per failure in a row; each 1 h at most, and never less than a tenant-wide `Retry-After` (a day at most) | `account_signal_wait` |

- **The sign-in cursor.** Sign-ins are asked for oldest first from
  `signins_after`, the time of the newest one read. Once at the end, each
  reading starts **two hours before** the cursor, because Microsoft writes
  sign-ins to the log late and out of order; what was judged is remembered
  by id, so nothing is judged twice. A reading cut short at its page limit
  is a prefix: the cursor moves to its last row, `signInsCaughtUp` is
  false, the next reading starts exactly there (no overlap while catching
  up) and is due within 30 seconds. A page full of sign-ins in a single
  second cannot hold the cursor: it steps over that second.
- **After an outage** the cursor has not moved, so the whole stretch is
  read, 5 pages a poll, at most **7 days back**. If the cursor is further
  behind than that, the reading starts 7 days ago and the stretch between
  is **recorded, not skipped silently**: on the cursor (`signins_gap_from`,
  `signins_gap_to`, `signins_gap_at`; `signInsGap` in the API), in an audit
  entry `account_signals.gap` with the two times, and in the connector's
  log line (`gap: true`).
- **Inbox rules are paged to the end** of each mailbox, up to 10 pages. See
  "Baseline" for a mailbox that is not read to its end. When a mailbox has
  more reportable rules than the 50 handed over, the ones that can act
  alone (a delete on a security phrase) are handed over first, so that the
  cut never falls on the one rule that leads to a response.
- **A mailbox that fails is that mailbox's own affair.** One mailbox has at
  most 3 of the reading's 9 seconds (`ruleMailboxMs`). A mailbox that
  answers 429 or 503, with or without a wait asked for, another HTTP error,
  a network error, nothing at all within its share, or a list too slow to
  finish within it, goes to the **back of the queue**, behind the mailboxes
  read in the same poll (the connector lists the mailboxes that failed or
  were cut short last, and the database stamps `rules_checked_at` in that
  order); what was read of it is judged, and the next mailbox is read. A
  mailbox that answers **403** is skipped and the next is read; it takes
  its turn like a mailbox that was read and keeps its place among the
  mailboxes of that poll, it is not put behind them. The reading stops
  before every due mailbox was asked for three reasons: its time runs out;
  the poll's hand-over of 200 reportable rules has no room left for the
  next mailbox (that mailbox keeps its place and is first next time); and
  the first three mailboxes asked all refuse (403) with none read. **A
  poll in which any mailbox was read is not a failure** and does not back
  off, whatever happened to the others. When no mailbox was read, rules are
  an `error` if any mailbox failed or the time ran out, and `unavailable`
  if every mailbox that was asked refused: the first three of a larger
  tenant, but also **both mailboxes of a clinic of two, or the only
  mailbox that was due**, which then waits three intervals (900 s) like a
  tenant without the permission.
- **Throttling.** The Graph client already waits out 429/503 with
  `Retry-After` within its retry limit and the deadline. When that is not
  enough:
  - on a request about the **whole tenant** (sign-ins, risky sign-ins, the
    domain list, consents, an application look-up), the reading that was
    throttled is an error (a reading of sign-ins or of risky sign-ins that
    had already got rows keeps them and stays `ok`); the poll
    stores what was read, the readings not yet made in that poll are
    skipped, and none of the four readings of that tenant is made again
    before the time Microsoft asked for (a day at most);
  - on **one mailbox's `messageRules`**, the wait is taken to be that
    mailbox's own. The mailbox goes to the back of the queue and is **not
    asked again before the time Microsoft named, an hour at most**
    (`rules_checked_at` is set that far ahead and
    `connector_account_polls_due` passes over it until then). The next
    mailbox is read, consents are read in the same poll, and no schedule
    waits: sign-ins, risky sign-ins, rules and consents come round at
    their ordinary interval. The rules reading is not an error for it when
    any other mailbox was read; when none was (a clinic whose only due
    mailbox is throttled) it is an `error` and backs off like any other.
- **One clinic does not delay the others.** Clinics are claimed with
  `FOR UPDATE SKIP LOCKED` and a two-minute claim, read side by side, each
  under its own deadline, and each stored in its own transaction. A tenant
  that never answers costs one of four places for one deadline.
- **The cap never drops a signal silently.** High and critical alerts have
  their own hourly allowance, as device alerts do in 0009, so a backlog of
  old rules and consents (medium) cannot use up the room of the alert that
  leads to an action. A rule or consent refused by its allowance is not
  marked reported and is found again at the next reading of that mailbox or
  tenant. Every other outcome marks it reported, and it is not tried again:
  `new`, `repeat`, `rejected` (counted in `account_signals.rejected`) and
  `none` (the facts are no signal by the policy table; **this one leaves no
  audit entry**). The connector reports only what the table has a line
  for, so `none` is not expected for anything it sends today; it is what
  became of a consent with a scope list too long to store before the
  connector cut that list to fit. A sign-in signal cannot be found again, so it waits, already
  validated, in `account_signals_pending` and is raised at the next poll
  with room, before anything new. Only when that queue is full (500) or a
  signal has waited 7 days is it dropped, with an audit entry
  `account_alerts.dropped`. One `account_alerts.capped` entry per poll
  carries the counts.

**Departures.** A per-account cap was added so one noisy mailbox cannot use
up the clinic's allowance. The round robin is ordered by `rules_checked_at`
instead of a stored "after this account" marker, which survives accounts
being added and removed. A `rules_checked_at` in the future is a
mailbox Microsoft throttled with a wait of its own: it is passed over until
then. Links in status `error` are polled as well as
`connected`: a failed directory sync is no reason to stop watching sign-ins.

### Privacy

- **Mail content is never read.** The only mail-related request is
  `GET /users/{id}/mailFolders/inbox/messageRules`: rule names, conditions
  and actions. No message, attachment, folder listing or file is requested,
  and a test asserts that over every call a full poll makes.
- A rule's conditions are used to find which of *our* phrases they contain and
  are then dropped; a forward's addresses are reduced to their domains. The
  alert holds neither.
- Signal detail is kept out of logs and the audit log, as for tickets and
  decoy alerts. The connector logs a clinic id, counts, states and a status
  code. `alert.reported` (actor `connector`) carries ids, kind, severity and
  the detail's size. Tests check both against marker strings.
- The API returns `detail`, `lastDetail`, `dedupKey` and the account's
  directory names as `{ untrusted: true, ... }`. No branch in the API or the
  responder reads them.

### API

- `GET /v1/clinics/:clinicId/alerts` and `/alerts/:id`: `deviceId` and
  `deviceIsolated` are null for an account alert; new `accountId`, `account`
  (`{untrusted, fields: {userPrincipalName, displayName}}`), `isAdmin`,
  `signalAt`, `escalation`, `correlatedAlertId`; new filter `accountId`.
- `GET /v1/clinics/:clinicId/account-detection`: whether the clinic is
  monitored; `signals`, the state of each of the four readings (`signIns`,
  `signInRisk`, `inboxRules`, `appConsents`: `pending`, `ok`, `unavailable`,
  `error`); `readings`, each one's failures in a row, next time and last
  error (our own words and a status code); `monitoredSince`,
  `signInsReadTo`, `signInsCaughtUp`, `signInsGap` (the last stretch of
  sign-ins never read, or null), `inboxRulesPartialMailboxes`,
  `appConsentsBaselinedAt`; last and next poll; `failures` and `lastError`
  of polls that could store nothing. Nothing that was read.
  `unavailable` means Microsoft refused every request of that kind made in
  the last reading: a missing licence or permission. One mailbox that
  refuses does not make inbox rules `unavailable` as long as another
  mailbox was read or failed in the same reading; in a clinic where every
  mailbox asked refuses (a single mailbox due, or both of two), inbox
  rules show `unavailable` until one answers.
- Dismiss and close are the 0009 routes, unchanged. Dismissing a travel
  alert also clears the suspicion on its country.

### Lock order

Unchanged (ADR 0008): decision lock, audit lock, then rows, then the audit
entry. The responder's account path is the same transaction head as the
device path; a test holds the audit lock and checks that the waiting turn
holds the decision lock and no row. `connector_account_signals` and
`connector_account_poll_failed` take the clinic's audit lock before the
integration row, the cursor row and everything else, as
`connector_store_sync` does; `connector_account_polls_due` writes no audit
entry and takes cursor rows with `SKIP LOCKED`.

### Audit events

New: `alert.reported` with actor `connector` (account alerts; ids, kind,
severity, the detail's size, and the correlated alert's id when there is
one), `account_alerts.capped`, `account_alerts.dropped`,
`account_signals.gap`, `account_signals.rejected`,
`account_signals.poll_failed` (first failure in a row only, of a whole poll
or of one reading, which it names). Existing events gain `account_id` in
place of `device_id` for account alerts: `alert.response` (also
`escalation`), `alert.response_result`, `alert.dismissed`, `alert.closed`.

## Departures from the proposed design, in one list

1. Severity is derived in SQL from facts, not chosen in TypeScript.
2. No `folder` member and no `HIDING_FOLDERS`: `moveToFolder` is a folder id,
   and turning it into a name needs another request and, we believe, a mail
   permission. The rule that acts alone is "delete or permanently delete,
   on a security phrase"; the action `move_hidden` exists in the closed
   list and in the policy table (at medium, with mark as read and move) for
   the day folder ids can be resolved, and the connector never reports it
   today. Whether a move to Deleted Items or Junk should then act alone is
   to be decided at that point.
3. No "resolved within 30 days is ignored" (see Deduplication).
4. Joining needs `signal_at <= started_at - 2 min`, not `<= result_at`.
5. Per-account baseline for rules; per-account hourly cap; a separate
   allowance for high and critical alerts.
6. `rules_after_account` replaced by ordering on `rules_checked_at`.
7. `account_signin_countries` gains `first_seen_at`, `novel_at`,
   `flagged_at` and `suspect_at` so that travel is seen whichever sign-in is
   read first, once, only with established history, and so that an alerted
   country is not trusted; `account_signins_seen` (with the risk rank
   judged at) and `account_signals_pending` added. `novel_signin` on the
   country, `signin_id` on the alert and on a waiting signal: which sign-in
   a sign-in alert comes from, so that one sign-in is never two signals;
   and `account_signals_one_event`, so that a medium verdict and a travel
   alert about the same country within the travel window are not two
   signals either, whichever record of the session carries the verdict.
8. The kill switch and the administrator rule are also enforced in the
   connector's command functions.
9. `escalation` is set by the trigger, not the caller; one audit event.
10. Batch limit 2 MB rather than 256 KB (500 sign-ins with 256-byte names do
    not fit in 256 KB).
11. Service principals are judged also by owner tenant (Microsoft's own).
12. `GraphClient` paged reads return `{rows, complete, error?}` so a failure
    part of the way keeps what was read.
13. The response policy: the proposal (and the first version) put travel, any
    outside forward and any unverified consent at high. They are medium and
    act only in correlation.
14. Four readings with their own schedules instead of one poll with one
    backoff; a second reading of sign-ins by risk. Within the reading of
    inbox rules, each mailbox has its own share of the time and its own
    failure.
15. `scripts/smoke.sh` is unchanged, as proposed: no clinic is linked there
    and the Graph origin is fixed, so there is nothing reliable to add. The
    connector pass it already runs now includes the detection loop, which
    finds no clinic and makes no request.

## Changes to existing tests

Inventory assertions list every object of a kind and had to learn the new
ones; nothing else in an existing test changed:
`packages/db/test/alerts.test.ts` (functions the application role may call:
`alert_account_kind_known` added), `packages/db/test/m365.test.ts` (the
connector role's functions: three added), `packages/db/test/retest.test.ts`
(the last migrations applied: 0010 added).
`packages/policy-engine/test/evaluate.test.ts` gained cases for
`detection:account`.

## Known limits

- **A single heuristic signal does not act.** By the policy, an intruder who
  does only one thing that is heuristic (signs in from another country, or
  adds one forward, or consents to one application) gets a medium alert and
  keeps the session until a person looks or a second kind of signal
  arrives. This is the price of not signing healthy staff out; it makes
  notifying a person about medium alerts (not built) more important.
- **An intruder rated only medium, from one new country, is not signed
  out.** A medium verdict of Microsoft's and a travel alert about the same
  country within the travel window are one event and never make each other
  high, and further rated sign-ins from there are repeats that only count.
  So an intruder abroad whose every sign-in Microsoft rates medium leaves
  one medium travel alert and one medium risky sign-in alert with a rising
  count, and keeps the session until another kind of signal arrives (an
  inbox rule, a consent), Microsoft's verdict becomes high or confirmed
  compromised, or a person looks. This is the price of not signing out
  staff on a VPN; notifications for medium alerts are not built.
- **Correlation can still sign a healthy person out**: a member of staff on a
  VPN who adds a forward to a partner clinic within the same 24 hours is
  two different kinds, and acts. Once per pair. So do a medium verdict and
  a travel alert that are **not** about the same country within the travel
  window: a sign-in Microsoft rates medium at home and, within 24 hours, a
  first sign-in from a new country beside another one, act; and a VPN whose
  first exit country was rated medium, followed the same day by a second
  exit country that is **not** rated, acts (the medium verdict is about
  the first country, the new travel alert about the second).
- **A sign-in from the alerted country after a revocation is medium, not a
  second revocation**, unless another kind of signal that is not the same
  event (correlation, item 5) is within 24 hours or Microsoft rates the
  sign-in high. Revoking does not
  change the password, so an intruder with the password signs in again;
  what the platform then does is tell a person, in a new alert.
  `account.reset_password` is not built (ADR 0007).
- **A member of staff who really is abroad can be signed out more than
  once.** When Microsoft rates the sign-ins from the alerted country
  medium, and the sessions have been revoked, the next sign-in from there
  gives a new risky alert and a new travel alert. The two do not pair with
  each other, nor with an alert of the other kind about that country
  within the travel window (one event), but each can pair with an unused
  alert of the other kind from a sign-in **more than the travel window
  earlier** in the last 24 hours. In a probe (travel alert, a revocation,
  then a sign-in from that country rated medium): 60 minutes after the
  travel alert's sign-in, two medium alerts and nothing requested; 190
  minutes after it, the risky sign-in alert was high and asked for a
  second revocation. A person dismissing the travel alert makes the
  country trusted and ends it; nothing else does. Before any revocation
  the same sign-ins are only counted on the open alerts.
- **Continued use of a suspect country before any revocation is not
  counted.** Further sign-ins from the alerted country while its travel
  alert is open and nothing was revoked raise nothing and do not increase
  that alert's count (the open alert already says it).
- **The travel rule sees only an overlap at the first use of a country.** A
  first sign-in from a new country with no sign-in from another country
  within the two-hour window, before or after, raises nothing, and the
  country is then known for 30 days, and after 7 days counts as history:
  an intruder who signs in from abroad while the owner is asleep is not
  seen by this rule, also when both countries are later in use side by
  side.
- **After a response that did not run for a decided reason** (kill switch,
  shadow mode, refused, simulated in observe mode, cancelled), later
  signals with the same key in the next 24 hours are counted on the open
  alert and no new request is made. This is deliberate (see
  Deduplication); the alert stays open with the reason, and nothing notifies
  anyone. A failed revocation is retried once. A response **paused by the
  hourly limit on accounts** is decided again once, and only when a signal
  with that key arrives after the hour has passed: an account that gives
  no further signal stays open with `pause_and_escalate` for a person, and
  a second pause within 24 hours is not followed by a third try.
- **Only a rule that deletes security mail acts alone.** A rule that marks
  it as read, or moves it out of the inbox, hides it nearly as well and is
  medium: an intruder who uses those and does nothing else of another kind
  keeps the session until a person looks. This is the price of not signing
  out staff who file their verification codes.
- **`move_hidden` is not reachable.** The connector has only a folder id for
  a move, and no mail permission to resolve it, so a rule that moves
  security mail to Deleted Items, Junk or RSS Feeds is reported as `move`.
  Both are medium today.
- **The phrase list is short and English**, and matches whole words. A
  deleting rule on "virus" alone, on a misspelling, on another language, on
  a sender's name or address that holds none of our phrases of more than
  one word (a rule that deletes everything from `phishing@...` or from a
  sender named "MFA" is not noticed: single words are not matched in the
  "from" and "sent to" lists), or on a condition that
  is not text (a category, a size, "has attachments") is not noticed; if it
  also forwards outside it is a medium alert. A rule that deletes with no
  condition at all is medium, not high.
- **A rule too large to read fully is medium whatever it hides.** A rule
  padded past 1000 condition words keeps its actions and takes part in
  correlation, but a security phrase beyond the cut is not seen, so it does
  not act alone.
- **A mailbox with more rules than 10 pages is never read to its end**, so it
  is never baselined: it is reported once as `oversize: rules`, shown in
  `inboxRulesPartialMailboxes`, and everything found in the part that is
  read stays a baseline finding (medium, no action, no correlation). The
  page size Microsoft uses is not known to us. The same holds for a mailbox
  with **more than 50 reportable rules**: 50 are handed over at each
  reading, the ones that can act alone first, and the rest are not judged
  until some of the 50 are gone; and for a mailbox whose list **cannot be
  read within its 3 seconds**, of which only the first part is ever judged.
- **A change of recipients is seen only as a change.** The alert names the
  outside domains, never an address, so an alert for "a recipient was
  added at gmail.com" reads the same as the first one for that rule: a
  person has to open the rule to see who.
- **The reading of risky sign-ins is bounded**: 48 hours, 200 rows, newest
  first. A verdict written more than 48 hours after the sign-in, or a
  sign-in beyond the 200 newest risky ones of a tenant, is not re-judged.
  A verdict that gets better is not taken back from an alert.
- **Sign-ins older than 7 days at the time they are read are not read.** The
  stretch is recorded (`signInsGap`, audit `account_signals.gap`) and nobody
  is notified. Only the last gap is kept on the cursor; each is in the
  audit log. A sign-in Microsoft writes to its log more than two hours late
  is read only if it is rated risky within 48 hours; otherwise it is never
  read and nothing records that.
- **A clinic with more than 500 sign-ins in two hours reads new sign-ins
  only every third poll or so.** A reading takes at most 5 pages of 100,
  and a reading that has caught up starts two hours back the next time.
  With more successful sign-ins than that in two hours, the overlap alone
  takes more than one poll, and the newest sign-ins are reached only at
  the end of each such cycle (every third poll in a review run with 1300
  sign-ins in two hours; later for a busier tenant). Nothing is skipped,
  it is late; `signInsReadTo` moves back by more than an hour at the start
  of each cycle and `signInsCaughtUp` is false most of the time.
- **Latency.** Up to the poll interval (5 minutes) plus Microsoft's own delay
  in writing sign-in logs, plus the responder's pass, plus the connector's
  command loop. Inbox rules are round robin, at most 25 mailboxes per poll:
  a clinic of 100 mailboxes sees a new rule after up to 20 minutes when
  every mailbox answers quickly. Rules have 9 seconds of each poll and one
  mailbox at most 3 of them, so a slow tenant, or several mailboxes that
  hang (three use up a poll's 9 seconds), means fewer mailboxes per poll
  and a longer round; the mailboxes that failed are asked last. A reading
  that fails as a whole (for rules: no mailbox could be read) waits up to
  an hour between tries; the other readings do not. A tenant-wide
  `Retry-After` makes all four wait, up to a day.
- **A throttled mailbox is not watched while it waits.** A mailbox that
  answers 429 with `Retry-After` on its rules is not asked again for the
  time named, an hour at most; a rule added to it meanwhile is seen only
  afterwards. If Microsoft's `Retry-After` on a mailbox request is in fact
  about the whole tenant, the connector goes on asking the other mailboxes
  and making the other readings while throttled, each of which then gets
  its own answer. Whether a mailbox can be made to
  answer 429 by its owner or an intruder is not known to us.
- **Impossible travel needs 7 days of history**, so it says nothing about an
  account in its first week of monitoring, and nothing about an account
  whose only history is a suspect country. It is the simple version: two
  countries within a window. It knows nothing of distance, and an intruder
  in the same country is not seen by it. VPNs, mobile carriers and cloud
  proxies give false positives, now at medium. A sign-in with no country
  takes no part.
- **Revoking sessions does not remove the intruder's password, rule or
  consent.** The alert says what was found; a person still has to reset the
  password, delete the rule and remove the consent.
- **Accounts with no clinic user** (shared mailboxes, service accounts) and
  **administrators** are never acted on automatically: the alert is open and
  escalated, and nothing tells anyone except the alert list. Notifications
  are not built.
- **Tenant-wide consents** (`AllPrincipals`) are not alerted: there is no
  single account, and they are an administrator's decision.
- **An application registered in the clinic's own tenant is trusted.** An
  intruder who can register an application there (by default any member
  can, we believe) and consent to it is not seen by the consent rule.
- **`is_admin` can be stale** by up to one poll interval; the check at the
  command's start narrows this but an account made administrator and acted
  on within the same seconds is possible.
- **The first complete reading of a mailbox reports legitimate old
  forwarding rules once at medium.** An intruder's rule that was already
  there at that moment is reported the same way and leads to nothing.
- **Signals for accounts not yet synced** are not recorded as judged, so a
  sign-in is judged when it is read again after the next directory sync,
  which the two-hour overlap covers in the ordinary case (sync every 900
  seconds); beyond that it is lost.
- **A signal that cannot be stored** (an error in its own sub-transaction) is
  audited and tried again at the next reading; a sign-in that keeps failing
  is tried for as long as the overlap or the risk reading returns it and is
  then lost, with its audit entries.
- **Consents beyond the page limit are never reached** (10 pages). Such a
  tenant never finishes its consent baseline, so its consent alerts stay at
  medium. This shows as `appConsentsBaselinedAt: null` in
  `/account-detection` and nowhere else.
- **Rules created by other means** (transport rules, mailbox-level
  forwarding set by `Set-Mailbox`, delegates, sweep rules) are not read.
- **A rule changed back and forth** produces one alert per distinct
  destination or hiding state, within the per-account cap.
- **An attacker who can write the directory** can make an account look like
  an administrator's and so exempt it from the automatic response. They
  would already be an administrator.
- **Detail is validated, not true.** Everything Microsoft returns about a
  tenant is, in the end, what the tenant says.

## Not verified

- Anything against a real tenant: endpoints, field names, filter and order
  support, paging, licence behaviour, throttling, permission names.
- Whether `revokeSignInSessions` ends an intruder's access quickly enough to
  matter (access tokens already issued live on for up to their lifetime).
- Load: nothing was measured beyond the tests' few clinics.
- The page sizes Microsoft actually uses, which decide how many mailboxes
  and consents a poll gets through.
- `scripts/smoke.sh` does not exercise this slice.

## To verify against Microsoft's documentation

All from memory. FakeGraph serves exactly these shapes, so the tests show the
code agrees with our belief, not with Microsoft.

Endpoints and query options (all `GET`, v1.0):

- `/auditLogs/signIns` with `$filter=createdDateTime ge <ISO time> and
  status/errorCode eq 0`, `$orderby=createdDateTime asc`, `$top=100`, paging
  by `@odata.nextLink`. To check in particular: that `$orderby ... asc` is
  supported (if only descending is, the cursor logic must change), that the
  two filters combine, that the time may carry milliseconds, and the
  maximum `$top`.
- The same endpoint for the `risk` reading, with the filter extended by
  `and (riskState eq 'atRisk' or riskState eq 'confirmedCompromised')` and
  `$orderby=createdDateTime desc`. To check: that `riskState` can be
  filtered on, that `or` inside parentheses combines with the other two
  conditions, and that both orders are supported. If `riskState` cannot be
  filtered, the alternative is `/identityProtection/riskDetections` (a
  different permission, `IdentityRiskEvent.Read.All`, we believe), which is
  not built.
- `/users/{id}/mailFolders/inbox/messageRules` (and that an account with no
  mailbox answers 404, which the client treats as "no mailbox"). To check:
  whether this list is paged at all (`@odata.nextLink`), its page size, and
  whether `$top` is accepted; the client follows a next link when there is
  one and treats a list without one as complete.
- `/oauth2PermissionGrants` with `$top=200`.
- `/servicePrincipals/{id}` with
  `$select=id,appId,appDisplayName,verifiedPublisher,appOwnerOrganizationId`.
- `/domains` with `$select=id,isVerified`.
- Already used by 0007 and relied on here: the privileged role members read
  behind `listPrivilegedRoleMembers`, and `POST
  /users/{id}/revokeSignInSessions`.

Fields:

- signIn: `id`, `createdDateTime`, `userId`, `status.errorCode` (0 is
  success), `location.countryOrRegion` (two-letter code), `location.city`,
  `ipAddress`, `appDisplayName`, `riskLevelDuringSignIn` (`none`, `low`,
  `medium`, `high`, `hidden`, `unknownFutureValue`), `riskState` (`none`,
  `confirmedSafe`, `remediated`, `dismissed`, `atRisk`,
  `confirmedCompromised`, `unknownFutureValue`).
- messageRule: `id`, `displayName`, `isEnabled`,
  `conditions.subjectContains`, `conditions.bodyContains`,
  `conditions.bodyOrSubjectContains`, `conditions.senderContains`,
  `conditions.headerContains`, `conditions.recipientContains` (each a list
  of strings), `conditions.fromAddresses`, `conditions.sentToAddresses`
  (each a list of `{emailAddress: {name, address}}`); that these are all
  the conditions that match on text an intruder would use to pick out
  security mail; that a rule with no condition has `conditions` absent,
  null or with every member null, false or an empty list (the client reads
  any member that is set, of any name, as "has a condition", and none as
  "all mail"), and that such a rule really applies to every message;
  `actions.forwardTo`, `actions.forwardAsAttachmentTo`, `actions.redirectTo`
  (each a list of `{emailAddress: {name, address}}`), `actions.delete`,
  `actions.permanentDelete`, `actions.markAsRead`, `actions.moveToFolder`
  (a folder id; whether well-known folders can be recognised from it
  without a mail permission).
- oAuth2PermissionGrant: `id`, `clientId` (the service principal's object
  id), `consentType` (`Principal` or `AllPrincipals`), `principalId`,
  `scope` (space-separated).
- servicePrincipal: `id`, `appId`, `appDisplayName`,
  `verifiedPublisher.verifiedPublisherId`, `appOwnerOrganizationId`.
- domain: `id` (the domain name), `isVerified`.

Constants:

- The two tenant ids in `TRUSTED_APP_OWNER_TENANTS`
  (`f8cdef31-a31e-4b4a-93e4-5f571e91255a`,
  `72f988bf-86f1-41af-91ab-2d7cd011db47`) as Microsoft's own, and whether
  first-party applications really carry one of them as owner.
- The scope names in `MAIL_FILE_SCOPES` (`Mail.*`,
  `MailboxSettings.ReadWrite`, `Files.*`, `Sites.*`, `full_access_as_user`,
  `EWS.*`, `IMAP.*`, `POP.*`).

Behaviour:

- 429 and 503 carry `Retry-After` in seconds (or an HTTP date); the client
  honours both forms.
- A read the tenant has no licence for answers 403 (the client then marks
  the signal `unavailable`). If Microsoft answers something else, the signal
  shows as `error` and backs off.
- That risk fields are populated only with Entra ID P2, and what they hold
  without it (we assume `none`, or `hidden`); and what the `riskState`
  filter answers without P2 (we treat 403 as `unavailable` for that reading
  alone).
- That Microsoft updates `riskState` and `riskLevelDuringSignIn` **on the
  sign-in record** when a verdict is reached or changed later, and within
  what time. The `risk` reading and the 48-hour window rest on this.
- How late a sign-in can appear in `/auditLogs/signIns` after it happened.
  The two-hour overlap is a guess.
- That `appOwnerOrganizationId` of an application registered in the clinic's
  tenant equals the tenant id the link stores.
- That one mailbox's `messageRules` can answer 403 while others answer
  (the client skips it), and what a mailbox being moved or on hold answers.
- Whether a 429 or 503 **with** `Retry-After` on one mailbox's
  `messageRules` is about that mailbox or about the tenant or the
  application. The connector takes it, like one **without** a wait, to be
  that mailbox's own: it leaves that mailbox alone for the time named (an
  hour at most), goes on to the next mailbox and to consents, and makes no
  schedule wait. If it is in fact tenant-wide, the connector keeps asking
  the other mailboxes while throttled; the tenant-wide wait is then only
  taken when a tenant-level request (sign-ins, domains, consents) is
  answered with `Retry-After` itself. Also: how long a `Retry-After`
  Microsoft sends for a mailbox, and whether a `Retry-After` on a
  tenant-level request really concerns all four kinds of request (the
  connector makes all four wait, up to a day).
- Whether Microsoft rates some sign-in records of one session (one VPN
  connection, several applications) and not others, and whether the
  verdict can arrive on a later record than the first from a new country.
  The rule that a medium verdict and a travel alert about the same country
  within the travel window are one event was made for that case.
- That the country of a sign-in record (`location.countryOrRegion`) is the
  same on every record of one session, so that "the same country" holds
  across them.
- How long one mailbox's `messageRules` takes to answer in practice. The
  share of 3 seconds for one mailbox is a guess.
- That a sign-in's `id` is the same in the reading by cursor and in the
  reading by risk, and stable when the record is updated with a later
  verdict. Judging a sign-in once per verdict, and keeping one sign-in
  without a country from counting as two signals, rest on it.
- That Microsoft rates a sign-in from an unfamiliar location (a VPN, a
  mobile carrier) `medium` rather than `low` or `high`: the policy takes
  medium to be the level of its heuristics.
- The longest `scope` string a grant can carry (the client keeps 64 names
  and 2048 bytes, mail and file scopes first).
- That a string in a Graph response can hold a lone surrogate at all; the
  client does not depend on the answer.

## Permissions needed

Application permissions, in addition to ADR 0007's. **From memory; prefer
the narrowest that works.** Existing tenants must have their administrator
consent again before these reads work; until then each signal is
`unavailable` and nothing else changes.

| Read | Application permission we believe is the least needed | Licence |
|---|---|---|
| `/auditLogs/signIns` | `AuditLog.Read.All` (already requested by 0007) | Entra ID P1; risk fields P2 |
| `/users/{id}/mailFolders/inbox/messageRules` | `MailboxSettings.Read` | Exchange Online mailbox |
| `/oauth2PermissionGrants` | `DelegatedPermissionGrant.Read.All` if it exists for applications, otherwise `Directory.Read.All` | |
| `/servicePrincipals/{id}` | `Application.Read.All` | |
| `/domains` | `Domain.Read.All` | |

Do not request `Mail.Read`, `Mail.ReadBasic` or any `Mail.*` permission:
this slice is built so that it does not need one, and if
`MailboxSettings.Read` turns out not to cover inbox rules the answer is to
drop the rule signal, not to ask for mail. Do not request
`Directory.ReadWrite.All`.

## Before a pilot

- Verify the list above, on a test tenant with P2, and record what differed.
- Tell someone: an open escalated alert about an administrator's account,
  and every medium alert, reaches nobody today. With the response policy
  most alerts are medium, so this now matters more.
- Review the policy table against the pilot clinics' first weeks of alerts:
  the travel window, the 7 days of history, the phrase list, and whether
  24 hours is the right correlation window.
- A way for a technician to mark a rule, a partner domain or an application
  as known in advance.
- Resolve folder ids so that `move_hidden` can be reported.
- Measure a poll against a tenant of realistic size, and set the readings'
  shares of time from that.
