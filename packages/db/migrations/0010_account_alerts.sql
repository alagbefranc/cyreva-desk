-- Account takeover detection: alerts about a Microsoft 365 account, raised by
-- the connector from what it reads in the clinic's tenant, and the one
-- automatic response to them: revoking that account's sign-in sessions.
--
-- Migration 0009 is not edited. Where one of its functions has to know about
-- account alerts it is restated here with `create or replace`, with the
-- device half unchanged; its own tests still run against the result.
--
-- What the connector reads is untrusted as well. A rule name, an application
-- name and a city are written by the tenant, or by whoever took an account
-- over. So, as in 0009:
--   * nothing reads a free-text detail value to decide anything. The severity
--     of an account alert is derived HERE (account_signal_severity) from
--     closed-list members only (risk level and state, which actions a rule
--     has, whether it names outside domains or matched our own word list,
--     and whether the database itself found a second kind of signal for the
--     same account: correlated_with);
--   * the rule that leads to an action looks at kind and severity only
--     (alert_response_action), and the action it names can only target the
--     user the alert's account is linked to (alerts_before_update);
--   * detail values never reach the audit log. Entries hold ids, the kind,
--     the severity and counts.
-- Mail is never read. A rule's name, its actions, the domains it forwards to
-- and which of OUR words its conditions contain are all that is kept.
--
-- Lock order (ADR 0008): connector_account_signals and
-- connector_account_poll_failed take the clinic's audit lock before any row.
-- connector_account_polls_due writes no audit entry and locks only rows of
-- account_signal_cursors, which nothing else locks before the audit lock. The
-- new trigger on commands runs inside the connector's functions or the API's
-- kill switch step, which hold the audit lock already.

-- 0. What detection may ask for -----------------------------------------------------------
-- Detection is still held to one action per rule family. A rule about a
-- device (any requester_id but 'account'; today 'decoy') may ask for
-- device.isolate and nothing else, as before. The account rules, as
-- 'detection:account', may ask for account.revoke_sessions and nothing else:
-- never a lock, never a password reset, never anything on a device.

alter table action_requests drop constraint action_requests_detection_scope;
alter table action_requests add constraint action_requests_detection_scope
  check (requested_by <> 'detection'
         or (action = 'device.isolate' and requester_id ~ '^[a-z][a-z0-9_]{0,31}$' and requester_id <> 'account')
         or (action = 'account.revoke_sessions' and requester_id = 'account'));

-- 1. Rules for what an account alert holds ---------------------------------------------------

-- The kinds the connector may report. alert_kind_known (0009) is unchanged,
-- so a device still cannot report any of them through the gateway.
create function alert_account_kind_known(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$ select p in ('account.risky_signin', 'account.impossible_travel', 'account.inbox_rule', 'account.app_consent') $$;

-- Makes tenant-written text storable as a detail value: every code point
-- alert_text_ok (0009) refuses becomes "?", and the result is cut to p_max
-- bytes without splitting a character. Null when nothing is left. A hostile
-- rule or application name therefore cannot make its own alert unstorable.
create function alert_text_clean(p text, p_max integer) returns text
  language plpgsql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
declare
  v text;
begin
  if p is null then
    return null;
  end if;
  v := btrim(regexp_replace(
         p, '[\u0001-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffd\U000e0000-\U000e0fff]',
         '?', 'g'));
  v := left(v, p_max);
  while octet_length(v) > p_max loop
    v := left(v, length(v) - 1);
  end loop;
  return nullif(v, '');
end $$;

-- alert_detail_ok, restated. The decoy.touched branch is 0009's, unchanged.
-- The account kinds each have their own closed list of members, all strings,
-- all optional:
--
--   every account kind
--     correlated_with          the kind of the OTHER alert of the same
--                              account that this one was found together
--                              with. Written by account_signal_raise only;
--                              the connector has no way to send it
--   account.risky_signin, account.impossible_travel
--     country, other_country   two capital letters
--     city                     text, at most 128 bytes
--     ip                       an address: 2 to 45 of 0-9 A-F a-f . :
--     app                      text, at most 256 bytes
--     risk_level               none, low, medium, high, hidden, unknown
--     risk_state               none, confirmedSafe, remediated, dismissed,
--                              atRisk, confirmedCompromised, unknown
--     at, other_at             a UTC time, YYYY-MM-DDTHH:MM:SSZ
--     after_revocation         true (account.impossible_travel only): a
--                              sign-in from a country that was already
--                              alerted, after the account's sessions were
--                              revoked. Written by the database only
--   account.inbox_rule
--     rule_name                text, at most 256 bytes
--     actions                  one to eight of forward, forward_as_attachment,
--                              redirect, delete, permanent_delete, mark_read,
--                              move_hidden (moved to a folder known to hide
--                              mail), move (moved to any other folder),
--                              separated by commas
--     oversize                 what could not be read to its end, one to
--                              three of recipients, conditions (one rule's
--                              lists), rules (the mailbox's list of rules),
--                              separated by commas
--     forward_domains          one to eight domain names (never a whole
--                              address), separated by commas
--     matched_words            which words of OUR list the rule's conditions
--                              contain; never the conditions themselves
--     all_mail                 true: the rule deletes or permanently deletes
--                              and has no condition at all, so it applies to
--                              every message
--     baseline                 true or false
--   account.app_consent
--     app_name                 text, at most 256 bytes
--     app_id                   a GUID in lower case
--     scopes                   up to 64 scope names separated by spaces, at
--                              most 2048 bytes (the connector cuts a longer
--                              list to fit, mail and file scopes first)
--     consent_type             Principal
--     baseline                 true or false
create or replace function alert_detail_ok(p_kind text, p_detail jsonb) returns boolean
  language plpgsql immutable parallel safe set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_time constant text := '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$';
  e record;
  v text;
  v_ok boolean;
begin
  if p_kind is null or p_detail is null or jsonb_typeof(p_detail) <> 'object' then
    return false;
  end if;
  if p_kind = 'decoy.touched' and p_detail ? 'correlated_with' then
    return false;
  end if;
  if p_kind <> 'decoy.touched' and not public.alert_account_kind_known(p_kind) then
    return false;
  end if;
  for e in select key, value from jsonb_each(p_detail) loop
    if jsonb_typeof(e.value) <> 'string' then
      return false;
    end if;
    v := e.value #>> '{}';
    if e.key = 'correlated_with' then
      v_ok := public.alert_account_kind_known(v) and v <> p_kind;
    elsif p_kind = 'decoy.touched' then
      v_ok := case e.key
                when 'path' then public.alert_text_ok(v, 1024)
                when 'process' then public.alert_text_ok(v, 256)
                when 'user' then public.alert_text_ok(v, 256)
                when 'operation' then v in ('read', 'write', 'rename', 'delete', 'metadata', 'other')
                when 'decoy' then v ~ '^[A-Za-z0-9_.:-]{1,64}$'
                else false
              end;
    elsif p_kind in ('account.risky_signin', 'account.impossible_travel') then
      v_ok := case e.key
                when 'country' then v ~ '^[A-Z]{2}$'
                when 'other_country' then v ~ '^[A-Z]{2}$'
                when 'city' then public.alert_text_ok(v, 128)
                when 'ip' then v ~ '^[0-9A-Fa-f.:]{2,45}$'
                when 'app' then public.alert_text_ok(v, 256)
                when 'risk_level' then v in ('none', 'low', 'medium', 'high', 'hidden', 'unknown')
                when 'risk_state' then v in ('none', 'confirmedSafe', 'remediated', 'dismissed', 'atRisk',
                                             'confirmedCompromised', 'unknown')
                when 'at' then v ~ c_time
                when 'other_at' then v ~ c_time
                when 'after_revocation' then v = 'true' and p_kind = 'account.impossible_travel'
                else false
              end;
    elsif p_kind = 'account.inbox_rule' then
      v_ok := case e.key
                when 'rule_name' then public.alert_text_ok(v, 256)
                when 'actions' then
                  v ~ '^(forward|forward_as_attachment|redirect|delete|permanent_delete|mark_read|move_hidden|move)(,(forward|forward_as_attachment|redirect|delete|permanent_delete|mark_read|move_hidden|move)){0,7}$'
                when 'forward_domains' then v ~ '^[a-z0-9.-]{1,253}(,[a-z0-9.-]{1,253}){0,7}$'
                when 'matched_words' then v ~ '^[a-z0-9 -]{1,32}(,[a-z0-9 -]{1,32}){0,15}$'
                when 'oversize' then v ~ '^(recipients|conditions|rules)(,(recipients|conditions|rules)){0,2}$'
                when 'all_mail' then v = 'true'
                when 'baseline' then v in ('true', 'false')
                else false
              end;
    else
      v_ok := case e.key
                when 'app_name' then public.alert_text_ok(v, 256)
                when 'app_id' then v ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                when 'scopes' then v ~ '^[A-Za-z0-9_.:/-]{1,128}( [A-Za-z0-9_.:/-]{1,128}){0,63}$'
                                    and octet_length(v) <= 2048
                when 'consent_type' then v in ('Principal')
                when 'baseline' then v in ('true', 'false')
                else false
              end;
    end if;
    if not coalesce(v_ok, false) then
      return false;
    end if;
  end loop;
  return true;
end $$;

-- THE RESPONSE POLICY, in one table. How serious an account signal is, from
-- closed-list members of its detail and nothing else, or null when it is not
-- a signal at all. The connector does not choose a severity: it reports
-- facts and this table decides. High and critical lead to a revocation
-- (alert_response_action below); medium and low are recorded and lead to
-- nothing.
--
-- The rule behind it: signing a healthy member of staff out by mistake is a
-- real cost, so one heuristic signal is not enough to act on.
--
--   ACTS ALONE
--   account.risky_signin       Microsoft's own verdict on a successful sign-in:
--                                risk_state confirmedCompromised        critical
--                                risk_state atRisk, risk_level high      high
--   account.inbox_rule         a rule that DELETES or PERMANENTLY DELETES
--                              mail matching our security words           high
--
--   RECORDED, NO ACTION WHEN ALONE
--   account.risky_signin       risk_state atRisk, risk_level medium      medium
--   account.impossible_travel  two different countries within the window medium
--                              a sign-in from an alerted country after the
--                              account's sessions were revoked            medium
--   account.inbox_rule         forwards or redirects to an outside domain medium
--                              marks mail matching our words as read, or
--                              moves it to a folder (known to hide mail or
--                              not): what staff do to tidy away one-time
--                              codes and reset mail                       medium
--                              deletes or permanently deletes with no
--                              condition at all (all_mail): every message,
--                              the security mail with it                  medium
--                              a rule, or a mailbox's list of rules, too
--                              large to read to its end (oversize)        medium
--   account.app_consent        mail or file scopes to an application with
--                              no verified publisher                      medium
--
--   CORRELATION
--   any of the "recorded" rows, when the signal would be a NEW alert (not a
--   repeat of an open one) and account_signal_raise found an alert of a
--   DIFFERENT kind for the same account within 24 hours and wrote
--   correlated_with                                                       high
--   EXCEPT that account.risky_signin at medium and account.impossible_travel
--   never make each other high when they are about the same country within
--   the travel window (account_signals_one_event): a new place that
--   Microsoft also finds unusual is ONE event, whichever sign-in record
--   carries the verdict and whichever is read first. Each of the two still
--   becomes high beside an inbox-rule or a consent alert.
--   THE CONSEQUENCE, accepted on purpose: an intruder whose sign-ins
--   Microsoft rates only medium, all from one new country, is RECORDED
--   (two medium alerts) and NOT signed out until another kind of signal
--   arrives (an inbox rule, a consent) or Microsoft's verdict becomes high
--   or confirmed compromised.
--
--   NOT A SIGNAL (null)        anything else: low or no risk, a risk
--                              Microsoft records as remediated, dismissed or
--                              confirmed safe, a rule with none of the facts
--                              above. What the connector never reports at
--                              all (a forward inside the tenant's verified
--                              domains, a consent to the clinic's own or a
--                              verified publisher's application, a rule edit
--                              that changes neither where mail goes nor what
--                              is hidden) does not reach this table.
--
-- baseline = true marks something that was already there when the platform
-- first looked (an inbox rule or a consent that predates monitoring). It is
-- worth a person's look and no more: never above medium, never correlated,
-- so it never leads to an action.
create function account_signal_severity(p_kind text, p_detail jsonb) returns text
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select case when s.severity is null then null
                when p_detail->>'baseline' = 'true' then
                  case when s.severity in ('high', 'critical') then 'medium' else s.severity end
                when p_detail ? 'correlated_with' and s.severity in ('low', 'medium') then 'high'
                else s.severity end
    from (select case p_kind
      when 'account.risky_signin' then
        case when p_detail->>'risk_state' = 'confirmedCompromised' then 'critical'
             when p_detail->>'risk_state' = 'atRisk' and p_detail->>'risk_level' = 'high' then 'high'
             when p_detail->>'risk_state' = 'atRisk' and p_detail->>'risk_level' = 'medium' then 'medium' end
      when 'account.impossible_travel' then
        case when p_detail->>'country' <> p_detail->>'other_country' then 'medium'
             when p_detail->>'after_revocation' = 'true' and p_detail ? 'country' then 'medium' end
      when 'account.inbox_rule' then
        case when p_detail ? 'matched_words'
                  and p_detail->>'actions' ~ '(^|,)(delete|permanent_delete)(,|$)' then 'high'
             when p_detail ? 'forward_domains'
                  and p_detail->>'actions' ~ '(^|,)(forward|forward_as_attachment|redirect)(,|$)' then 'medium'
             when p_detail ? 'matched_words'
                  and p_detail->>'actions' ~ '(^|,)(mark_read|move_hidden|move)(,|$)' then 'medium'
             when p_detail->>'all_mail' = 'true'
                  and p_detail->>'actions' ~ '(^|,)(delete|permanent_delete)(,|$)' then 'medium'
             when p_detail ? 'oversize' then 'medium' end
      when 'account.app_consent' then
        case when p_detail ? 'scopes' and p_detail ? 'app_id' then 'medium' end
    end as severity) s
  $$;

-- Does this signal take part in correlation, as the new signal or as the
-- other one? Not when it was already there at the baseline, and not when all
-- it says is that something was too large to read (that is about our
-- reading, not about the account). A rule too large to read that is known
-- to delete, mark as read, move or forward keeps its actions and does take part.
create function account_signal_correlates(p_kind text, p_detail jsonb) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select coalesce(p_detail->>'baseline', 'false') <> 'true'
       and not (p_kind = 'account.inbox_rule' and not p_detail ? 'actions')
  $$;

-- THE RULE, restated: 0009's line for a touched decoy, and one line for
-- accounts. A high or critical account alert leads to revoking that
-- account's sign-in sessions; which signals are high or critical is the
-- policy table above. Nothing leads to a lock.
create or replace function alert_response_action(p_kind text, p_severity text) returns text
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select case when p_kind = 'decoy.touched' and p_severity in ('high', 'critical')
                then 'device.isolate'
                when p_kind in ('account.risky_signin', 'account.impossible_travel',
                                'account.inbox_rule', 'account.app_consent')
                     and p_severity in ('high', 'critical')
                then 'account.revoke_sessions' end
  $$;

-- Does a revocation that the connector started at p_started end the sessions
-- behind a signal of p_signal? Only when the signal came first, with two
-- minutes to spare: the two times are read from different clocks
-- (Microsoft's for a sign-in, the database's for the start). A revocation is
-- a moment, not a state: a sign-in after it is not covered by it.
create function account_revocation_covers(p_signal timestamptz, p_started timestamptz) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$ select coalesce(p_signal <= p_started - interval '2 minutes', false) $$;

-- 2. Alerts about an account --------------------------------------------------------------------
-- An alert is now about a device or about an identity account, never both.
--   account_id   the account, in the same clinic (composite foreign key)
--   signal_at    when the thing happened: the sign-in's own time, or the
--                moment the platform first saw the rule or the consent
--   escalation   why an account alert was left to a person with nothing
--                requested: the account is an administrator's, it is not
--                linked to a user of the clinic, or it is gone
--   correlated_alert_id
--                the other alert of the same account that raised this one
--                to high (see account_signal_raise). Set at insert, never
--                changed
--   signin_id    Microsoft's id of the sign-in an alert was raised from
--                (sign-in kinds only). One sign-in is one event: two alerts
--                raised from the same sign-in never correlate with each
--                other. Set at insert, never changed

alter table identity_accounts
  add constraint identity_accounts_clinic_id_id_key unique (clinic_id, id);

alter table alerts alter column device_id drop not null;
alter table alerts
  add column account_id uuid,
  add column signal_at timestamptz,
  add column escalation text
    constraint alerts_escalation_check
      check (escalation in ('administrator_account', 'no_linked_user', 'account_removed')),
  add column correlated_alert_id uuid,
  add column signin_id text
    constraint alerts_signin_id_check check (signin_id ~ '^[A-Za-z0-9-]{1,64}$'),
  add constraint alerts_account_same_clinic
    foreign key (clinic_id, account_id) references identity_accounts (clinic_id, id),
  add constraint alerts_correlated_same_clinic
    foreign key (clinic_id, correlated_alert_id) references alerts (clinic_id, id),
  -- Every alert that is not an account alert still has its device, as 0009
  -- required of all of them, and an account kind is never a device's.
  add constraint alerts_subject
    check ((device_id is null) <> (account_id is null)
           and (account_id is not null) = (kind like 'account.%')
           and (account_id is null or alert_account_kind_known(kind))
           and (account_id is not null) = (signal_at is not null)
           and (correlated_alert_id is null or (account_id is not null and correlated_alert_id <> id))
           and (signin_id is null or account_id is not null)
           and (escalation is null
                or (account_id is not null and response_outcome is not distinct from 'not_requested')));
create index alerts_by_account on alerts (account_id, kind, dedup_key, created_at desc)
  where account_id is not null;
create index alerts_account_recent on alerts (clinic_id, created_at) where account_id is not null;
create index alerts_correlated on alerts (correlated_alert_id) where correlated_alert_id is not null;

-- What may change on an alert, restated from 0009. For an alert about a
-- device every rule is as it was. For an alert about an account:
--   * account_id, signal_at, correlated_alert_id and signin_id never change;
--   * dismissing an impossible-travel alert is a person saying that the
--     place is the account owner's own: the alert's country stops being
--     suspect for that account (account_signin_countries). Closing an alert
--     says it was dealt with, and leaves the country suspect;
--   * escalation is never the caller's word. When an account alert's
--     response is recorded as 'not_requested', it is set here from the
--     account's own row (gone, an administrator's, not linked to a user), and
--     if none of those holds the response is refused (CY022): an account
--     alert is left without a request for one of these reasons only;
--   * the response's request must be detection:account's own
--     account.revoke_sessions. When the response is first recorded, its
--     target must be the user this alert's account is linked to NOW, and
--     that account must be present and not an administrator's (CY022). So an
--     alert is never tied to an action on another account, and an
--     administrator's account is never the target of an automatic response,
--     whatever the responder does. Later updates (the connector's result)
--     find the command by the request alone, so a re-link of the account
--     after the response cannot make the result unwritable;
--   * an alert joins a revocation that was already started only if that
--     start covers the alert's signal (account_revocation_covers, CY023).
--     0009's rule for joining a finished isolation (the device is isolated
--     and no release is on its way) is about devices and stays theirs.
create or replace function alerts_before_update() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_request record;
  v_request_status text;
  v_result text;
  v_cancelled boolean;
  v_started timestamptz;
  v_account record;
begin
  new.id := old.id;
  new.clinic_id := old.clinic_id;
  new.device_id := old.device_id;
  new.account_id := old.account_id;
  new.signal_at := old.signal_at;
  new.correlated_alert_id := old.correlated_alert_id;
  new.signin_id := old.signin_id;
  new.kind := old.kind;
  new.dedup_key := old.dedup_key;
  new.detail := old.detail;
  new.created_at := old.created_at;
  new.updated_at := clock_timestamp();
  if new.report_count < old.report_count then
    new.report_count := old.report_count;
  end if;
  if new.report_count = old.report_count then
    new.last_detail := old.last_detail;
  end if;
  if new.urgent_reports < old.urgent_reports then
    new.urgent_reports := old.urgent_reports;
  end if;
  if array_position(array['low', 'medium', 'high', 'critical'], new.severity)
     < array_position(array['low', 'medium', 'high', 'critical'], old.severity) then
    new.severity := old.severity;
  end if;

  if new.status <> old.status and not public.alert_transition_allowed(old.status, new.status) then
    raise exception 'alert status cannot change from % to %', old.status, new.status
      using errcode = 'CY020';
  end if;

  -- The response, once.
  if old.response_outcome is not null then
    if new.action_request_id is distinct from old.action_request_id
       or new.response_outcome is distinct from old.response_outcome
       or new.response_reason is distinct from old.response_reason then
      raise exception 'alert already has a response' using errcode = 'CY021';
    end if;
    new.responded_at := old.responded_at;
    new.escalation := old.escalation;
  elsif new.response_outcome is not null then
    if old.status <> 'open' or public.alert_response_action(old.kind, new.severity) is null then
      raise exception 'no response is due for this alert' using errcode = 'CY022';
    end if;
    new.escalation := null;
    if old.account_id is not null and new.response_outcome = 'not_requested' then
      select a.user_id, a.is_admin, a.removed_at into v_account
        from public.identity_accounts a
        where a.id = old.account_id and a.clinic_id = old.clinic_id;
      new.escalation := case when not found or v_account.removed_at is not null then 'account_removed'
                             when v_account.is_admin then 'administrator_account'
                             when v_account.user_id is null then 'no_linked_user' end;
      if new.escalation is null then
        raise exception 'an account alert is left without a request only when its account is an administrator''s, unlinked or gone'
          using errcode = 'CY022';
      end if;
    end if;
    new.responded_at := clock_timestamp();
  else
    new.action_request_id := null;
    new.response_reason := null;
    new.responded_at := null;
    new.escalation := null;
  end if;

  if new.action_request_id is not null then
    select ar.action, ar.requested_by, ar.requester_id, ar.target_id, ar.status into v_request
      from public.action_requests ar
      where ar.id = new.action_request_id and ar.clinic_id = old.clinic_id;
    if old.account_id is null then
      if not found
         or v_request.requested_by <> 'detection'
         or v_request.action is distinct from public.alert_response_action(old.kind, new.severity)
         or v_request.target_id is distinct from old.device_id::text then
        raise exception 'the response must be the detection''s own request for this alert''s device'
          using errcode = 'CY022';
      end if;
      v_request_status := v_request.status;
      -- What the device said about that request's command, if anything yet.
      select c.result_status, c.status = 'cancelled' into v_result, v_cancelled
        from public.commands c
        where c.action_request_id = new.action_request_id and c.clinic_id = old.clinic_id
          and c.target_kind = 'device' and c.target_id = old.device_id::text
        order by c.created_at, c.id limit 1;
    else
      if not found
         or v_request.requested_by <> 'detection'
         or v_request.requester_id <> 'account'
         or v_request.action is distinct from public.alert_response_action(old.kind, new.severity) then
        raise exception 'the response must be the detection''s own revocation for this alert''s account'
          using errcode = 'CY022';
      end if;
      v_request_status := v_request.status;
      -- What the connector said about that request's command, if anything yet.
      select c.result_status, c.status = 'cancelled', c.started_at into v_result, v_cancelled, v_started
        from public.commands c
        where c.action_request_id = new.action_request_id and c.clinic_id = old.clinic_id
          and c.target_kind = 'account'
        order by c.created_at, c.id limit 1;
      if old.response_outcome is null then
        select a.user_id, a.is_admin, a.removed_at into v_account
          from public.identity_accounts a
          where a.id = old.account_id and a.clinic_id = old.clinic_id;
        if not found or v_account.removed_at is not null or v_account.is_admin
           or v_account.user_id is null or v_request.target_id is distinct from v_account.user_id::text then
          raise exception 'an automatic response acts only on the user this alert''s account is linked to, and never on an administrator'
            using errcode = 'CY022';
        end if;
        if (v_started is not null or v_result is not null)
           and not public.account_revocation_covers(old.signal_at, v_started) then
          raise exception 'an alert joins a revocation only if it was started after the alert''s signal'
            using errcode = 'CY023';
        end if;
      end if;
    end if;
  end if;

  if new.status <> old.status then
    if new.status = 'responding' then
      if new.action_request_id is null or v_request_status is distinct from 'dispatched' or v_result is not null then
        raise exception 'an alert is responding only while its response is under way'
          using errcode = 'CY023';
      end if;
    elsif new.status = 'contained' then
      if new.action_request_id is null or v_result is distinct from 'succeeded' then
        raise exception 'an alert is contained only when its response was reported done'
          using errcode = 'CY023';
      end if;
      if old.response_outcome is null and old.account_id is null
         and (not coalesce((select d.isolated from public.devices d
                            where d.id = old.device_id and d.clinic_id = old.clinic_id), false)
              or public.device_release_pending(old.clinic_id, old.device_id)) then
        raise exception 'an alert joins a finished isolation only while it is in place and no release is on its way'
          using errcode = 'CY023';
      end if;
      new.response_result := 'succeeded';
    elsif new.status = 'open' then
      -- Only out of 'responding': the response ended without containing anything.
      if v_result is null and not coalesce(v_cancelled, false) then
        raise exception 'an alert leaves responding only with a result' using errcode = 'CY023';
      end if;
      if v_result = 'succeeded' then
        raise exception 'the response succeeded: the alert is contained' using errcode = 'CY023';
      end if;
      new.response_result := coalesce(v_result, 'cancelled');
    end if;
  end if;
  if new.response_result is distinct from old.response_result then
    -- Never the caller's word: the command's result, or its cancellation.
    if new.action_request_id is null
       or new.response_result is distinct from coalesce(v_result, case when v_cancelled then 'cancelled' end) then
      raise exception 'the result of a response is the result of its command'
        using errcode = 'CY023';
    end if;
    new.response_result_at := clock_timestamp();
  else
    new.response_result_at := old.response_result_at;
  end if;

  if new.status in ('dismissed', 'closed') and old.status not in ('dismissed', 'closed') then
    if new.resolution_reason is null or new.resolved_by is null then
      raise exception 'dismissing or closing an alert needs a reason and who did it'
        using errcode = 'CY024';
    end if;
    if new.resolved_by like 'manager:%' and not exists (
         select from public.users u
         where u.clinic_id = old.clinic_id and u.id::text = substr(new.resolved_by, 9)
           and u.role = 'manager') then
      raise exception 'the manager named is not a manager of this clinic' using errcode = 'CY024';
    end if;
    new.resolved_at := clock_timestamp();
    if new.status = 'dismissed' and old.kind = 'account.impossible_travel' and old.account_id is not null
       and old.detail->>'country' ~ '^[A-Z]{2}$' then
      update public.account_signin_countries k set suspect_at = null
        where k.account_id = old.account_id and k.country = old.detail->>'country'
          and k.suspect_at is not null;
    end if;
  else
    new.resolution_reason := old.resolution_reason;
    new.resolved_by := old.resolved_by;
    new.resolved_at := old.resolved_at;
  end if;
  return new;
end $$;

-- When the command of a detection's revocation gets the connector's result,
-- is cancelled (a kill switch, or too old to carry out), or gets its late
-- result (0007: a command first recorded as interrupted), the account alerts
-- that wait on it follow, as device alerts follow an isolation (0009):
-- 'succeeded' makes them contained; anything else ('failed', 'refused',
-- 'simulated' from a connector in observe mode, or 'cancelled') puts them
-- back to open with the result on record. A late 'succeeded' contains an
-- alert that the interruption had put back to open.
-- Runs inside the connector's functions or the API's kill switch step, which
-- hold the clinic's audit lock.
create function command_account_alert_response() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_result text;
  r record;
begin
  if new.result_status is not null and old.result_status is null then
    v_result := new.result_status;
  elsif new.status = 'cancelled' and old.status <> 'cancelled' and new.result_status is null then
    v_result := 'cancelled';
  elsif new.late_result_at is not null and old.late_result_at is null
        and new.result_status is distinct from old.result_status then
    v_result := new.result_status;
  else
    return null;
  end if;
  for r in
    select a.id as alert_id, a.status as was, a.account_id
    from public.alerts a
    where a.clinic_id = new.clinic_id and a.action_request_id = new.action_request_id
      and a.account_id is not null
      and (a.status = 'responding'
           or (a.status = 'open' and a.response_result in ('cancelled', 'failed') and v_result = 'succeeded'))
    order by a.id
    for update of a
  loop
    update public.alerts a
      set status = case when v_result = 'succeeded' then 'contained' else 'open' end,
          response_result = v_result
      where a.id = r.alert_id;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (new.clinic_id, 'system', 'alert.response_result',
              jsonb_build_object('alert_id', r.alert_id, 'action_request_id', new.action_request_id,
                                 'command_id', new.id, 'account_id', r.account_id,
                                 'result', v_result, 'from', r.was,
                                 'to', case when v_result = 'succeeded' then 'contained' else 'open' end));
  end loop;
  return null;
end $$;

create trigger command_account_alert_response
  after update of status, result_status, late_result_at on commands
  for each row when (new.action = 'account.revoke_sessions' and new.target_kind = 'account')
  execute function command_account_alert_response();

-- 3. What the connector keeps between polls ---------------------------------------------------

-- One row per Microsoft 365 link: where the reading of that tenant stands.
-- Four things are read, each on its own: successful sign-ins by a cursor
-- (signins), the sign-ins of the last two days that Microsoft rates risky
-- NOW (risk: a verdict often arrives after the sign-in was first read),
-- inbox rules (rules) and consents (grants). Each has its own state, its own
-- count of failures in a row, its own next time and its own last error, so
-- that one of them failing or being slow does not stop the others.
--   signins_start      when monitoring of this tenant began. Nothing from
--                      before it is ever asked for
--   signins_after      the time of the newest sign-in read so far
--   signins_caught_up  false while a reading stopped at its page limit: the
--                      next one carries on from signins_after instead of
--                      looking back over the overlap
--   signins_gap_from, signins_gap_to, signins_gap_at
--                      the last stretch of time whose sign-ins were NOT read
--                      because the cursor had fallen further behind than is
--                      read back (see connector_account_polls_due), and when
--                      that was recorded. Null: there has been none
--   grants_baselined_at  when the consents were first read to the end; until
--                      then every consent found is "already there"
--   rules_partial      how many mailboxes have more rules than a reading
--                      gets through (account_signal_state.rules_partial_at)
--   *_state            pending (never read), ok, unavailable (Microsoft
--                      refused every request of that kind: a missing licence
--                      or permission), error
--   *_failures, *_next_at, *_error
--                      per signal: failures in a row, when it is due again
--                      (a failed reading waits longer each time, and at
--                      least as long as Microsoft asked), and a short reason
--                      in our own words
--   next_poll_at       the earliest of the four, or later after a poll that
--                      could store nothing (failures, last_error)
create table account_signal_cursors (
  integration_id      uuid primary key,
  clinic_id           uuid not null references clinics (id),
  tenant_id           uuid not null,
  signins_start       timestamptz not null default now(),
  signins_after       timestamptz not null,
  signins_caught_up   boolean not null default true,
  signins_gap_from    timestamptz,
  signins_gap_to      timestamptz,
  signins_gap_at      timestamptz,
  grants_baselined_at timestamptz,
  rules_partial       integer not null default 0 check (rules_partial >= 0),
  signins_state       text not null default 'pending'
                        check (signins_state in ('pending', 'ok', 'unavailable', 'error')),
  risk_state          text not null default 'pending'
                        check (risk_state in ('pending', 'ok', 'unavailable', 'error')),
  rules_state         text not null default 'pending'
                        check (rules_state in ('pending', 'ok', 'unavailable', 'error')),
  grants_state        text not null default 'pending'
                        check (grants_state in ('pending', 'ok', 'unavailable', 'error')),
  signins_failures    integer not null default 0 check (signins_failures >= 0),
  risk_failures       integer not null default 0 check (risk_failures >= 0),
  rules_failures      integer not null default 0 check (rules_failures >= 0),
  grants_failures     integer not null default 0 check (grants_failures >= 0),
  signins_next_at     timestamptz not null default now(),
  risk_next_at        timestamptz not null default now(),
  rules_next_at       timestamptz not null default now(),
  grants_next_at      timestamptz not null default now(),
  -- Short reasons written by our own code. Never a response body.
  signins_error       text check (octet_length(signins_error) <= 200),
  risk_error          text check (octet_length(risk_error) <= 200),
  rules_error         text check (octet_length(rules_error) <= 200),
  grants_error        text check (octet_length(grants_error) <= 200),
  last_poll_at        timestamptz,
  next_poll_at        timestamptz not null default now(),
  claimed_until       timestamptz,
  failures            integer not null default 0 check (failures >= 0),
  last_error          text check (octet_length(last_error) <= 200),
  created_at          timestamptz not null default now(),
  constraint account_signal_cursors_integration_same_clinic
    foreign key (clinic_id, integration_id) references integrations (clinic_id, id),
  constraint account_signal_cursors_gap
    check ((signins_gap_from is null) = (signins_gap_to is null)
           and (signins_gap_from is null) = (signins_gap_at is null))
);
create index account_signal_cursors_due on account_signal_cursors (next_poll_at);

-- Sign-ins already judged, by Microsoft's id for them, with the risk they
-- were judged at:
--   risk_rank  0 none or cleared, 1 at risk/medium, 2 at risk/high,
--              3 confirmed compromised
-- A sign-in read again (the overlap between two readings, or the reading of
-- risky sign-ins) is judged again only when Microsoft now rates it worse
-- than it was judged at, and then for its risk only. Kept for as long as a
-- sign-in can be read again: 50 hours behind the cursor.
create table account_signins_seen (
  integration_id uuid not null,
  clinic_id      uuid not null references clinics (id),
  signin_id      text not null check (signin_id ~ '^[A-Za-z0-9-]{1,64}$'),
  created_at     timestamptz not null,
  risk_rank      smallint not null default 0 check (risk_rank between 0 and 3),
  primary key (integration_id, signin_id)
);
create index account_signins_seen_age on account_signins_seen (integration_id, created_at);

-- Per account: when its inbox rules were last looked at (the accounts are
-- taken in turn, longest wait first; a time in the FUTURE is a mailbox
-- Microsoft throttled with a wait of its own, which is not asked before
-- then: connector_account_signals), when they were first read TO THE END
-- (the baseline), and whether the last reading stopped before the end of
-- the list (rules_partial_at; null when the last reading was complete).
create table account_signal_state (
  account_id         uuid primary key,
  clinic_id          uuid not null references clinics (id),
  rules_checked_at   timestamptz,
  rules_baselined_at timestamptz,
  rules_partial_at   timestamptz,
  constraint account_signal_state_account_same_clinic
    foreign key (clinic_id, account_id) references identity_accounts (clinic_id, id)
);

-- Where an account signed in from. A country counts as known for 30 days
-- after its last sign-in.
--   first_seen_at  the first sign-in from there on record. An account has
--                  ESTABLISHED HISTORY at a moment when a country that is
--                  not suspect was first seen at least
--                  account_travel_history_days before it. Until then its
--                  countries are learned and nothing is raised
--   novel_at       the sign-in at which the country was new (first ever, or
--                  first in 30 days) for an account that had established
--                  history. Null: learned before that
--   novel_signin   Microsoft's id of that sign-in, so that the travel alert
--                  about this country is known to come from it whichever
--                  sign-in of the pair is read first
--   flagged_at     set when an impossible-travel signal was raised for that
--                  novelty, on the new country and on the other country of
--                  the pair, so that one novelty is raised once whichever
--                  sign-in is read first
--   suspect_at     set on the country an impossible-travel alert is ABOUT.
--                  A suspect country is not trusted history: it does not
--                  make the account's history established, and a sign-in
--                  from it after the account's sessions were revoked is a
--                  new signal. It stops being suspect when a person
--                  dismisses the alert (alerts_before_update), or when it
--                  has not been used for 30 days (it is then new again)
-- At most 64 countries are kept per account.
create table account_signin_countries (
  account_id    uuid not null,
  clinic_id     uuid not null references clinics (id),
  country       text not null check (country ~ '^[A-Z]{2}$'),
  first_seen_at timestamptz not null,
  last_seen_at  timestamptz not null,
  novel_at      timestamptz,
  novel_signin  text check (novel_signin ~ '^[A-Za-z0-9-]{1,64}$'),
  flagged_at    timestamptz,
  suspect_at    timestamptz,
  primary key (account_id, country),
  constraint account_signin_countries_account_same_clinic
    foreign key (clinic_id, account_id) references identity_accounts (clinic_id, id)
);

-- Inbox rules and consents already seen for an account, as a SHA-256 of
-- their id and what they do. Hashes only: no rule name, no address.
--   baseline     it was there when the account (a rule) or the tenant (a
--                consent) was first read
--   reported_at  when its alert was raised, or it was found to need none.
--                Null: the hourly allowance was used up; it is reported at
--                a later poll, still marked as it was first seen
create table account_seen_objects (
  account_id    uuid not null,
  clinic_id     uuid not null references clinics (id),
  kind          text not null check (kind in ('rule', 'grant')),
  fingerprint   text not null check (fingerprint ~ '^[0-9a-f]{64}$'),
  baseline      boolean not null,
  first_seen_at timestamptz not null default now(),
  last_seen_at  timestamptz not null default now(),
  reported_at   timestamptz,
  primary key (account_id, kind, fingerprint),
  constraint account_seen_objects_account_same_clinic
    foreign key (clinic_id, account_id) references identity_accounts (clinic_id, id)
);
create index account_seen_objects_age on account_seen_objects (clinic_id, last_seen_at);

-- Sign-in signals that the hourly allowance refused. A sign-in is read once,
-- so its signal cannot wait for the next reading as a rule or a consent
-- does: it waits here, already validated, and is raised at the next poll
-- that has room, before anything new. At most 500 per clinic, for at most
-- 7 days; what does not fit or grows too old is dropped with an audit entry
-- (account_alerts.dropped), never silently.
create table account_signals_pending (
  id         bigint generated always as identity primary key,
  clinic_id  uuid not null references clinics (id),
  account_id uuid not null,
  kind       text not null check (alert_account_kind_known(kind)),
  detail     jsonb not null,
  dedup_key  text not null check (alert_dedup_key_ok(dedup_key)),
  signal_at  timestamptz not null,
  signin_id  text check (signin_id ~ '^[A-Za-z0-9-]{1,64}$'),
  queued_at  timestamptz not null default now(),
  constraint account_signals_pending_once unique (account_id, kind, dedup_key, signal_at),
  constraint account_signals_pending_account_same_clinic
    foreign key (clinic_id, account_id) references identity_accounts (clinic_id, id)
);
create index account_signals_pending_clinic on account_signals_pending (clinic_id, queued_at);

-- For account_revoked_at: the finished revocations of one user.
create index commands_account_revoked on commands (clinic_id, target_id, result_at)
  where target_kind = 'account' and action = 'account.revoke_sessions' and result_status = 'succeeded';

alter table account_signal_cursors   enable row level security;
alter table account_signins_seen     enable row level security;
alter table account_signal_state     enable row level security;
alter table account_signin_countries enable row level security;
alter table account_seen_objects     enable row level security;
alter table account_signals_pending  enable row level security;

create policy tenant on account_signal_cursors
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on account_signins_seen
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on account_signal_state
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on account_signin_countries
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on account_seen_objects
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on account_signals_pending
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));

-- The API shows where the reading stands (states and times). It writes none
-- of these tables and reads no other. The connector's role is granted
-- nothing here: it has the functions below.
grant select on account_signal_cursors to cyreva_app;

-- How many NEW account alerts a clinic may get in an hour, and one account
-- of it, so that one noisy or taken-over mailbox cannot use up the room of
-- the others. Two allowances, as for device alerts (0009): alerts that are
-- high or critical when they are raised have their own, so that a backlog of
-- old rules and consents (medium) can never crowd out the alert that leads
-- to an action. Then: how often a tenant is read; how close in time two
-- sign-ins from different countries must be to count as impossible travel;
-- and for how many days an account's countries are only learned before that
-- rule judges it.
alter table platform_settings
  add column account_alerts_per_clinic_per_hour integer not null default 20
    check (account_alerts_per_clinic_per_hour between 0 and 1000),
  add column account_alerts_per_account_per_hour integer not null default 5
    check (account_alerts_per_account_per_hour between 0 and 1000),
  add column account_urgent_alerts_per_clinic_per_hour integer not null default 20
    check (account_urgent_alerts_per_clinic_per_hour between 0 and 1000),
  add column account_urgent_alerts_per_account_per_hour integer not null default 5
    check (account_urgent_alerts_per_account_per_hour between 0 and 1000),
  add column account_poll_interval_seconds integer not null default 300
    check (account_poll_interval_seconds between 30 and 86400),
  add column account_travel_window_minutes integer not null default 120
    check (account_travel_window_minutes between 1 and 1440),
  add column account_travel_history_days integer not null default 7
    check (account_travel_history_days between 0 and 90);

-- 4. Raising one account alert -------------------------------------------------------------------

-- When the sessions of this account's user were last revoked with success
-- (the connector's result time), by detection or by a person. Null: never,
-- or the account is linked to no user.
create function account_revoked_at(p_clinic uuid, p_account uuid) returns timestamptz
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select max(c.result_at)
    from public.commands c
    where c.clinic_id = p_clinic and c.target_kind = 'account'
      and c.action = 'account.revoke_sessions' and c.result_status = 'succeeded'
      and c.target_id = (select a.user_id::text from public.identity_accounts a
                         where a.id = p_account and a.clinic_id = p_clinic)
  $$;

-- Turns one signal into an alert, or into a repeat of one. Called only by
-- connector_account_signals (through account_signal_submit), which holds the
-- clinic's audit lock. Returns
--   'none'      the facts are not a signal (account_signal_severity is null)
--   'rejected'  the kind, key or detail is not acceptable
--   'repeat'    counted on the alert of the same account, kind and dedup key
--               created in the last 24 hours that a person has not ended
--   'capped'    it would be a new alert and the allowance it draws on is
--               used up; nothing is written (the caller keeps it for later)
--   'new'       a new alert
--
-- ONE INCIDENT, ONE ALERT. A signal is a repeat of the open alert with its
-- key, with four exceptions, each a new alert that is decided afresh:
--   * the account's sessions were revoked (account_revoked_at) after that
--     alert's signal and before this one: what comes after a revocation is
--     not what the revocation answered;
--   * that alert is contained and this signal is from after its result (the
--     same rule, for an alert that joined a revocation);
--   * that alert's own revocation FAILED and this signal is from after the
--     failure, once: not if another alert with this key already failed in
--     the last 24 hours;
--   * that alert's response was PAUSED by the hourly limit on accounts acted
--     on (pause_and_escalate, the blast radius) and this signal is from after
--     that limit's window (one hour from the pause) has passed, once: not if
--     another alert with this key was already paused in the last 24 hours.
--     The pause is a rate limit, not a person's or a rule's decision about
--     this account.
--   A response that was denied (kill switch), recorded only (shadow mode),
--   refused, simulated or cancelled is NOT tried again: later signals are
--   counted on the open alert, which a person has to end.
--
-- CORRELATION. A signal that is low or medium by the policy table
-- (account_signal_severity), and that would be a NEW alert, becomes high
-- when another alert exists that
--   * is about the same account and of a DIFFERENT kind,
--   * takes part in correlation, as this signal must
--     (account_signal_correlates: not a baseline finding, not "too large to
--     read"),
--   * has not been dismissed by a person,
--   * has its signal time within 24 hours of this signal's, before or after
--     (the two are read by different requests, in either order),
--   * was not raised from the same sign-in as this signal (p_signin,
--     alerts.signin_id), and is not the other half of ONE EVENT
--     (account_signals_one_event): a medium verdict of Microsoft's and a
--     travel alert about the same country within the travel window, judged
--     on the first and the latest detail of that alert. One session writes
--     several sign-in records, and Microsoft may rate any of them: a new
--     country that Microsoft also rates medium is one event that two rules
--     noticed, not two signals, and
--   * has not already been used with an alert of this signal's kind: one
--     pair of alerts leads to one high alert and so to one revocation. The
--     exception is a pair whose revocation failed.
-- The newest such alert is taken. Its kind is written into this alert's
-- detail as correlated_with and its id into correlated_alert_id; the
-- severity is then the policy table's. Only the later alert of the two (the
-- one being raised) changes: the earlier one stays as it was recorded. A
-- repeat is never correlated; it only counts.
--
-- THE CAP. A new alert that is high or critical draws on the urgent
-- allowance (clinic and account), any other on the general one; the two do
-- not touch.
--
-- The audit entry holds ids, kind, severity and sizes, never a detail value.
create function account_signal_raise(p_clinic uuid, p_account uuid, p_kind text, p_detail jsonb,
                                     p_dedup_key text, p_signal_at timestamptz, p_signin text default null)
  returns text
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_order constant text[] := array['low', 'medium', 'high', 'critical'];
  -- The window of the policy engine's limit on accounts acted on
  -- automatically (DEFAULT_LIMITS.windowMs, packages/policy-engine).
  c_pause_window constant interval := interval '1 hour';
  -- Never the caller's word.
  v_detail jsonb := p_detail - 'correlated_with';
  v_signin text := case when p_signin ~ '^[A-Za-z0-9-]{1,64}$' then p_signin end;
  v_outcome text;
  v_responded timestamptz;
  v_severity text;
  v_alert uuid;
  v_was text;
  v_status text;
  v_signal timestamptz;
  v_result text;
  v_result_at timestamptz;
  v_revoked timestamptz;
  v_partner uuid;
  v_partner_kind text;
  v_window interval;
  v_urgent boolean;
  v_limit integer;
  v_account_limit integer;
  v_urgent_limit integer;
  v_urgent_account_limit integer;
  v_recent bigint;
  v_recent_account bigint;
  v_count integer;
  v_repeat boolean := false;
begin
  v_severity := public.account_signal_severity(p_kind, v_detail);
  if v_severity is null then
    return 'none';
  end if;
  if not coalesce(public.alert_account_kind_known(p_kind), false)
     or not coalesce(public.alert_dedup_key_ok(p_dedup_key), false)
     or p_signal_at is null
     or not public.alert_detail_ok(p_kind, v_detail)
     or octet_length(v_detail::text) > 4000 then
    return 'rejected';
  end if;

  select a.id, a.severity, a.status, a.signal_at, a.response_result, a.response_result_at,
         a.response_outcome, a.responded_at
    into v_alert, v_was, v_status, v_signal, v_result, v_result_at, v_outcome, v_responded
    from public.alerts a
    where a.account_id = p_account and a.clinic_id = p_clinic
      and a.kind = p_kind and a.dedup_key = p_dedup_key
      and a.created_at > now() - interval '24 hours'
      and a.status not in ('dismissed', 'closed')
    order by a.created_at desc, a.id desc limit 1
    for update;
  if found then
    v_revoked := public.account_revoked_at(p_clinic, p_account);
    if (v_revoked is not null and v_signal <= v_revoked and p_signal_at > v_revoked)
       or (v_status = 'contained' and p_signal_at > v_result_at)
       or (v_result = 'failed' and p_signal_at > v_result_at
           and not exists (
             select from public.alerts b
             where b.account_id = p_account and b.clinic_id = p_clinic
               and b.kind = p_kind and b.dedup_key = p_dedup_key and b.id <> v_alert
               and b.created_at > now() - interval '24 hours' and b.response_result = 'failed'))
       or (v_outcome = 'pause_and_escalate' and p_signal_at > v_responded + c_pause_window
           and not exists (
             select from public.alerts b
             where b.account_id = p_account and b.clinic_id = p_clinic
               and b.kind = p_kind and b.dedup_key = p_dedup_key and b.id <> v_alert
               and b.created_at > now() - interval '24 hours'
               and b.response_outcome = 'pause_and_escalate')) then
      v_alert := null;
    end if;
  end if;
  v_repeat := v_alert is not null;

  if v_repeat then
    if array_position(c_order, v_severity) < array_position(c_order, v_was) then
      v_severity := v_was;
    end if;
    update public.alerts a
      set report_count = a.report_count + 1, last_reported_at = now(), severity = v_severity,
          last_detail = v_detail
      where a.id = v_alert
      returning a.report_count into v_count;
  else
    if v_severity in ('low', 'medium') and public.account_signal_correlates(p_kind, v_detail) then
      select make_interval(mins => s.account_travel_window_minutes) into v_window from public.platform_settings s;
      select b.id, b.kind into v_partner, v_partner_kind
        from public.alerts b
        where b.clinic_id = p_clinic and b.account_id = p_account and b.kind <> p_kind
          and b.status <> 'dismissed'
          and b.signal_at between p_signal_at - interval '24 hours' and p_signal_at + interval '24 hours'
          and public.account_signal_correlates(b.kind, b.detail)
          -- One sign-in is one event, whichever rules noticed it.
          and (v_signin is null or b.signin_id is distinct from v_signin)
          -- Nor is a new country that Microsoft also rates medium, whichever
          -- record of the session carries the verdict.
          and not public.account_signals_one_event(p_kind, v_detail, b.kind, b.detail, v_window)
          and not (b.last_detail is not null
                   and public.account_signals_one_event(p_kind, v_detail, b.kind, b.last_detail, v_window))
          -- One pair, one high alert: not when b already raised an alert of
          -- this kind, or was itself raised by one, unless that revocation failed.
          and not exists (
            select from public.alerts x
            where x.correlated_alert_id = b.id and x.kind = p_kind
              and x.response_result is distinct from 'failed')
          and not (b.correlated_alert_id is not null and b.response_result is distinct from 'failed'
                   and exists (select from public.alerts y
                               where y.id = b.correlated_alert_id and y.kind = p_kind))
        order by b.signal_at desc, b.id desc limit 1;
      if found then
        v_detail := v_detail || jsonb_build_object('correlated_with', v_partner_kind);
        v_severity := public.account_signal_severity(p_kind, v_detail);
      end if;
    end if;

    v_urgent := v_severity in ('high', 'critical');
    select s.account_alerts_per_clinic_per_hour, s.account_alerts_per_account_per_hour,
           s.account_urgent_alerts_per_clinic_per_hour, s.account_urgent_alerts_per_account_per_hour
      into v_limit, v_account_limit, v_urgent_limit, v_urgent_account_limit
      from public.platform_settings s;
    select count(*), count(*) filter (where a.account_id = p_account)
      into v_recent, v_recent_account
      from public.alerts a
      where a.clinic_id = p_clinic and a.account_id is not null
        and a.created_at > now() - interval '1 hour'
        and (a.severity in ('high', 'critical')) = v_urgent;
    if (v_recent >= case when v_urgent then v_urgent_limit else v_limit end
        or v_recent_account >= case when v_urgent then v_urgent_account_limit else v_account_limit end) then
      return 'capped';
    end if;
    insert into public.alerts (clinic_id, account_id, kind, severity, detail, dedup_key, signal_at,
                               correlated_alert_id, signin_id)
      values (p_clinic, p_account, p_kind, v_severity, v_detail, p_dedup_key,
              least(p_signal_at, clock_timestamp()), v_partner, v_signin)
      returning alerts.id, alerts.report_count into v_alert, v_count;
  end if;

  insert into public.audit_log (clinic_id, actor, event, detail)
    values (p_clinic, 'connector', 'alert.reported',
            jsonb_build_object('alert_id', v_alert, 'account_id', p_account, 'kind', p_kind,
                               'severity', v_severity, 'repeat', v_repeat, 'report_count', v_count,
                               'correlated_alert_id', v_partner,
                               'detail_members', (select count(*) from jsonb_object_keys(v_detail)),
                               'detail_bytes', octet_length(v_detail::text)));
  return case when v_repeat then 'repeat' else 'new' end;
end $$;

-- account_signal_raise for a signal that cannot be read again (a sign-in):
-- when the allowance refuses it, it is kept in account_signals_pending and
-- 'pending' is returned; 'dropped' when that table is full for the clinic.
create function account_signal_submit(p_clinic uuid, p_account uuid, p_kind text, p_detail jsonb,
                                      p_dedup_key text, p_signal_at timestamptz, p_signin text)
  returns text
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_outcome text;
begin
  v_outcome := public.account_signal_raise(p_clinic, p_account, p_kind, p_detail, p_dedup_key, p_signal_at, p_signin);
  if v_outcome <> 'capped' then
    return v_outcome;
  end if;
  if (select count(*) from public.account_signals_pending q where q.clinic_id = p_clinic) >= 500 then
    return 'dropped';
  end if;
  insert into public.account_signals_pending (clinic_id, account_id, kind, detail, dedup_key, signal_at, signin_id)
    values (p_clinic, p_account, p_kind, p_detail - 'correlated_with', p_dedup_key, p_signal_at,
            case when p_signin ~ '^[A-Za-z0-9-]{1,64}$' then p_signin end)
    on conflict on constraint account_signals_pending_once do nothing;
  return 'pending';
end $$;

-- Judges one successful sign-in. Called only by connector_account_signals,
-- under the clinic's audit lock. Returns what became of it, one word per
-- thing that happened: 'unknown' (no such account yet: not recorded, so it
-- is judged when read again after the next sync), 'seen' (judged before at
-- this risk or a worse one), or the outcomes of account_signal_submit.
--
-- Microsoft's verdict (account.risky_signin) is judged the first time the
-- sign-in is read, and again whenever it is read with a WORSE verdict than
-- it was judged at.
--
-- The travel rule (account.impossible_travel) is judged once per sign-in,
-- the first time, and only for a sign-in with a country:
--   * no established history (see account_signin_countries): the country is
--     learned, nothing is raised;
--   * a country that is new for the account (never seen, or not for 30
--     days) while a sign-in from another country lies within
--     account_travel_window_minutes of it, before or after: one signal about
--     the new country, which becomes suspect. Both countries of the pair
--     are marked, so the same novelty is not raised a second time when the
--     other sign-in is read;
--   * a known, trusted country while another country that was new within
--     the window has not been raised yet (the new sign-in was read first):
--     the same signal, about that other country;
--   * a suspect country, after the account's sessions were revoked later
--     than the country became suspect: a signal with after_revocation. The
--     person who was signed out is back from the place the alert was about;
--   * anything else (a new country hours away from the last sign-in, a
--     country in use): recorded as history, nothing raised.
create function account_signin_judge(p_integration uuid, p_clinic uuid, p_id text, p_account text,
                                     p_at timestamptz, p_country text, p_city text, p_ip text, p_app text,
                                     p_risk_level text, p_risk_state text, p_now timestamptz)
  returns text[]
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_stamp constant text := 'YYYY-MM-DD"T"HH24:MI:SS"Z"';
  c_levels constant text[] := array['none', 'low', 'medium', 'high', 'hidden', 'unknown'];
  c_states constant text[] := array['none', 'confirmedSafe', 'remediated', 'dismissed', 'atRisk',
                                    'confirmedCompromised', 'unknown'];
  v_out text[] := '{}';
  v_account uuid;
  v_country text := case when p_country ~ '^[A-Z]{2}$' then p_country end;
  v_rank smallint;
  v_seen smallint;
  v_first boolean;
  v_detail jsonb;
  v_travel jsonb;
  v_window interval;
  v_history interval;
  v_established boolean;
  v_known boolean;
  v_flag boolean := false;
  v_revoked timestamptz;
  v_k record;
  v_other record;
begin
  select a.id into v_account from public.identity_accounts a
    where a.clinic_id = p_clinic and a.provider = 'microsoft365' and a.external_id = lower(p_account)
      and a.removed_at is null;
  if not found then
    return array['unknown'];
  end if;

  v_rank := case when p_risk_state = 'confirmedCompromised' then 3
                 when p_risk_state = 'atRisk' and p_risk_level = 'high' then 2
                 when p_risk_state = 'atRisk' and p_risk_level = 'medium' then 1
                 else 0 end;
  select s.risk_rank into v_seen from public.account_signins_seen s
    where s.integration_id = p_integration and s.signin_id = p_id
    for update;
  v_first := not found;
  if v_first then
    insert into public.account_signins_seen (integration_id, clinic_id, signin_id, created_at, risk_rank)
      values (p_integration, p_clinic, p_id, p_at, v_rank);
  elsif v_seen >= v_rank then
    return array['seen'];
  else
    update public.account_signins_seen s set risk_rank = v_rank
      where s.integration_id = p_integration and s.signin_id = p_id;
  end if;

  v_travel := jsonb_strip_nulls(jsonb_build_object(
    'country', v_country,
    'city', public.alert_text_clean(p_city, 128),
    'ip', case when p_ip ~ '^[0-9A-Fa-f.:]{2,45}$' then p_ip end,
    'app', public.alert_text_clean(p_app, 256),
    'at', to_char(p_at at time zone 'UTC', c_stamp)));
  v_detail := v_travel || jsonb_strip_nulls(jsonb_build_object(
    'risk_level', case when p_risk_level = any (c_levels) then p_risk_level end,
    'risk_state', case when p_risk_state = any (c_states) then p_risk_state end));

  if v_rank > 0 then
    v_out := v_out || public.account_signal_submit(p_clinic, v_account, 'account.risky_signin', v_detail,
                                                   'signin', p_at, p_id);
  end if;
  if not v_first or v_country is null then
    return v_out;
  end if;

  select make_interval(mins => s.account_travel_window_minutes), make_interval(days => s.account_travel_history_days)
    into v_window, v_history from public.platform_settings s;
  v_established := exists (
    select from public.account_signin_countries k
    where k.account_id = v_account and k.suspect_at is null and k.first_seen_at <= p_at - v_history);
  select k.last_seen_at, k.suspect_at into v_k from public.account_signin_countries k
    where k.account_id = v_account and k.country = v_country
    for update;
  v_known := found and v_k.last_seen_at >= p_at - interval '30 days';

  if v_known and v_k.suspect_at is not null then
    v_revoked := public.account_revoked_at(p_clinic, v_account);
    if v_revoked >= v_k.suspect_at and p_at > v_revoked then
      v_out := v_out || public.account_signal_submit(
        p_clinic, v_account, 'account.impossible_travel',
        v_travel || jsonb_build_object('after_revocation', 'true'), 'travel:' || v_country, p_at, p_id);
    end if;
    update public.account_signin_countries k set last_seen_at = greatest(k.last_seen_at, p_at)
      where k.account_id = v_account and k.country = v_country;
  elsif v_known then
    if v_established then
      -- Known here, while a country that was new turned up within the
      -- window and has not been raised yet (the new sign-in was read first).
      select k.country, k.novel_at as at, k.novel_signin as signin into v_other from public.account_signin_countries k
        where k.account_id = v_account and k.country <> v_country
          and k.novel_at between p_at - v_window and p_at + v_window
          and k.flagged_at is null and k.suspect_at is null
        order by k.novel_at desc, k.country collate "C" limit 1
        for update;
      if found then
        v_out := v_out || public.account_signal_submit(
          p_clinic, v_account, 'account.impossible_travel',
          jsonb_build_object(
            'country', v_other.country, 'at', to_char(v_other.at at time zone 'UTC', c_stamp),
            'other_country', v_country, 'other_at', to_char(p_at at time zone 'UTC', c_stamp)),
          -- The alert is about the other country: it comes from the sign-in that was new there.
          'travel:' || v_other.country, greatest(v_other.at, p_at), coalesce(v_other.signin, p_id));
        update public.account_signin_countries k set flagged_at = p_now, suspect_at = p_now
          where k.account_id = v_account and k.country = v_other.country;
      end if;
    end if;
    update public.account_signin_countries k set last_seen_at = greatest(k.last_seen_at, p_at)
      where k.account_id = v_account and k.country = v_country;
  else
    if v_established then
      -- New here, while the account was somewhere else within the window.
      select k.country, k.last_seen_at as at into v_other from public.account_signin_countries k
        where k.account_id = v_account and k.country <> v_country
          and k.last_seen_at between p_at - v_window and p_at + v_window
        order by k.last_seen_at desc, k.country collate "C" limit 1
        for update;
      if found then
        v_flag := true;
        v_out := v_out || public.account_signal_submit(
          p_clinic, v_account, 'account.impossible_travel',
          v_travel || jsonb_build_object('other_country', v_other.country,
                                         'other_at', to_char(v_other.at at time zone 'UTC', c_stamp)),
          'travel:' || v_country, p_at, p_id);
        -- The pair is raised: the other half of it is not raised again.
        update public.account_signin_countries k set flagged_at = p_now
          where k.account_id = v_account and k.country = v_other.country
            and k.novel_at is not null and k.flagged_at is null;
      end if;
    end if;
    insert into public.account_signin_countries as k
        (account_id, clinic_id, country, first_seen_at, last_seen_at, novel_at, novel_signin, flagged_at, suspect_at)
      values (v_account, p_clinic, v_country, p_at, p_at, case when v_established then p_at end,
              case when v_established then p_id end,
              case when v_flag then p_now end, case when v_flag then p_now end)
      on conflict (account_id, country) do update
        set last_seen_at = greatest(k.last_seen_at, excluded.last_seen_at),
            novel_at = excluded.novel_at, novel_signin = excluded.novel_signin,
            flagged_at = excluded.flagged_at, suspect_at = excluded.suspect_at;
    delete from public.account_signin_countries k
      where k.account_id = v_account
        and k.country in (select o.country from public.account_signin_countries o
                          where o.account_id = v_account
                          order by o.last_seen_at desc, o.country collate "C" offset 64);
  end if;
  return v_out;
end $$;

-- How long one signal waits after a reading, in seconds.
--   error        the poll interval doubled per failure in a row, an hour at most
--   unavailable  three intervals, an hour at most (a consent given later is
--                noticed within that time)
--   ok           one interval; p_soon (there is more to read at once: the
--                sign-in cursor is catching up) half a minute at most
-- and never less than Microsoft asked for (p_retry).
create function account_signal_wait(p_state text, p_failures integer, p_interval integer, p_retry integer,
                                    p_soon boolean)
  returns integer
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select greatest(
      case p_state
        when 'error' then least(3600, p_interval * (2 ^ least(greatest(p_failures, 1) - 1, 10))::integer)
        when 'unavailable' then least(3600, p_interval * 3)
        else case when p_soon then least(p_interval, 30) else p_interval end
      end, coalesce(p_retry, 0))
  $$;

-- A time the connector sent, or null when it is not one. The pattern the
-- callers check first admits "2026-99-99T00:00:00Z"; a plain cast of that
-- would raise and fail the whole batch for one bad row.
create function account_time(p text) returns timestamptz
  language plpgsql stable set search_path = pg_catalog, pg_temp
  as $$
begin
  return p::timestamptz;
exception when others then
  return null;
end $$;

-- Are two signals of one account ONE EVENT seen by two rules? Yes when one is
-- Microsoft's MEDIUM verdict on a sign-in (account.risky_signin, at risk,
-- medium) and the other a travel alert (account.impossible_travel) about the
-- same country, and the two sign-ins lie within the travel window of each
-- other. A VPN or a trip gives a new country, and Microsoft rates sign-ins
-- from an unfamiliar place medium for the same reason; one session writes
-- several sign-in records and the verdict may be on any of them. Such a pair
-- never correlates (account_signal_raise), in either order. A high or
-- confirmed-compromised verdict is not part of this: it acts alone.
create function account_signals_one_event(p_kind text, p_detail jsonb, p_other_kind text, p_other_detail jsonb,
                                          p_window interval)
  returns boolean
  language sql stable set search_path = pg_catalog, pg_temp
  as $$
    select coalesce((
      select r.d->>'risk_state' = 'atRisk' and r.d->>'risk_level' = 'medium'
             and r.d->>'country' = t.d->>'country'
             and public.account_time(r.d->>'at')
                 between public.account_time(t.d->>'at') - p_window and public.account_time(t.d->>'at') + p_window
      from (select case when p_kind = 'account.risky_signin' then p_detail else p_other_detail end as d) r,
           (select case when p_kind = 'account.impossible_travel' then p_detail else p_other_detail end as d) t
      where (p_kind = 'account.risky_signin' and p_other_kind = 'account.impossible_travel')
         or (p_kind = 'account.impossible_travel' and p_other_kind = 'account.risky_signin')), false)
  $$;

-- 5. Connector surface ------------------------------------------------------------------------------

-- The links that are due for a reading, longest overdue first, each claimed
-- for two minutes so that two connector processes do not read one tenant at
-- once. A link gets its cursor the first time it is seen here, starting NOW
-- (signins_start): nothing from before monitoring began is ever asked for. A
-- cursor made for another tenant (the clinic moved) starts again the same way.
-- Each row tells the connector what to read and nothing more:
--   signins_due, risk_due, rules_due, grants_due
--                  which of the four readings are due now (each has its own
--                  schedule)
--   signins_from   read sign-ins from this time: TWO HOURS before the
--                  newest one read (Microsoft's sign-in log fills in late and
--                  out of order; what was judged is remembered by id), or
--                  exactly from it while catching up. Never more than 7 days
--                  back: after an outage longer than that the connector's
--                  reading starts 7 days ago, and connector_account_signals
--                  records the stretch that was not read. Never before
--                  signins_start
--   risk_from      read the risky sign-ins from this time: 48 hours back,
--                  not before signins_start
--   rule_accounts  the directory ids of the next p_rule_accounts enabled
--                  member accounts whose inbox rules are due, longest wait
--                  first; empty unless rules_due. A mailbox Microsoft
--                  throttled with a wait of its own (rules_checked_at in
--                  the future) is passed over until that time
-- Writes no audit entry and takes no audit lock; it locks cursor rows only.
create function connector_account_polls_due(p_limit integer, p_rule_accounts integer default 25)
  returns table (integration_id uuid, clinic_id uuid, tenant_id uuid,
                 signins_due boolean, signins_from timestamptz, risk_due boolean, risk_from timestamptz,
                 rules_due boolean, rule_accounts text[], grants_due boolean)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_claim constant interval := interval '2 minutes';
  c_overlap constant interval := interval '2 hours';
  c_reach constant interval := interval '7 days';
  c_risk constant interval := interval '48 hours';
  r record;
begin
  insert into public.account_signal_cursors as k (integration_id, clinic_id, tenant_id, signins_start, signins_after)
    select i.id, i.clinic_id, i.tenant_id, now(), now()
    from public.integrations i
    where i.kind = 'microsoft365' and i.status in ('connected', 'error') and i.tenant_id is not null
    on conflict on constraint account_signal_cursors_pkey do nothing;

  for r in
    select k.integration_id as iid, i.clinic_id as cid, i.tenant_id as tenant, k.tenant_id as was
    from public.account_signal_cursors k
    join public.integrations i on i.id = k.integration_id
    where i.kind = 'microsoft365' and i.status in ('connected', 'error') and i.tenant_id is not null
      and k.next_poll_at <= now() and (k.claimed_until is null or k.claimed_until <= now())
    order by k.next_poll_at, k.integration_id
    limit least(greatest(coalesce(p_limit, 1), 1), 64)
    for update of k skip locked
  loop
    if r.was <> r.tenant then
      update public.account_signal_cursors k
        set tenant_id = r.tenant, signins_start = now(), signins_after = now(), signins_caught_up = true,
            signins_gap_from = null, signins_gap_to = null, signins_gap_at = null,
            grants_baselined_at = null, rules_partial = 0,
            signins_state = 'pending', risk_state = 'pending', rules_state = 'pending', grants_state = 'pending',
            signins_failures = 0, risk_failures = 0, rules_failures = 0, grants_failures = 0,
            signins_next_at = now(), risk_next_at = now(), rules_next_at = now(), grants_next_at = now(),
            signins_error = null, risk_error = null, rules_error = null, grants_error = null,
            failures = 0, last_error = null
        where k.integration_id = r.iid;
      delete from public.account_signins_seen s where s.integration_id = r.iid;
    end if;
    update public.account_signal_cursors k set claimed_until = now() + c_claim
      where k.integration_id = r.iid
      returning k.signins_next_at <= now(), k.risk_next_at <= now(), k.rules_next_at <= now(),
                k.grants_next_at <= now(),
                greatest(case when k.signins_caught_up then k.signins_after - c_overlap else k.signins_after end,
                         now() - c_reach, k.signins_start),
                greatest(now() - c_risk, k.signins_start)
      into signins_due, risk_due, rules_due, grants_due, signins_from, risk_from;
    integration_id := r.iid;
    clinic_id := r.cid;
    tenant_id := r.tenant;
    rule_accounts := case when rules_due then array(
      select a.external_id
      from public.identity_accounts a
      left join public.account_signal_state s on s.account_id = a.id
      where a.clinic_id = r.cid and a.provider = 'microsoft365' and a.removed_at is null
        and a.enabled and a.user_type = 'member'
        and (s.rules_checked_at is null or s.rules_checked_at <= now())
      order by s.rules_checked_at asc nulls first, a.external_id collate "C"
      limit least(greatest(coalesce(p_rule_accounts, 25), 0), 100)) else '{}'::text[] end;
    return next;
  end loop;
end $$;

-- Stores one reading of one tenant. p_batch:
--   admins   array of directory ids that hold a privileged role now. Each
--            stored account among them is marked an administrator before
--            anything below is judged. The flag is only ever raised here; a
--            directory sync lowers it
--   signins  {state, error, complete, from, rows: [{id, account, at, country,
--            city, ip, app, risk_level, risk_state}]}: successful sign-ins
--            from `from` on (the signins_from the connector was given),
--            oldest first, at most 500
--   risk     {state, error, rows: [the same]}: the sign-ins of the last 48
--            hours that Microsoft rates risky now, at most 200
--   rules    {state, error, attempted: [account ids, in the order they go
--            to the back of the queue], read: [account ids],
--            partial: [account ids], throttled: [{account, seconds}],
--            rows: [{account, fingerprint, name,
--            actions, forward_domains, matched_words, oversize, all_mail}]}: the inbox
--            rules worth reporting, at most 200, of the accounts whose rules
--            were read to the end (read) or only part of the way (partial).
--            throttled: mailboxes whose own request Microsoft answered with
--            a wait (429 and Retry-After). Such a mailbox is not asked again
--            for that long, AN HOUR AT MOST; the wait is that mailbox's and
--            touches no schedule
--   grants   {state, error, complete, rows: [{account, fingerprint,
--            app_name, app_id, scopes, consent_type}]}: the consents worth
--            reporting, at most 200
--   retry_after_seconds
--            Microsoft asked, on a request about the whole tenant, to be
--            left alone for this long (a day at most): none of the four is
--            read again before that
-- state is ok, unavailable (Microsoft refused) or error. A reading that was
-- not due or not attempted is left out: its state and schedule stay. One
-- reading failing does not stop the others: each has its own failures and
-- its own next time (account_signal_wait).
--
-- What it does, under the clinic's audit lock:
--   * signals that an earlier poll could not raise for want of allowance
--     (account_signals_pending) are tried first;
--   * every sign-in is judged by account_signin_judge: once, and again when
--     Microsoft's verdict on it got worse;
--   * a reading of sign-ins that started later than the cursor stood (the
--     cursor was more than 7 days behind) leaves a stretch unread: it is
--     written to the cursor (signins_gap_*) and to the audit log
--     (account_signals.gap);
--   * every rule and consent not reported before is reported once. One found
--     when its account's rules had not yet been read to the end, or before
--     the tenant's consents were, is marked baseline and never goes above
--     medium. Only a mailbox read to the end is baselined;
--   * each becomes an alert through account_signal_raise: deduplicated,
--     correlated, capped. A rule or consent over the cap is tried again at
--     a later poll; a sign-in signal over the cap waits in
--     account_signals_pending;
--   * text is cleaned (alert_text_clean); a member that does not fit its
--     rule is left out rather than failing the batch; and ONE SIGNAL THAT
--     CANNOT BE STORED DOES NOT FAIL THE BATCH: each is judged in its own
--     sub-transaction, and one that raises an error is counted ('failed'),
--     audited (account_signals.rejected) and left for the next reading;
--   * the cursor and the schedules move on.
-- Returns counts, or null (nothing changed) unless p_integration is a live
-- link to p_tenant with a cursor for it. Raises CY011 for a batch over the
-- sizes above or over 2 MB.
create function connector_account_signals(p_integration uuid, p_tenant uuid, p_batch jsonb)
  returns jsonb
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_guid constant text := '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$';
  c_time constant text := '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$';
  c_actions constant text := '^(forward|forward_as_attachment|redirect|delete|permanent_delete|mark_read|move_hidden|move)(,(forward|forward_as_attachment|redirect|delete|permanent_delete|mark_read|move_hidden|move)){0,7}$';
  -- Errors that are about the transaction or the server, not about one row.
  c_fatal constant text[] := array['08', '25', '40', '53', '54', '55', '57', '58', 'XX'];
  v_clinic uuid;
  v_now timestamptz := clock_timestamp();
  v_cursor public.account_signal_cursors%rowtype;
  v_interval integer;
  v_s jsonb := p_batch->'signins';
  v_k jsonb := p_batch->'risk';
  v_r jsonb := p_batch->'rules';
  v_g jsonb := p_batch->'grants';
  v_s_state text;
  v_k_state text;
  v_r_state text;
  v_g_state text;
  v_after timestamptz;
  v_caught boolean;
  v_from timestamptz;
  v_gap boolean := false;
  v_last timestamptz;
  v_at timestamptz;
  v_detail jsonb;
  v_outs text[];
  v_all text[] := '{}';
  v_outcome text;
  v_obj record;
  v_baseline boolean;
  v_retry integer := 0;
  v_next timestamptz;
  v_state text;
  v_pending bigint;
  n_signins integer := 0;
  n_rules integer := 0;
  n_grants integer := 0;
  n_expired integer := 0;
  n_new integer;
  n_repeat integer;
  n_capped integer;
  n_rejected integer;
  n_unknown integer;
  n_failed integer;
  n_dropped integer;
  r record;
begin
  if p_batch is null or jsonb_typeof(p_batch) <> 'object' or octet_length(p_batch::text) > 2097152
     or (jsonb_typeof(p_batch->'admins') = 'array' and jsonb_array_length(p_batch->'admins') > 20000)
     or (jsonb_typeof(v_s->'rows') = 'array' and jsonb_array_length(v_s->'rows') > 500)
     or (jsonb_typeof(v_k->'rows') = 'array' and jsonb_array_length(v_k->'rows') > 200)
     or (jsonb_typeof(v_r->'rows') = 'array' and jsonb_array_length(v_r->'rows') > 200)
     or (jsonb_typeof(v_r->'attempted') = 'array' and jsonb_array_length(v_r->'attempted') > 100)
     or (jsonb_typeof(v_r->'throttled') = 'array' and jsonb_array_length(v_r->'throttled') > 100)
     or (jsonb_typeof(v_r->'read') = 'array' and jsonb_array_length(v_r->'read') > 100)
     or (jsonb_typeof(v_r->'partial') = 'array' and jsonb_array_length(v_r->'partial') > 100)
     or (jsonb_typeof(v_g->'rows') = 'array' and jsonb_array_length(v_g->'rows') > 200) then
    raise exception 'signal batch too large' using errcode = 'CY011';
  end if;
  v_s_state := case when v_s->>'state' in ('ok', 'unavailable', 'error') then v_s->>'state' end;
  v_k_state := case when v_k->>'state' in ('ok', 'unavailable', 'error') then v_k->>'state' end;
  v_r_state := case when v_r->>'state' in ('ok', 'unavailable', 'error') then v_r->>'state' end;
  v_g_state := case when v_g->>'state' in ('ok', 'unavailable', 'error') then v_g->>'state' end;

  -- The audit chain lock first, then rows, as everywhere (see connector_store_sync).
  select i.clinic_id into v_clinic from public.integrations i where i.id = p_integration;
  if not found then
    return null;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));
  perform 1 from public.integrations i
    where i.id = p_integration and i.kind = 'microsoft365' and i.tenant_id = p_tenant
      and i.status in ('connected', 'error')
    for update;
  if not found then
    return null;
  end if;
  select * into v_cursor from public.account_signal_cursors k
    where k.integration_id = p_integration and k.tenant_id = p_tenant
    for update;
  if not found then
    return null;
  end if;
  select s.account_poll_interval_seconds into v_interval from public.platform_settings s;
  v_after := v_cursor.signins_after;
  v_caught := v_cursor.signins_caught_up;

  -- Administrators first: nothing below may lead to an action on one.
  if jsonb_typeof(p_batch->'admins') = 'array' then
    update public.identity_accounts a set is_admin = true
      where a.clinic_id = v_clinic and a.provider = 'microsoft365' and not a.is_admin
        and a.external_id in (select lower(x.id) from jsonb_array_elements_text(p_batch->'admins') as x(id)
                              where x.id ~ c_guid);
  end if;

  -- What waited for room, most serious first, then oldest.
  for r in
    select q.id, q.account_id, q.kind, q.detail, q.dedup_key, q.signal_at, q.signin_id,
           q.queued_at < v_now - interval '7 days' as expired
    from public.account_signals_pending q
    where q.clinic_id = v_clinic
    order by array_position(array['critical', 'high', 'medium', 'low'],
                            public.account_signal_severity(q.kind, q.detail)),
             q.queued_at, q.id
    limit 500
    for update of q
  loop
    if r.expired then
      delete from public.account_signals_pending q where q.id = r.id;
      n_expired := n_expired + 1;
      continue;
    end if;
    begin
      v_outcome := public.account_signal_raise(v_clinic, r.account_id, r.kind, r.detail, r.dedup_key, r.signal_at,
                                               r.signin_id);
    exception when others then
      get stacked diagnostics v_state = returned_sqlstate;
      if left(v_state, 2) = any (c_fatal) then
        raise;
      end if;
      v_outcome := 'failed';
    end;
    if v_outcome <> 'capped' then
      delete from public.account_signals_pending q where q.id = r.id;
      v_all := v_all || v_outcome;
    end if;
  end loop;

  -- Sign-ins, oldest first.
  if v_s_state in ('ok', 'error') and jsonb_typeof(v_s->'rows') = 'array' then
    for r in
      select y.* from (
        select x.id, x.account, public.account_time(x.at) as at, x.country, x.city, x.ip, x.app,
               x.risk_level, x.risk_state
        from jsonb_to_recordset(v_s->'rows') as x(
               id text, account text, at text, country text, city text, ip text, app text,
               risk_level text, risk_state text)
        where x.id ~ '^[A-Za-z0-9-]{1,64}$' and x.at ~ c_time and x.account ~ c_guid) y
      where y.at is not null
      order by y.at, y.id collate "C"
    loop
      n_signins := n_signins + 1;
      v_at := least(r.at, v_now);
      v_last := greatest(coalesce(v_last, v_at), v_at);
      begin
        v_outs := public.account_signin_judge(p_integration, v_clinic, r.id, r.account, v_at, r.country,
                                              r.city, r.ip, r.app, r.risk_level, r.risk_state, v_now);
      exception when others then
        get stacked diagnostics v_state = returned_sqlstate;
        if left(v_state, 2) = any (c_fatal) then
          raise;
        end if;
        v_outs := array['failed'];
      end;
      v_all := v_all || v_outs;
    end loop;

    -- A reading that began later than the cursor stood left a stretch unread.
    v_from := case when v_s->>'from' ~ c_time then public.account_time(v_s->>'from') end;
    if v_s_state = 'ok' and v_from is not null and v_from <= v_now
       and v_from > v_cursor.signins_after + interval '1 second' then
      v_gap := true;
      v_after := v_from;
    end if;
    if v_last is not null then
      v_after := greatest(v_after, v_last);
    end if;
    if v_s_state = 'ok' and v_s->'complete' = 'true'::jsonb then
      v_caught := true;
    else
      if v_last is not null then
        -- Cut short: the rows are a prefix, oldest first, of what was asked
        -- for, so the next reading starts at the last of them. After a
        -- reading that reached back over the overlap this moves the cursor
        -- back; it never skips what was not read.
        v_after := v_last;
      end if;
      if v_s_state = 'ok' and not v_cursor.signins_caught_up and not v_gap
         and v_after <= v_cursor.signins_after then
        -- A whole reading at one instant and still not at its end: step over
        -- that second rather than read it for ever.
        v_after := v_cursor.signins_after + interval '1 second';
      end if;
      -- With nothing read (an error on the first page) the cursor stays as it was.
      v_caught := v_last is null and v_cursor.signins_caught_up and not v_gap;
    end if;
    if v_gap then
      insert into public.audit_log (clinic_id, actor, event, detail)
        values (v_clinic, 'connector', 'account_signals.gap',
                jsonb_build_object('integration_id', p_integration, 'signal', 'signins',
                                   'from', v_cursor.signins_after, 'to', v_from,
                                   'seconds', round(extract(epoch from v_from - v_cursor.signins_after))));
    end if;
  end if;

  -- The sign-ins Microsoft rates risky now: judged again when the verdict got worse.
  if v_k_state in ('ok', 'error') and jsonb_typeof(v_k->'rows') = 'array' then
    for r in
      select y.* from (
        select x.id, x.account, public.account_time(x.at) as at, x.country, x.city, x.ip, x.app,
               x.risk_level, x.risk_state
        from jsonb_to_recordset(v_k->'rows') as x(
               id text, account text, at text, country text, city text, ip text, app text,
               risk_level text, risk_state text)
        where x.id ~ '^[A-Za-z0-9-]{1,64}$' and x.at ~ c_time and x.account ~ c_guid) y
      where y.at is not null
      order by y.at, y.id collate "C"
    loop
      n_signins := n_signins + 1;
      begin
        v_outs := public.account_signin_judge(p_integration, v_clinic, r.id, r.account, least(r.at, v_now),
                                              r.country, r.city, r.ip, r.app, r.risk_level, r.risk_state, v_now);
      exception when others then
        get stacked diagnostics v_state = returned_sqlstate;
        if left(v_state, 2) = any (c_fatal) then
          raise;
        end if;
        v_outs := array['failed'];
      end;
      v_all := v_all || v_outs;
    end loop;
  end if;
  delete from public.account_signins_seen s
    where s.integration_id = p_integration and s.created_at < least(v_after, v_now) - interval '50 hours';

  -- Inbox rules. Every account that was tried goes to the back of the queue,
  -- in the order the connector lists them (a microsecond apart): it lists
  -- the mailboxes that failed or were cut short last, so that one of those
  -- is not first again at the next reading.
  if v_r_state is not null then
    insert into public.account_signal_state as s (account_id, clinic_id, rules_checked_at)
      select a.id, v_clinic, v_now + x.n * interval '1 microsecond'
      from public.identity_accounts a
      join (select lower(e.id) as id, max(e.n) as n
            from jsonb_array_elements_text(
              case when jsonb_typeof(v_r->'attempted') = 'array' then v_r->'attempted' else '[]'::jsonb end)
              with ordinality as e(id, n)
            where e.id ~ c_guid
            group by lower(e.id)) x on x.id = a.external_id
      where a.clinic_id = v_clinic and a.provider = 'microsoft365'
      on conflict (account_id) do update set rules_checked_at = excluded.rules_checked_at;
    -- A mailbox whose own request Microsoft throttled with a wait is put
    -- that far ahead in the queue, an hour at most: it is not asked before
    -- then (connector_account_polls_due), and nothing else waits for it.
    update public.account_signal_state s
      set rules_checked_at = v_now + make_interval(secs => least(x.seconds, 3600))
      from public.identity_accounts a
      join (select lower(e->>'account') as id, max((e->>'seconds')::integer) as seconds
            from jsonb_array_elements(
              case when jsonb_typeof(v_r->'throttled') = 'array' then v_r->'throttled' else '[]'::jsonb end) as e
            where e->>'account' ~ c_guid and e->>'seconds' ~ '^[0-9]{1,6}$'
            group by lower(e->>'account')) x on x.id = a.external_id
      where a.clinic_id = v_clinic and a.provider = 'microsoft365' and s.account_id = a.id and x.seconds > 0;
  end if;
  if v_r_state in ('ok', 'error') then
    for r in
      select a.id as account_id, s.rules_baselined_at is null as baseline, x.fingerprint, x.name, x.actions,
             x.forward_domains, x.matched_words, x.oversize, x.all_mail
      from jsonb_to_recordset(case when jsonb_typeof(v_r->'rows') = 'array' then v_r->'rows' else '[]'::jsonb end)
             as x(account text, fingerprint text, name text, actions text, forward_domains text,
                  matched_words text, oversize text, all_mail text)
      join public.identity_accounts a
        on a.clinic_id = v_clinic and a.provider = 'microsoft365' and a.external_id = lower(x.account)
           and a.removed_at is null
      join public.account_signal_state s on s.account_id = a.id
      where x.fingerprint ~ '^[0-9a-f]{64}$'
        and lower(x.account) in (
          select lower(y.id) from jsonb_array_elements_text(
            case when jsonb_typeof(v_r->'read') = 'array' then v_r->'read' else '[]'::jsonb end
            || case when jsonb_typeof(v_r->'partial') = 'array' then v_r->'partial' else '[]'::jsonb end) as y(id))
      order by a.id, x.fingerprint collate "C"
    loop
      n_rules := n_rules + 1;
      begin
        insert into public.account_seen_objects as o (account_id, clinic_id, kind, fingerprint, baseline, first_seen_at, last_seen_at)
          values (r.account_id, v_clinic, 'rule', r.fingerprint, r.baseline, v_now, v_now)
          on conflict (account_id, kind, fingerprint) do update set last_seen_at = excluded.last_seen_at
          returning o.baseline, o.reported_at, o.first_seen_at into v_obj;
        if v_obj.reported_at is null then
          v_detail := jsonb_strip_nulls(jsonb_build_object(
            'rule_name', public.alert_text_clean(r.name, 256),
            'actions', case when r.actions ~ c_actions then r.actions end,
            'forward_domains', case when r.forward_domains ~ '^[a-z0-9.-]{1,253}(,[a-z0-9.-]{1,253}){0,7}$'
                                    then r.forward_domains end,
            'matched_words', case when r.matched_words ~ '^[a-z0-9 -]{1,32}(,[a-z0-9 -]{1,32}){0,15}$'
                                  then r.matched_words end,
            'oversize', case when r.oversize ~ '^(recipients|conditions|rules)(,(recipients|conditions|rules)){0,2}$'
                             then r.oversize end,
            'all_mail', case when r.all_mail = 'true' then 'true' end,
            'baseline', case when v_obj.baseline then 'true' else 'false' end));
          v_outcome := public.account_signal_raise(v_clinic, r.account_id, 'account.inbox_rule', v_detail,
                                                   'rule:' || left(r.fingerprint, 32), v_obj.first_seen_at);
          v_all := v_all || v_outcome;
          if v_outcome <> 'capped' then
            update public.account_seen_objects o set reported_at = v_now
              where o.account_id = r.account_id and o.kind = 'rule' and o.fingerprint = r.fingerprint;
          end if;
        end if;
      exception when others then
        get stacked diagnostics v_state = returned_sqlstate;
        if left(v_state, 2) = any (c_fatal) then
          raise;
        end if;
        v_all := v_all || 'failed'::text;
      end;
    end loop;
    -- Only a mailbox whose rules were read to the end is baselined.
    update public.account_signal_state s
      set rules_baselined_at = coalesce(s.rules_baselined_at, v_now), rules_partial_at = null
      where s.clinic_id = v_clinic
        and (s.rules_baselined_at is null or s.rules_partial_at is not null)
        and s.account_id in (
          select a.id from public.identity_accounts a
          where a.clinic_id = v_clinic and a.provider = 'microsoft365'
            and a.external_id in (
              select lower(y.id) from jsonb_array_elements_text(
                case when jsonb_typeof(v_r->'read') = 'array' then v_r->'read' else '[]'::jsonb end) as y(id)
              where y.id ~ c_guid));
    update public.account_signal_state s set rules_partial_at = v_now
      where s.clinic_id = v_clinic
        and s.account_id in (
          select a.id from public.identity_accounts a
          where a.clinic_id = v_clinic and a.provider = 'microsoft365'
            and a.external_id in (
              select lower(y.id) from jsonb_array_elements_text(
                case when jsonb_typeof(v_r->'partial') = 'array' then v_r->'partial' else '[]'::jsonb end) as y(id)
              where y.id ~ c_guid));
  end if;

  -- Consents.
  if v_g_state in ('ok', 'error') then
    v_baseline := v_cursor.grants_baselined_at is null;
    for r in
      select a.id as account_id, x.fingerprint, x.app_name, lower(x.app_id) as app_id, x.scopes, x.consent_type
      from jsonb_to_recordset(case when jsonb_typeof(v_g->'rows') = 'array' then v_g->'rows' else '[]'::jsonb end)
             as x(account text, fingerprint text, app_name text, app_id text, scopes text, consent_type text)
      join public.identity_accounts a
        on a.clinic_id = v_clinic and a.provider = 'microsoft365' and a.external_id = lower(x.account)
           and a.removed_at is null
      where x.fingerprint ~ '^[0-9a-f]{64}$'
      order by a.id, x.fingerprint collate "C"
    loop
      n_grants := n_grants + 1;
      begin
        insert into public.account_seen_objects as o (account_id, clinic_id, kind, fingerprint, baseline, first_seen_at, last_seen_at)
          values (r.account_id, v_clinic, 'grant', r.fingerprint, v_baseline, v_now, v_now)
          on conflict (account_id, kind, fingerprint) do update set last_seen_at = excluded.last_seen_at
          returning o.baseline, o.reported_at, o.first_seen_at into v_obj;
        if v_obj.reported_at is null then
          v_detail := jsonb_strip_nulls(jsonb_build_object(
            'app_name', public.alert_text_clean(r.app_name, 256),
            'app_id', case when r.app_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then r.app_id end,
            'scopes', case when r.scopes ~ '^[A-Za-z0-9_.:/-]{1,128}( [A-Za-z0-9_.:/-]{1,128}){0,63}$'
                                and octet_length(r.scopes) <= 2048 then r.scopes end,
            'consent_type', case when r.consent_type = 'Principal' then r.consent_type end,
            'baseline', case when v_obj.baseline then 'true' else 'false' end));
          v_outcome := public.account_signal_raise(v_clinic, r.account_id, 'account.app_consent', v_detail,
                                                   'grant:' || left(r.fingerprint, 32), v_obj.first_seen_at);
          v_all := v_all || v_outcome;
          if v_outcome <> 'capped' then
            update public.account_seen_objects o set reported_at = v_now
              where o.account_id = r.account_id and o.kind = 'grant' and o.fingerprint = r.fingerprint;
          end if;
        end if;
      exception when others then
        get stacked diagnostics v_state = returned_sqlstate;
        if left(v_state, 2) = any (c_fatal) then
          raise;
        end if;
        v_all := v_all || 'failed'::text;
      end;
    end loop;
  end if;

  -- What has not been seen for 90 days is forgotten, and no account keeps
  -- more than 2000 fingerprints.
  delete from public.account_seen_objects o
    where o.clinic_id = v_clinic and o.last_seen_at < v_now - interval '90 days';
  delete from public.account_seen_objects o
    using (select x.account_id, x.kind, x.fingerprint from (
             select o2.account_id, o2.kind, o2.fingerprint,
                    row_number() over (partition by o2.account_id
                                       order by o2.last_seen_at desc, o2.fingerprint collate "C") as rn
             from public.account_seen_objects o2 where o2.clinic_id = v_clinic) x
           where x.rn > 2000) old
    where o.account_id = old.account_id and o.kind = old.kind and o.fingerprint = old.fingerprint;

  -- The schedules: one per reading. A reading that was not attempted keeps
  -- its state; if it was due it is tried again within a minute, and never
  -- before Microsoft's Retry-After has passed.
  if p_batch->>'retry_after_seconds' ~ '^[0-9]{1,6}$' then
    v_retry := least((p_batch->>'retry_after_seconds')::integer, 86400);
  end if;
  update public.account_signal_cursors k
    set signins_after = v_after, signins_caught_up = v_caught,
        signins_gap_from = case when v_gap then v_cursor.signins_after else k.signins_gap_from end,
        signins_gap_to = case when v_gap then v_from else k.signins_gap_to end,
        signins_gap_at = case when v_gap then v_now else k.signins_gap_at end,
        grants_baselined_at = case when k.grants_baselined_at is null and v_g_state = 'ok'
                                        and v_g->'complete' = 'true'::jsonb
                                   then v_now else k.grants_baselined_at end,
        rules_partial = (select count(*) from public.account_signal_state s
                         join public.identity_accounts a on a.id = s.account_id
                         where s.clinic_id = v_clinic and s.rules_partial_at is not null and a.removed_at is null),
        signins_state = coalesce(v_s_state, k.signins_state),
        risk_state = coalesce(v_k_state, k.risk_state),
        rules_state = coalesce(v_r_state, k.rules_state),
        grants_state = coalesce(v_g_state, k.grants_state),
        signins_failures = case when v_s_state = 'error' then k.signins_failures + 1
                                when v_s_state is null then k.signins_failures else 0 end,
        risk_failures = case when v_k_state = 'error' then k.risk_failures + 1
                             when v_k_state is null then k.risk_failures else 0 end,
        rules_failures = case when v_r_state = 'error' then k.rules_failures + 1
                              when v_r_state is null then k.rules_failures else 0 end,
        grants_failures = case when v_g_state = 'error' then k.grants_failures + 1
                               when v_g_state is null then k.grants_failures else 0 end,
        signins_error = case when v_s_state = 'error' then coalesce(nullif(public.printable_ascii(v_s->>'error', 200), ''), 'failed')
                             when v_s_state is null then k.signins_error end,
        risk_error = case when v_k_state = 'error' then coalesce(nullif(public.printable_ascii(v_k->>'error', 200), ''), 'failed')
                          when v_k_state is null then k.risk_error end,
        rules_error = case when v_r_state = 'error' then coalesce(nullif(public.printable_ascii(v_r->>'error', 200), ''), 'failed')
                           when v_r_state is null then k.rules_error end,
        grants_error = case when v_g_state = 'error' then coalesce(nullif(public.printable_ascii(v_g->>'error', 200), ''), 'failed')
                            when v_g_state is null then k.grants_error end,
        signins_next_at = case when v_s_state is null
          then greatest(k.signins_next_at, v_now + make_interval(secs => greatest(
                 v_retry, case when k.signins_next_at <= v_now then least(v_interval, 60) else 0 end)))
          else v_now + make_interval(secs => public.account_signal_wait(
                 v_s_state, k.signins_failures + 1, v_interval, v_retry, not v_caught)) end,
        risk_next_at = case when v_k_state is null
          then greatest(k.risk_next_at, v_now + make_interval(secs => greatest(
                 v_retry, case when k.risk_next_at <= v_now then least(v_interval, 60) else 0 end)))
          else v_now + make_interval(secs => public.account_signal_wait(
                 v_k_state, k.risk_failures + 1, v_interval, v_retry, false)) end,
        rules_next_at = case when v_r_state is null
          then greatest(k.rules_next_at, v_now + make_interval(secs => greatest(
                 v_retry, case when k.rules_next_at <= v_now then least(v_interval, 60) else 0 end)))
          else v_now + make_interval(secs => public.account_signal_wait(
                 v_r_state, k.rules_failures + 1, v_interval, v_retry, false)) end,
        grants_next_at = case when v_g_state is null
          then greatest(k.grants_next_at, v_now + make_interval(secs => greatest(
                 v_retry, case when k.grants_next_at <= v_now then least(v_interval, 60) else 0 end)))
          else v_now + make_interval(secs => public.account_signal_wait(
                 v_g_state, k.grants_failures + 1, v_interval, v_retry, false)) end,
        last_poll_at = v_now, claimed_until = null, failures = 0, last_error = null
    where k.integration_id = p_integration
    returning least(k.signins_next_at, k.risk_next_at, k.rules_next_at, k.grants_next_at) into v_next;
  update public.account_signal_cursors k set next_poll_at = v_next where k.integration_id = p_integration;

  -- The first failure in a row of each reading is audited; the ones after
  -- it only move its schedule.
  for r in
    select x.signal, x.error
    from (values ('signins', v_s_state, v_cursor.signins_failures, v_s->>'error'),
                 ('risk', v_k_state, v_cursor.risk_failures, v_k->>'error'),
                 ('rules', v_r_state, v_cursor.rules_failures, v_r->>'error'),
                 ('grants', v_g_state, v_cursor.grants_failures, v_g->>'error'))
           as x(signal, state, failures, error)
    where x.state = 'error' and x.failures = 0
  loop
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'account_signals.poll_failed',
              jsonb_build_object('integration_id', p_integration, 'signal', r.signal,
                                 'error', coalesce(nullif(public.printable_ascii(r.error, 200), ''), 'failed')));
  end loop;

  select count(*) filter (where o = 'new'), count(*) filter (where o = 'repeat'),
         count(*) filter (where o in ('capped', 'pending')), count(*) filter (where o = 'rejected'),
         count(*) filter (where o = 'unknown'), count(*) filter (where o = 'failed'),
         count(*) filter (where o = 'dropped')
    into n_new, n_repeat, n_capped, n_rejected, n_unknown, n_failed, n_dropped
    from unnest(v_all) as o;
  select count(*) into v_pending from public.account_signals_pending q where q.clinic_id = v_clinic;
  if n_capped > 0 then
    -- Refused by an allowance this time; every one of them is tried again.
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'account_alerts.capped',
              jsonb_build_object('integration_id', p_integration, 'count', n_capped, 'waiting', v_pending));
  end if;
  if n_dropped + n_expired > 0 then
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'account_alerts.dropped',
              jsonb_build_object('integration_id', p_integration, 'no_room', n_dropped, 'too_old', n_expired));
  end if;
  if n_failed + n_rejected > 0 then
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'account_signals.rejected',
              jsonb_build_object('integration_id', p_integration, 'failed', n_failed, 'rejected', n_rejected));
  end if;
  return jsonb_build_object(
    'signins', n_signins, 'unknown_accounts', n_unknown, 'rules', n_rules, 'grants', n_grants,
    'alerts_new', n_new, 'alerts_repeated', n_repeat, 'capped', n_capped, 'rejected', n_rejected,
    'failed', n_failed, 'dropped', n_dropped + n_expired, 'waiting', v_pending, 'gap', v_gap,
    'next_poll_seconds', greatest(0, round(extract(epoch from v_next - v_now)))::integer);
end $$;

-- Records a poll that stored nothing (no token, the administrators could not
-- be read, or the batch could not be stored). All four readings wait: the
-- poll interval doubled for each such failure in a row, an hour at most, and
-- at least p_retry_after_seconds when Microsoft asked for a wait (a day at
-- most). The reason is cut to 200 bytes of printable ASCII. The first
-- failure in a row is audited; the ones after it only move the schedule.
-- Returns false unless p_integration is a live link to p_tenant with a
-- cursor for it.
create function connector_account_poll_failed(p_integration uuid, p_tenant uuid, p_error text,
                                              p_retry_after_seconds integer default 0)
  returns boolean
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_clinic uuid;
  v_error text := coalesce(nullif(public.printable_ascii(p_error, 200), ''), 'failed');
  v_retry integer := least(greatest(coalesce(p_retry_after_seconds, 0), 0), 86400);
  v_interval integer;
  v_failures integer;
begin
  select i.clinic_id into v_clinic from public.integrations i where i.id = p_integration;
  if not found then
    return false;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));
  select s.account_poll_interval_seconds into v_interval from public.platform_settings s;
  update public.account_signal_cursors k
    set failures = k.failures + 1, last_error = v_error, claimed_until = null,
        last_poll_at = clock_timestamp(),
        next_poll_at = clock_timestamp() + make_interval(secs => greatest(
          least(3600, v_interval * (2 ^ least(k.failures, 10))::integer), v_retry))
    where k.integration_id = p_integration and k.tenant_id = p_tenant
    returning k.failures into v_failures;
  if not found then
    return false;
  end if;
  if v_failures = 1 then
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'account_signals.poll_failed',
              jsonb_build_object('integration_id', p_integration, 'error', v_error));
  end if;
  return true;
end $$;

-- 6. The kill switch covers detection's account commands ------------------------------------------
-- 0007's two functions that withhold or cancel an account command under a
-- kill switch named only the AI operator, because detection could not ask
-- for an account action then (0009 says so). Now it can, so both are
-- restated with one change: where they said requested_by = 'ai_operator'
-- they say requested_by in ('ai_operator', 'detection').
-- connector_command_started has a second change: a command that DETECTION
-- requested is refused at its start when the target's account is an
-- administrator's (or its flag cannot be read). The responder never asks for
-- that; this is the last check before anything is sent to Microsoft, for an
-- account that became an administrator after the request.

create or replace function connector_claim_commands(p_clinic uuid)
  returns table (command_id uuid, command_action text, command_params jsonb, target_user uuid,
                 link_status text, link_tenant uuid, account_external_id text, account_is_admin boolean,
                 lease_seconds integer)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_batch constant integer := 50;
  c_interrupted constant text := 'interrupted before completion; not run again';
  v_lease integer;
  v_max_age integer;
  v_kill boolean;
  v_global_kill boolean;
  v_cutoff timestamptz;
  r record;
begin
  if not exists (select from public.clinics cl where cl.id = p_clinic) then
    return;
  end if;
  select s.command_lease_seconds, s.account_command_max_age_seconds into v_lease, v_max_age
    from public.platform_settings s;

  -- Same key as audit_log_chain. Held until commit.
  perform pg_advisory_xact_lock(hashtextextended(p_clinic::text, 0));

  -- Started and never finished: whether it took effect is unknown. The
  -- connector that started it may still report what happened
  -- (connector_command_result), which then replaces this result.
  for r in
    select c.id as cid, c.action_request_id, c.action as caction, c.target_id
    from public.commands c
    where c.clinic_id = p_clinic and c.target_kind = 'account'
      and c.status = 'sent' and c.started_at is not null and c.result_status is null
      and c.sent_at < now() - make_interval(secs => v_lease)
    order by c.created_at, c.id
    for update of c skip locked
  loop
    update public.commands c
      set status = 'delivered', delivered_at = now(), interrupted_at = now(),
          result_status = 'failed', result_detail = c_interrupted, result_at = now()
      where c.id = r.cid;
    update public.action_requests ar set status = 'failed'
      where ar.id = r.action_request_id and ar.clinic_id = p_clinic and ar.status = 'dispatched';
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (p_clinic, 'connector', 'command.result',
              jsonb_build_object('command_id', r.cid, 'action_request_id', r.action_request_id,
                                 'action', r.caction, 'user_id', r.target_id,
                                 'status', 'failed', 'detail', c_interrupted, 'interrupted', true));
  end loop;

  -- Read after the audit lock, so a clinic switch that audits first is seen.
  select s.ai_kill_switch, s.ai_kill_switch or cl.ai_kill_switch,
         greatest(s.ai_kill_switch_off_at, cl.ai_kill_switch_off_at)
    into v_global_kill, v_kill, v_cutoff
    from public.clinics cl, public.platform_settings s where cl.id = p_clinic;

  for r in
    select c.id as cid, c.status as was, c.action_request_id, c.action as caction, c.target_id,
           c.started_at
    from public.commands c
    where c.clinic_id = p_clinic and c.target_kind = 'account'
      and c.status in ('queued', 'sent') and c.result_status is null
      and (v_kill or coalesce(c.created_at <= v_cutoff, false))
      and exists (select from public.action_requests ar
                  where ar.id = c.action_request_id and ar.requested_by in ('ai_operator', 'detection'))
    order by c.created_at, c.id
    for update of c skip locked
  loop
    update public.commands c set status = 'cancelled' where c.id = r.cid;
    update public.action_requests ar set status = 'cancelled'
      where ar.id = r.action_request_id and ar.clinic_id = p_clinic;
    -- was = 'sent' means a connector may already be acting on the command.
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (p_clinic, 'connector', 'command.cancelled_by_kill_switch',
              jsonb_build_object('command_id', r.cid, 'action_request_id', r.action_request_id,
                                 'action', r.caction, 'user_id', r.target_id, 'was', r.was,
                                 'was_started', r.started_at is not null,
                                 'reason', case when not v_kill then 'created_before_switch_off'
                                                when v_global_kill then 'global_switch_on'
                                                else 'clinic_switch_on' end));
  end loop;

  -- Too old to carry out. Only commands that were never started: one that
  -- was started is finished or reported interrupted, never dropped. A
  -- connector that already holds one of these cannot start it any more
  -- (connector_command_started accepts only a sent command).
  for r in
    select c.id as cid, c.status as was, c.action_request_id, c.action as caction, c.target_id,
           c.created_at
    from public.commands c
    where c.clinic_id = p_clinic and c.target_kind = 'account'
      and c.status in ('queued', 'sent') and c.started_at is null and c.result_status is null
      and c.created_at < now() - make_interval(secs => v_max_age)
    order by c.created_at, c.id
    for update of c skip locked
  loop
    update public.commands c set status = 'cancelled' where c.id = r.cid;
    update public.action_requests ar set status = 'cancelled'
      where ar.id = r.action_request_id and ar.clinic_id = p_clinic and ar.status = 'dispatched';
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (p_clinic, 'connector', 'command.expired',
              jsonb_build_object('command_id', r.cid, 'action_request_id', r.action_request_id,
                                 'action', r.caction, 'user_id', r.target_id, 'was', r.was,
                                 'queued_at', r.created_at, 'max_age_seconds', v_max_age));
  end loop;

  for r in
    select c.id as cid, c.status as was, c.action_request_id, c.action as caction,
           c.params as cparams, c.target_id
    from public.commands c
    where c.clinic_id = p_clinic and c.target_kind = 'account' and c.result_status is null
      and (c.status = 'queued'
           or (c.status = 'sent' and c.started_at is null
               and c.sent_at < now() - make_interval(secs => v_lease)))
      -- A command that became too old since the loop above stays for the next claim.
      and c.created_at >= now() - make_interval(secs => v_max_age)
      -- An AI command committed since the loop above stays for the next claim.
      and not ((v_kill or coalesce(c.created_at <= v_cutoff, false)) and exists (
            select from public.action_requests ar
            where ar.id = c.action_request_id and ar.requested_by in ('ai_operator', 'detection')))
    order by c.created_at, c.id
    limit c_batch
    for update of c skip locked
  loop
    update public.commands c set status = 'sent', sent_at = now() where c.id = r.cid;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (p_clinic, 'connector', 'command.sent',
              jsonb_build_object('command_id', r.cid, 'action_request_id', r.action_request_id,
                                 'action', r.caction, 'user_id', r.target_id,
                                 'resend', r.was = 'sent'));
    command_id := r.cid;
    command_action := r.caction;
    command_params := r.cparams;
    target_user := r.target_id::uuid;
    link_status := null;
    link_tenant := null;
    account_external_id := null;
    account_is_admin := null;
    lease_seconds := v_lease;
    select i.status, i.tenant_id into link_status, link_tenant
      from public.integrations i
      where i.clinic_id = p_clinic and i.kind = 'microsoft365';
    -- A removed account never carries a link (identity_accounts_removed_unlinked).
    select a.external_id, a.is_admin into account_external_id, account_is_admin
      from public.identity_accounts a
      where a.clinic_id = p_clinic and a.provider = 'microsoft365'
        and a.user_id = r.target_id::uuid;
    return next;
  end loop;
end $$;

create or replace function connector_command_started(p_command uuid, p_tenant uuid, p_account text, p_worker text)
  returns boolean
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_changed constant text := 'the clinic''s Microsoft 365 link or the user''s account changed after the command was claimed; not run';
  c_admin constant text := 'the account holds a privileged directory role: an automatic response does not act on it; not run';
  v_admin boolean;
  v_clinic uuid;
  v_kill boolean;
  v_global_kill boolean;
  v_cutoff timestamptz;
  v_max_age integer;
  v_link_status text;
  v_link_tenant uuid;
  v_account text;
  v_reason text;
  v record;
begin
  if p_worker is null or octet_length(p_worker) not between 1 and 64 then
    return false;
  end if;
  select c.clinic_id into v_clinic from public.commands c
    where c.id = p_command and c.target_kind = 'account';
  if not found then
    return false;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));

  select c.action_request_id, c.action as caction, c.target_id, c.created_at,
         ar.requested_by in ('ai_operator', 'detection') as by_ai,
         ar.requested_by = 'detection' as by_detection
    into v
    from public.commands c
    join public.action_requests ar on ar.id = c.action_request_id
    where c.id = p_command and c.target_kind = 'account' and c.status = 'sent'
      and c.started_at is null and c.result_status is null
    for update of c;
  if not found then
    return false;
  end if;

  select s.ai_kill_switch, s.ai_kill_switch or cl.ai_kill_switch,
         greatest(s.ai_kill_switch_off_at, cl.ai_kill_switch_off_at),
         s.account_command_max_age_seconds
    into v_global_kill, v_kill, v_cutoff, v_max_age
    from public.clinics cl, public.platform_settings s where cl.id = v_clinic;
  if v.by_ai and (v_kill or coalesce(v.created_at <= v_cutoff, false)) then
    update public.commands c set status = 'cancelled' where c.id = p_command;
    update public.action_requests ar set status = 'cancelled'
      where ar.id = v.action_request_id and ar.clinic_id = v_clinic;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'command.cancelled_by_kill_switch',
              jsonb_build_object('command_id', p_command, 'action_request_id', v.action_request_id,
                                 'action', v.caction, 'user_id', v.target_id, 'was', 'sent',
                                 'was_started', false,
                                 'reason', case when not v_kill then 'created_before_switch_off'
                                                when v_global_kill then 'global_switch_on'
                                                else 'clinic_switch_on' end));
    return false;
  end if;

  if v.created_at < now() - make_interval(secs => v_max_age) then
    update public.commands c set status = 'cancelled' where c.id = p_command;
    update public.action_requests ar set status = 'cancelled'
      where ar.id = v.action_request_id and ar.clinic_id = v_clinic and ar.status = 'dispatched';
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'command.expired',
              jsonb_build_object('command_id', p_command, 'action_request_id', v.action_request_id,
                                 'action', v.caction, 'user_id', v.target_id, 'was', 'sent',
                                 'queued_at', v.created_at, 'max_age_seconds', v_max_age));
    return false;
  end if;

  -- What the connector is about to act on must still be what is linked.
  select i.status, i.tenant_id into v_link_status, v_link_tenant
    from public.integrations i
    where i.clinic_id = v_clinic and i.kind = 'microsoft365';
  select a.external_id, a.is_admin into v_account, v_admin
    from public.identity_accounts a
    where a.clinic_id = v_clinic and a.provider = 'microsoft365' and a.user_id = v.target_id::uuid;
  v_reason := case
    when p_tenant is null or p_account is null then 'nothing_to_act_on'
    when v_link_status is distinct from 'connected' then 'link_not_connected'
    when v_link_tenant is distinct from p_tenant then 'tenant_changed'
    when v_account is distinct from lower(p_account) then 'account_changed'
    when v.by_detection and coalesce(v_admin, true) then 'administrator_account'
  end;
  if v_reason is not null then
    update public.commands c
      set status = 'delivered', delivered_at = now(),
          result_status = 'refused',
          result_detail = case when v_reason = 'administrator_account' then c_admin else c_changed end,
          result_at = now()
      where c.id = p_command;
    update public.action_requests ar set status = 'failed'
      where ar.id = v.action_request_id and ar.clinic_id = v_clinic and ar.status = 'dispatched';
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'command.result',
              jsonb_build_object('command_id', p_command, 'action_request_id', v.action_request_id,
                                 'action', v.caction, 'user_id', v.target_id,
                                 'status', 'refused',
                                 'detail', case when v_reason = 'administrator_account' then c_admin else c_changed end,
                                 'refused_at_start', true, 'reason', v_reason));
    return false;
  end if;

  update public.commands c set started_at = now(), started_by = p_worker, sent_at = now()
    where c.id = p_command;
  insert into public.audit_log (clinic_id, actor, event, detail)
    values (v_clinic, 'connector', 'command.started',
            jsonb_build_object('command_id', p_command, 'action_request_id', v.action_request_id,
                               'action', v.caction, 'user_id', v.target_id, 'worker', p_worker));
  return true;
end $$;

-- 7. Function privileges ------------------------------------------------------------------------------

revoke all on function alert_account_kind_known(text) from public;
revoke all on function alert_text_clean(text, integer) from public;
revoke all on function account_signal_severity(text, jsonb) from public;
revoke all on function account_signal_correlates(text, jsonb) from public;
revoke all on function account_revoked_at(uuid, uuid) from public;
revoke all on function account_signal_submit(uuid, uuid, text, jsonb, text, timestamptz, text) from public;
revoke all on function account_signin_judge(uuid, uuid, text, text, timestamptz, text, text, text, text, text, text, timestamptz) from public;
revoke all on function account_signal_wait(text, integer, integer, integer, boolean) from public;
revoke all on function account_time(text) from public;
revoke all on function account_signals_one_event(text, jsonb, text, jsonb, interval) from public;
revoke all on function account_revocation_covers(timestamptz, timestamptz) from public;
revoke all on function command_account_alert_response() from public;
revoke all on function account_signal_raise(uuid, uuid, text, jsonb, text, timestamptz, text) from public;
revoke all on function connector_account_polls_due(integer, integer) from public;
revoke all on function connector_account_signals(uuid, uuid, jsonb) from public;
revoke all on function connector_account_poll_failed(uuid, uuid, text, integer) from public;

-- alerts_subject runs as whoever writes an alert row, so the application
-- role needs the function it calls; the responder also asks whether an
-- earlier revocation covers a signal. account_signal_raise,
-- account_signal_submit, account_signin_judge, account_signal_severity,
-- account_signal_correlates, account_signals_one_event, account_revoked_at, account_signal_wait,
-- account_time and alert_text_clean are granted to nobody: only connector_account_signals
-- calls them, as their owner. The functions
-- restated with `create or replace` keep the grants 0007 and 0009 gave them.
grant execute on function alert_account_kind_known(text),
  account_revocation_covers(timestamptz, timestamptz) to cyreva_app;
grant execute on function connector_account_polls_due(integer, integer),
  connector_account_signals(uuid, uuid, jsonb),
  connector_account_poll_failed(uuid, uuid, text, integer)
  to cyreva_connector;
