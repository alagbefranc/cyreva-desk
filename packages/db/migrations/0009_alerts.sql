-- Alerts, and the first automatic response to one: a touched decoy file leads
-- to care-safe isolation of the device that reported it.
--
-- What a device reports is untrusted. A compromised device chooses the kind,
-- the severity, the dedup key and every value in the detail. So:
--   * nothing here reads a detail value or a dedup key to decide anything.
--     They are checked against fixed size and character rules, stored, and
--     returned;
--   * the one rule that leads to an action looks at kind and severity only
--     (alert_response_action), and the action it names can only ever target
--     the device that sent the alert (alerts_before_update checks it);
--   * detail values (file paths, user and process names) and dedup keys are
--     never copied into the audit log. Audit entries hold ids, the kind, the
--     severity and counts.
--
-- Lock order (ADR 0008): every writer here takes the clinic's audit lock,
--   pg_advisory_xact_lock(hashtextextended(clinic_id::text, 0)),
-- before it locks a device, alert, action request or command row.
-- gateway_report_alert takes it itself. The API's alert writes and the
-- responder go through `audited` in services/api/src/app.ts. The trigger on
-- commands (section 6) runs inside gateway_checkin or the API's kill switch
-- step, which hold it already.

-- 0. A new kind of requester -----------------------------------------------------------
-- "detection" is the platform acting on an alert by a fixed rule. It is not a
-- person and not the AI operator, it has no API token (api_tokens still allows
-- only the three kinds that can sign in), and it may ask for one thing:
-- isolating a device.

alter table action_requests drop constraint action_requests_requested_by_check;
alter table action_requests add constraint action_requests_requested_by_check
  check (requested_by in ('ai_operator', 'technician', 'manager', 'detection'));
alter table action_requests add constraint action_requests_detection_scope
  check (requested_by <> 'detection'
         or (action = 'device.isolate' and requester_id ~ '^[a-z][a-z0-9_]{0,31}$'));

-- 1. Rules for what a device may report -----------------------------------------------
-- The same rules are in internal/protocol/protocol.go, which the agent and the
-- gateway share. Fixed code point ranges, as for ticket text (0008), so Go and
-- Postgres agree whatever Unicode version each has. They assume a UTF8 database.

-- A kind is a short dotted identifier, so more kinds can follow: two to four
-- parts of a-z, 0-9 and "_", each starting with a letter, 64 characters in all.
create function alert_kind_ok(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$ select char_length(p) <= 64 and p ~ '^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){1,3}$' $$;

-- The device's name for "the same thing again": 1 to 128 of A-Z a-z 0-9 _ . : -.
create function alert_dedup_key_ok(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$ select p ~ '^[A-Za-z0-9_.:-]{1,128}$' $$;

-- One line of visible text in a detail value: 1 to p_max bytes and none of
-- these, a closed list of code points:
--   U+0001-001F, U+007F-009F   C0 and C1 control characters (a NUL cannot be
--                              stored in text or jsonb at all)
--   U+00AD                     soft hyphen
--   U+061C, U+200E, U+200F     Arabic letter mark, left-to-right and
--                              right-to-left marks
--   U+180E                     Mongolian vowel separator
--   U+200B-200D                zero-width space, non-joiner and joiner
--   U+2028, U+2029             line and paragraph separators
--   U+202A-202E, U+2066-2069   bidirectional embeddings, overrides, isolates
--   U+2060-2065, U+206A-206F   word joiner, invisible operators, deprecated
--                              format characters
--   U+FEFF                     zero-width no-break space (byte order mark)
--   U+FFF9-FFFD                interlinear annotation, object replacement and
--                              the replacement character. U+FFFD is what a
--                              decoder writes in place of bytes that were not
--                              valid UTF-8, so text that was "repaired" on the
--                              way in is refused here, not stored.
--   U+E0000-E0FFF              tag characters and variation selectors
-- A UTF8 database cannot receive text that is not valid UTF-8, so with the
-- U+FFFD rule every stored value is exactly what the device sent.
create function alert_text_ok(p text, p_max integer) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select octet_length(p) between 1 and p_max
       and p !~ '[\u0001-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffd\U000e0000-\U000e0fff]'
  $$;

-- The detail of an alert is one JSON object whose members are all strings,
-- with a closed list of names per kind. A kind without a list here has no
-- acceptable detail at all, so a new kind needs this function replaced.
--
--   decoy.touched
--     path       the decoy that was touched, at most 1024 bytes
--     operation  one of read, write, rename, delete, metadata, other
--     process    the program that touched it, at most 256 bytes
--     user       the account it ran as, at most 256 bytes
--     decoy      the agent's name for the decoy: 1 to 64 of A-Z a-z 0-9 _ . : -
--   Every member is optional. An empty object is accepted.
create function alert_detail_ok(p_kind text, p_detail jsonb) returns boolean
  language plpgsql immutable parallel safe set search_path = pg_catalog, public, pg_temp
  as $$
declare
  e record;
  v text;
  v_ok boolean;
begin
  if p_kind is null or p_detail is null or jsonb_typeof(p_detail) <> 'object' then
    return false;
  end if;
  if p_kind <> 'decoy.touched' then
    return false;
  end if;
  for e in select key, value from jsonb_each(p_detail) loop
    if jsonb_typeof(e.value) <> 'string' then
      return false;
    end if;
    v := e.value #>> '{}';
    v_ok := case e.key
              when 'path' then public.alert_text_ok(v, 1024)
              when 'process' then public.alert_text_ok(v, 256)
              when 'user' then public.alert_text_ok(v, 256)
              when 'operation' then v in ('read', 'write', 'rename', 'delete', 'metadata', 'other')
              when 'decoy' then v ~ '^[A-Za-z0-9_.:-]{1,64}$'
              else false
            end;
    if not coalesce(v_ok, false) then
      return false;
    end if;
  end loop;
  return true;
end $$;

-- The kinds a device may report today.
create function alert_kind_known(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$ select p in ('decoy.touched') $$;

-- THE RULE. The action an alert leads to, from its kind and severity and
-- nothing else, or null for none. The responder (services/api/src/alerts.ts)
-- reads it, and alerts_before_update refuses a response the rule does not name.
create function alert_response_action(p_kind text, p_severity text) returns text
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select case when p_kind = 'decoy.touched' and p_severity in ('high', 'critical')
                then 'device.isolate' end
  $$;

-- The fixed table of status changes.
--   open        new, or its response did not contain the device
--   responding  an isolation of its device has been queued and has no result yet
--   contained   the device reported that the isolation succeeded. It records
--               that report. It does not say the device is isolated now: a
--               person may release it later (devices.isolated says).
--   dismissed   a person decided it needs nothing (false alarm)
--   closed      a person finished with it
-- A person may dismiss or close an open or responding alert and close a
-- contained one. The other changes are the platform's and are tied to facts
-- by alerts_before_update. Nothing leaves dismissed or closed.
create function alert_transition_allowed(p_from text, p_to text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select (p_from, p_to) in (
      ('open', 'responding'), ('open', 'contained'), ('open', 'dismissed'), ('open', 'closed'),
      ('responding', 'contained'), ('responding', 'open'), ('responding', 'dismissed'), ('responding', 'closed'),
      ('contained', 'closed'))
  $$;

-- A reason a person gives for dismissing or closing: 1 to 500 characters of
-- text. Tab, line feed, and carriage return before a line feed are allowed.
create function alert_reason_ok(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select char_length(p) between 1 and 500
       and p !~ '[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]'
       and p !~ '\r(?!\n)'
  $$;

-- 2. Tables -----------------------------------------------------------------------------

-- report_count        how often the device reported this alert (the first report and
--                     every repeat with the same dedup key inside the window)
-- last_detail         the detail of the latest repeat, null until there is one. "detail"
--                     stays as first reported; this is what the device said last, so
--                     a person can see what a later report of the same alert held.
--                     The reports in between are only counted. Bounded and validated
--                     exactly as detail is, and as untrusted.
-- urgent_reports      how many of those reports drew on the device's allowance for
--                     high and critical reports (see gateway_report_alert)
-- action_request_id   the response: the device.isolate request made for this alert, or
--                     the one already under way for its device that it joined
-- response_outcome    what was decided, once:
--                       the policy engine's outcome for the request, or
--                       'joined'         the device was already being isolated, or is
--                                        isolated, for an earlier alert
--                       'not_requested'  no request was made (the clinic has no
--                                        care-safe allow-list on record)
-- response_reason     the engine's or the responder's fixed sentence, never device text
-- response_result     what became of the isolation: the device's result for the
--                     command, or 'cancelled' if a kill switch withdrew it first
-- resolution_reason   what the person who dismissed or closed it wrote
create table alerts (
  id                 uuid primary key default gen_random_uuid(),
  clinic_id          uuid not null references clinics (id),
  device_id          uuid not null,
  kind               text not null constraint alerts_kind_check check (alert_kind_ok(kind)),
  severity           text not null check (severity in ('low', 'medium', 'high', 'critical')),
  detail             jsonb not null default '{}'::jsonb,
  last_detail        jsonb,
  dedup_key          text not null constraint alerts_dedup_key_check check (alert_dedup_key_ok(dedup_key)),
  report_count       integer not null default 1 check (report_count >= 1),
  urgent_reports     integer not null default 0,
  last_reported_at   timestamptz not null default now(),
  status             text not null default 'open'
                       check (status in ('open', 'responding', 'contained', 'dismissed', 'closed')),
  action_request_id  uuid,
  response_outcome   text check (response_outcome in (
                       'execute', 'execute_pending_confirmation', 'require_approval', 'shadow',
                       'pause_and_escalate', 'deny', 'joined', 'not_requested')),
  response_reason    text check (octet_length(response_reason) <= 300),
  responded_at       timestamptz,
  response_result    text check (response_result in ('succeeded', 'failed', 'refused', 'simulated', 'cancelled')),
  response_result_at timestamptz,
  resolution_reason  text constraint alerts_resolution_reason_check check (alert_reason_ok(resolution_reason)),
  resolved_by        text constraint alerts_resolved_by_check
                       check (resolved_by ~ '^(manager|technician):[A-Za-z0-9_.@-]{1,100}$'),
  resolved_at        timestamptz,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  constraint alerts_clinic_id_id_key unique (clinic_id, id),
  constraint alerts_urgent_reports_check check (urgent_reports between 0 and report_count),
  constraint alerts_device_same_clinic
    foreign key (clinic_id, device_id) references devices (clinic_id, id),
  constraint alerts_request_same_clinic
    foreign key (clinic_id, action_request_id) references action_requests (clinic_id, id),
  constraint alerts_detail_check
    check (alert_detail_ok(kind, detail) and octet_length(detail::text) <= 4096),
  constraint alerts_last_detail_check
    check (last_detail is null
           or (alert_detail_ok(kind, last_detail) and octet_length(last_detail::text) <= 4096)),
  constraint alerts_response_is_whole
    check ((response_outcome is null) = (responded_at is null)
           and (response_outcome is null) = (response_reason is null)
           and (action_request_id is null or response_outcome is not null)
           and (response_outcome is distinct from 'not_requested' or action_request_id is null)
           and (response_outcome is null or response_outcome = 'not_requested' or action_request_id is not null)),
  constraint alerts_result_follows_response
    check ((response_result is null) = (response_result_at is null)
           and (response_result is null or action_request_id is not null)),
  constraint alerts_status_follows_response
    check ((status not in ('responding', 'contained') or action_request_id is not null)
           and (status <> 'contained' or response_result = 'succeeded')),
  constraint alerts_resolution_follows_status
    check ((status in ('dismissed', 'closed')) = (resolved_at is not null)
           and (resolved_at is null) = (resolved_by is null)
           and (resolved_at is null) = (resolution_reason is null))
);
create index alerts_recent on alerts (clinic_id, created_at desc, id);
-- For the dedup look-up and the per-device rate limit.
create index alerts_by_device on alerts (device_id, kind, dedup_key, created_at desc);
create index alerts_reported on alerts (device_id, last_reported_at);
-- What the responder looks for.
create index alerts_awaiting_response on alerts (created_at)
  where status = 'open' and response_outcome is null;
create index alerts_by_request on alerts (action_request_id) where action_request_id is not null;

-- The clinic's care-safe allow-list: what an isolated device may still reach
-- (the EHR, the booking system), in the form the agent takes as the "allow"
-- parameter of device.isolate: host names, addresses and networks separated
-- by commas. An empty list is a decision too (nothing but the gateway stays
-- reachable). No row means nobody has decided, and the responder then makes
-- no request. The API checks each entry; the agent has the last word and
-- refuses a list it does not accept.
create table clinic_isolation_allowlists (
  clinic_id uuid primary key references clinics (id),
  allow     text not null
              constraint clinic_isolation_allowlists_allow_check
                check (octet_length(allow) <= 1024 and allow ~ '^[A-Za-z0-9.:/,-]*$'),
  set_by    text not null
              constraint clinic_isolation_allowlists_set_by_check
                check (set_by ~ '^(manager|technician):[A-Za-z0-9_.@-]{1,100}$'),
  set_at    timestamptz not null default now()
);

-- How many alert reports one device may make in an hour, in two allowances
-- (gateway_report_alert says which report draws on which):
--   agent_urgent_alerts_per_hour  reports at high or critical that tell the
--                                 platform something new
--   agent_alerts_per_hour         every other report, and urgent ones once
--                                 their own allowance is used up
-- So a device is bounded by the sum of the two, and reports that lead to
-- nothing cannot use up the room of one that may lead to an isolation.
alter table platform_settings
  add column agent_alerts_per_hour integer not null default 30
    check (agent_alerts_per_hour >= 0),
  add column agent_urgent_alerts_per_hour integer not null default 10
    check (agent_urgent_alerts_per_hour >= 0);

-- Is a release of this device on its way? True while a device.release command
-- for it is queued, sent or delivered and has no result. While one is, an
-- isolation that is in place will not stay in place. Runs with the caller's
-- rights: the application role sees its own clinic's commands, and the
-- security definer functions below see all.
create function device_release_pending(p_clinic uuid, p_device uuid) returns boolean
  language sql stable set search_path = pg_catalog, public, pg_temp
  as $$
    select exists (
      select from public.commands c
      where c.clinic_id = p_clinic and c.target_kind = 'device' and c.target_id = p_device::text
        and c.action = 'device.release'
        and c.status in ('queued', 'sent', 'delivered') and c.result_status is null)
  $$;

-- 3. Rules kept by triggers ----------------------------------------------------------------

-- What may change on an alert, whoever changes it.
--   * Who reported what never changes: clinic, device, kind, dedup key,
--     detail, created_at. The severity only rises and the count only grows.
--     last_detail changes only in an update that counts a report (the count
--     grows), which only gateway_report_alert makes.
--   * A status change must be in alert_transition_allowed (CY020).
--   * The response is written once (CY021). Its action request must be a
--     device.isolate request made by "detection" in this clinic for THIS
--     alert's device, and the rule must name that action for this alert's
--     kind and severity (CY022). So no alert, whatever it says, is ever
--     tied to an action on another device or to another action.
--   * 'responding' needs that request dispatched; 'contained' needs its
--     command to have the device's result 'succeeded'; back to 'open' needs
--     a result that is not a success (CY023). response_result is then set
--     here, from the command, not taken from the caller.
--   * An alert that is given its response and 'contained' in one step (it
--     joins an isolation already done) needs more: the device is isolated
--     now and no release of it is on its way (CY023). An alert is never
--     called contained by an isolation that is about to be lifted.
--   * 'dismissed' and 'closed' need a reason and who did it; a manager named
--     there must be a manager of this clinic (CY024).
-- security definer: it reads action requests, commands and users.
create function alerts_before_update() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_request record;
  v_request_status text;
  v_result text;
  v_cancelled boolean;
begin
  new.id := old.id;
  new.clinic_id := old.clinic_id;
  new.device_id := old.device_id;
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
  elsif new.response_outcome is not null then
    if old.status <> 'open' or public.alert_response_action(old.kind, new.severity) is null then
      raise exception 'no response is due for this alert' using errcode = 'CY022';
    end if;
    new.responded_at := clock_timestamp();
  else
    new.action_request_id := null;
    new.response_reason := null;
    new.responded_at := null;
  end if;

  if new.action_request_id is not null then
    select ar.action, ar.requested_by, ar.target_id, ar.status into v_request
      from public.action_requests ar
      where ar.id = new.action_request_id and ar.clinic_id = old.clinic_id;
    if not found
       or v_request.requested_by <> 'detection'
       or v_request.action is distinct from public.alert_response_action(old.kind, new.severity)
       or v_request.target_id <> old.device_id::text then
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
  end if;

  if new.status <> old.status then
    if new.status = 'responding' then
      if new.action_request_id is null or v_request_status is distinct from 'dispatched' or v_result is not null then
        raise exception 'an alert is responding only while its isolation is under way'
          using errcode = 'CY023';
      end if;
    elsif new.status = 'contained' then
      if new.action_request_id is null or v_result is distinct from 'succeeded' then
        raise exception 'an alert is contained only when its device reported the isolation done'
          using errcode = 'CY023';
      end if;
      if old.response_outcome is null
         and (not coalesce((select d.isolated from public.devices d
                            where d.id = old.device_id and d.clinic_id = old.clinic_id), false)
              or public.device_release_pending(old.clinic_id, old.device_id)) then
        raise exception 'an alert joins a finished isolation only while it is in place and no release is on its way'
          using errcode = 'CY023';
      end if;
      new.response_result := 'succeeded';
    elsif new.status = 'open' then
      -- Only out of 'responding': the isolation ended without containing the device.
      if v_result is null and not coalesce(v_cancelled, false) then
        raise exception 'an alert leaves responding only with a result' using errcode = 'CY023';
      end if;
      if v_result = 'succeeded' then
        raise exception 'the isolation succeeded: the alert is contained' using errcode = 'CY023';
      end if;
      new.response_result := coalesce(v_result, 'cancelled');
    end if;
  end if;
  if new.response_result is distinct from old.response_result then
    -- Never the caller's word: the command's result, or its cancellation.
    if new.action_request_id is null
       or new.response_result is distinct from coalesce(v_result, case when v_cancelled then 'cancelled' end) then
      raise exception 'the result of a response is the device''s result for its command'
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
  else
    new.resolution_reason := old.resolution_reason;
    new.resolved_by := old.resolved_by;
    new.resolved_at := old.resolved_at;
  end if;
  return new;
end $$;

create trigger alerts_before_update before update on alerts
  for each row execute function alerts_before_update();

create function alerts_no_delete() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$ begin raise exception 'alerts are not deleted'; end $$;

create trigger alerts_no_delete before delete on alerts
  for each row execute function alerts_no_delete();
create trigger alerts_no_truncate before truncate on alerts
  for each statement execute function alerts_no_delete();

-- 4. Row-level security ------------------------------------------------------------------

alter table alerts                      enable row level security;
alter table clinic_isolation_allowlists enable row level security;

-- An alert is created only by gateway_report_alert: there is no insert policy
-- and no insert grant.
create policy tenant_read on alerts for select
  using (app_can_access(clinic_id));
create policy tenant_update on alerts for update
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on clinic_isolation_allowlists
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));

grant select on alerts to cyreva_app;
-- The response and the resolution. Severity, count, result and the times are
-- set by gateway_report_alert and the triggers.
grant update (status, action_request_id, response_outcome, response_reason, resolution_reason, resolved_by)
  on alerts to cyreva_app;
grant select, insert on clinic_isolation_allowlists to cyreva_app;
grant update (allow, set_by, set_at) on clinic_isolation_allowlists to cyreva_app;

-- 5. A device reports an alert ---------------------------------------------------------------

-- Records an alert from an enrolled device, for that device and no other.
--   * The nonce must pass gateway_nonce_ok. It is shared with check-ins and
--     tickets: one seen in the last 15 minutes is refused.
--   * The kind must be one a device may report (alert_kind_known), the
--     severity one of the four, the dedup key and the detail as in section 1.
--   * Same device, kind and dedup key as an alert created within the last
--     hour that is not dismissed or closed: that alert's count goes up, its
--     severity rises to the higher of the two, its detail stays as first
--     reported and the detail of this report is kept as last_detail, in
--     place of the one before (a repeat). Otherwise a new alert.
--     One exception: a report is not counted on a CONTAINED alert once the
--     device is no longer isolated, or while a release of it is on its way
--     (device_release_pending). It makes a new alert, which the responder
--     decides afresh. Otherwise the same incident, still going on after a
--     person released the device, would be counted and never answered.
--     These are the platform's own facts (the isolation flag under the
--     device row lock, the command queue), not anything the device wrote.
--   * Two allowances per device and hour (platform_settings):
--       - A report is URGENT when it claims high or critical and tells the
--         platform something new: it makes a new alert, or it raises an
--         existing alert's severity. It draws on
--         agent_urgent_alerts_per_hour, and once that is used up on the
--         general allowance.
--       - Every other report (low and medium, and repeats that raise
--         nothing) draws on agent_alerts_per_hour only.
--     So thirty reports that lead to nothing, or thirty repeats, cannot use
--     up the room of a report that may lead to an isolation, and a device is
--     still bounded by the sum of the two. Each count is taken over the
--     device's alerts that were last reported within the hour, so it can
--     include reports up to two hours old.
-- Locks, in this order: the clinic's audit lock, the device row (FOR UPDATE,
-- as gateway_checkin takes it), then the nonce and the alert. The audit entry
-- holds ids, kind, severity and counts, never a detail value or the dedup key.
-- A refused request writes nothing. Reporting an alert is not a check-in.
-- Raises CY006 nonce not acceptable, CY007 alert not acceptable, CY002
-- unknown device, CY001 repeated nonce, CY008 too many alerts, in that order
-- of checking.
create function gateway_report_alert(p_device uuid, p_nonce text, p_kind text, p_severity text,
                                     p_dedup_key text, p_detail jsonb)
  returns table (alert_id uuid, repeat boolean, report_count integer)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_window constant interval := interval '1 hour';
  c_order constant text[] := array['low', 'medium', 'high', 'critical'];
  v_detail jsonb := coalesce(p_detail, '{}'::jsonb);
  v_clinic uuid;
  v_locked_clinic uuid;
  v_isolated boolean;
  v_limit integer;
  v_urgent_limit integer;
  v_recent bigint;
  v_recent_urgent bigint;
  v_alert uuid;
  v_count integer;
  v_was text;
  v_status text;
  v_severity text;
  v_repeat boolean := false;
  v_urgent boolean;
begin
  if not coalesce(public.gateway_nonce_ok(p_nonce), false) then
    raise exception 'nonce not acceptable' using errcode = 'CY006';
  end if;
  if not coalesce(public.alert_kind_known(p_kind), false)
     or p_severity is null or p_severity not in ('low', 'medium', 'high', 'critical')
     or not coalesce(public.alert_dedup_key_ok(p_dedup_key), false)
     or not public.alert_detail_ok(p_kind, v_detail) then
    raise exception 'alert not acceptable' using errcode = 'CY007';
  end if;

  -- Read without a lock, only to learn which clinic's audit lock to take.
  select d.clinic_id into v_clinic
    from public.devices d where d.id = p_device and d.public_key is not null;
  if v_clinic is null then
    raise exception 'unknown device' using errcode = 'CY002';
  end if;

  -- Same key as audit_log_chain. Held until commit.
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));

  select d.clinic_id, d.isolated into v_locked_clinic, v_isolated
    from public.devices d where d.id = p_device and d.public_key is not null
    for update;
  if v_locked_clinic is distinct from v_clinic then
    -- Deleted or moved between the read and the lock.
    raise exception 'unknown device' using errcode = 'CY002';
  end if;

  delete from public.device_nonces n
    where n.device_id = p_device and n.seen_at < now() - interval '15 minutes';
  insert into public.device_nonces (device_id, nonce) values (p_device, p_nonce)
    on conflict do nothing;
  if not found then
    raise exception 'replayed request' using errcode = 'CY001';
  end if;

  -- The newest alert this report could be a repeat of.
  select a.id, a.severity, a.status into v_alert, v_was, v_status
    from public.alerts a
    where a.device_id = p_device and a.clinic_id = v_clinic
      and a.kind = p_kind and a.dedup_key = p_dedup_key
      and a.created_at > now() - c_window
      and a.status not in ('dismissed', 'closed')
    order by a.created_at desc, a.id desc limit 1
    for update;
  if found and v_status = 'contained'
     and (not v_isolated or public.device_release_pending(v_clinic, p_device)) then
    -- Contained by an isolation that is gone or going: a new alert.
    v_alert := null;
  end if;
  v_repeat := v_alert is not null;
  v_urgent := p_severity in ('high', 'critical')
              and (not v_repeat
                   or array_position(c_order, p_severity) > array_position(c_order, v_was));

  -- The limit. An exception undoes the nonce above with everything else.
  select s.agent_alerts_per_hour, s.agent_urgent_alerts_per_hour
    into v_limit, v_urgent_limit from public.platform_settings s;
  select coalesce(sum(a.report_count - a.urgent_reports), 0), coalesce(sum(a.urgent_reports), 0)
    into v_recent, v_recent_urgent
    from public.alerts a
    where a.device_id = p_device and a.last_reported_at > now() - interval '1 hour';
  if v_urgent and v_recent_urgent >= v_urgent_limit then
    -- Its own allowance is used up: it may still take a general place.
    v_urgent := false;
  end if;
  if not v_urgent and v_recent >= v_limit then
    raise exception 'too many alerts from this device' using errcode = 'CY008';
  end if;

  if v_repeat then
    v_severity := case when array_position(c_order, p_severity) > array_position(c_order, v_was)
                       then p_severity else v_was end;
    update public.alerts a
      set report_count = a.report_count + 1, last_reported_at = now(), severity = v_severity,
          last_detail = v_detail,
          urgent_reports = a.urgent_reports + case when v_urgent then 1 else 0 end
      where a.id = v_alert
      returning a.report_count into v_count;
  else
    v_severity := p_severity;
    insert into public.alerts (clinic_id, device_id, kind, severity, detail, dedup_key, urgent_reports)
      values (v_clinic, p_device, p_kind, p_severity, v_detail, p_dedup_key,
              case when v_urgent then 1 else 0 end)
      returning alerts.id, alerts.report_count into v_alert, v_count;
  end if;

  insert into public.audit_log (clinic_id, actor, event, detail)
    values (v_clinic, 'gateway', 'alert.reported',
            jsonb_build_object('alert_id', v_alert, 'device_id', p_device, 'kind', p_kind,
                               'severity', v_severity, 'reported_severity', p_severity,
                               'repeat', v_repeat, 'report_count', v_count,
                               'allowance', case when v_urgent then 'urgent' else 'general' end,
                               'detail_members', (select count(*) from jsonb_object_keys(v_detail)),
                               'detail_bytes', octet_length(v_detail::text)));
  alert_id := v_alert;
  repeat := v_repeat;
  report_count := v_count;
  return next;
end $$;

-- 6. What a command's end means for its alerts ---------------------------------------------

-- When the command of a detection's isolation gets the device's result, or is
-- withdrawn by a kill switch before any result, the alerts that wait on it
-- follow: 'succeeded' makes them contained; anything else ('failed',
-- 'refused', 'simulated', or 'cancelled') puts them back to open, with the
-- result on record. "simulated" is an agent in observe mode: nothing was
-- changed on the device, so the alert is not contained and says so. A device
-- that reports success for a command that had been withdrawn is isolated all
-- the same, and its alerts become contained.
-- Runs inside gateway_checkin or the API's kill switch step, which hold the
-- clinic's audit lock. security definer: whoever updates the command may not
-- write an alert's result.
create function command_alert_response() returns trigger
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
  else
    return null;
  end if;
  for r in
    select a.id as alert_id, a.status as was
    from public.alerts a
    where a.clinic_id = new.clinic_id and a.action_request_id = new.action_request_id
      and a.device_id::text = new.target_id
      and (a.status = 'responding'
           or (a.status = 'open' and a.response_result = 'cancelled' and v_result = 'succeeded'))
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
                                 'command_id', new.id, 'device_id', new.target_id,
                                 'result', v_result, 'from', r.was,
                                 'to', case when v_result = 'succeeded' then 'contained' else 'open' end));
  end loop;
  return null;
end $$;

create trigger command_alert_response after update of status, result_status on commands
  for each row when (new.action = 'device.isolate' and new.target_kind = 'device')
  execute function command_alert_response();

-- 7. What the responder asks ------------------------------------------------------------------

-- The clinics that have an alert waiting for its response, longest wait
-- first. Ids only. The responder runs in the API as the application role,
-- which sees no clinic without a scope; with this list it opens one scoped
-- transaction per clinic. A plain read: no lock.
create function alert_response_clinics(p_limit integer) returns table (clinic_id uuid)
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select a.clinic_id
    from public.alerts a
    where a.status = 'open' and a.response_outcome is null
      and public.alert_response_action(a.kind, a.severity) is not null
    group by a.clinic_id
    order by min(a.created_at), a.clinic_id
    limit least(greatest(coalesce(p_limit, 1), 1), 1000)
  $$;

-- 8. The kill switch covers detection ----------------------------------------------------------
-- The switch means "no automatic actions". gateway_checkin (0008) cancelled
-- and withheld only commands the AI operator had requested. It is restated
-- here so that a detection's commands are treated the same.
--
-- One more change: the audit entry for the result of a command that
-- DETECTION requested (command.result, command.result_after_cancel) holds
-- the size of the device's result text ('detail_bytes'), not the text. That
-- text is written by the device an alert is about, and an alert's audit
-- trail holds nothing a device wrote. The text itself is still stored, cut
-- to 512 bytes, in commands.result_detail, and the API returns it marked
-- untrusted. For a command a person or the AI operator requested the entry
-- holds the text as before (0006).
--
-- Nothing else in it is changed. (The connector's functions in 0007 still name only the AI
-- operator: they deal with account commands, and action_requests_detection_scope
-- keeps "detection" to device.isolate.)

create or replace function gateway_checkin(p_device uuid, p_nonce text, p_facts jsonb, p_acks uuid[], p_results jsonb)
  returns table (id uuid, action text, params jsonb)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_batch constant integer := 50;
  c_fact_history constant integer := 20;
  c_fact_keys constant integer := 128;
  c_results constant integer := 64;
  c_detail_bytes constant integer := 512;
  v_clinic uuid;
  v_locked_clinic uuid;
  v_last timestamptz;
  v_min integer;
  v_lease integer;
  v_kill boolean;
  v_global_kill boolean;
  v_cutoff timestamptz;
  v_rows bigint;
  v_detail text;
  v_cmd record;
  r record;
begin
  if not coalesce(public.gateway_nonce_ok(p_nonce), false) then
    raise exception 'nonce not acceptable' using errcode = 'CY006';
  end if;

  -- Read without a lock, only to learn which clinic's audit lock to take.
  select d.clinic_id into v_clinic from public.devices d where d.id = p_device;
  if v_clinic is null then
    raise exception 'unknown device' using errcode = 'CY002';
  end if;

  -- Same key as audit_log_chain. Held until commit. Taken before the device
  -- row and before any command row: the one order every writer uses.
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));

  select d.clinic_id, d.last_seen_at into v_locked_clinic, v_last
    from public.devices d where d.id = p_device for update;
  if v_locked_clinic is distinct from v_clinic then
    -- Deleted or moved between the read and the lock.
    raise exception 'unknown device' using errcode = 'CY002';
  end if;

  select s.min_checkin_interval_seconds, s.command_lease_seconds
    into v_min, v_lease from public.platform_settings s;
  if v_last is not null and v_last > now() - make_interval(secs => v_min) then
    raise exception 'checking in too often' using errcode = 'CY003';
  end if;

  delete from public.device_nonces n
    where n.device_id = p_device and n.seen_at < now() - interval '15 minutes';
  insert into public.device_nonces (device_id, nonce) values (p_device, p_nonce)
    on conflict do nothing;
  if not found then
    raise exception 'replayed check-in' using errcode = 'CY001';
  end if;

  update public.devices d set last_seen_at = now() where d.id = p_device;

  -- Store a fact only when its value differs from the latest one on record.
  -- Keys the device has not reported before are accepted up to the key cap.
  with known as (
    select distinct df.key from public.device_facts df
    where df.device_id = p_device and df.clinic_id = v_clinic
  ), incoming as (
    select f.key, f.value,
           exists (select from known k where k.key = f.key) as is_known,
           row_number() over (partition by exists (select from known k where k.key = f.key)
                              order by f.key) as rn
    from jsonb_each(coalesce(p_facts, '{}'::jsonb)) f
  )
  insert into public.device_facts (clinic_id, device_id, key, value, source)
    select v_clinic, p_device, i.key, i.value, 'agent'
    from incoming i
    where (i.is_known or i.rn <= c_fact_keys - (select count(*) from known))
      and i.value is distinct from (
        select df.value from public.device_facts df
        where df.device_id = p_device and df.clinic_id = v_clinic and df.key = i.key
        order by df.observed_at desc, df.id desc limit 1);
  get diagnostics v_rows = row_count;
  if v_rows > 0 then
    delete from public.device_facts df
      using (select x.fact_id from (
               select d2.id as fact_id,
                      row_number() over (partition by d2.key
                                         order by d2.observed_at desc, d2.id desc) as rn
               from public.device_facts d2
               where d2.device_id = p_device and d2.clinic_id = v_clinic) x
             where x.rn > c_fact_history) old
      where df.id = old.fact_id;
  end if;

  for r in
    select c.id as command_id, c.status as was, c.action_request_id,
           c.action as command_action, c.sent_at
    from public.commands c
    where c.id = any (coalesce(p_acks, '{}'::uuid[]))
      and c.clinic_id = v_clinic and c.target_kind = 'device'
      and c.target_id = p_device::text
      and (c.status = 'sent' or (c.status = 'cancelled' and c.ack_after_cancel_at is null))
    order by c.id
    for update of c
  loop
    if r.was = 'sent' then
      update public.commands c set status = 'delivered', delivered_at = now()
        where c.id = r.command_id;
      insert into public.audit_log (clinic_id, actor, event, detail)
        values (v_clinic, 'gateway', 'command.delivered',
                jsonb_build_object('command_id', r.command_id, 'action_request_id', r.action_request_id,
                                   'action', r.command_action, 'device_id', p_device));
    else
      -- The device says it acted on a command that was withdrawn.
      update public.commands c set ack_after_cancel_at = now() where c.id = r.command_id;
      insert into public.audit_log (clinic_id, actor, event, detail)
        values (v_clinic, 'gateway', 'command.acknowledged_after_cancel',
                jsonb_build_object('command_id', r.command_id, 'action_request_id', r.action_request_id,
                                   'action', r.command_action, 'device_id', p_device,
                                   'was_sent', r.sent_at is not null));
    end if;
  end loop;

  -- Results, in the order the device listed them. They come before the kill
  -- switch step, like acknowledgements: what the device already did is
  -- recorded as done, not cancelled.
  for r in
    select e.item->>'id' as rid, e.item->>'status' as rstatus, e.item->>'detail' as rdetail
    from jsonb_array_elements(case when jsonb_typeof(p_results) = 'array'
                                   then p_results else '[]'::jsonb end)
         with ordinality as e(item, ord)
    where e.ord <= c_results and jsonb_typeof(e.item) = 'object'
    order by e.ord
  loop
    continue when r.rid is null
      or r.rid !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
      or r.rstatus is null
      or r.rstatus not in ('succeeded', 'failed', 'refused', 'simulated');

    -- Another device's command, a queued one, or one that already has a
    -- result: not found, so nothing changes and nothing is audited.
    select c.id as command_id, c.status as was, c.action_request_id,
           c.action as command_action, c.sent_at,
           coalesce((select ar.requested_by = 'detection' from public.action_requests ar
                     where ar.id = c.action_request_id), false) as by_detection
      into v_cmd
      from public.commands c
      where c.id = r.rid::uuid
        and c.clinic_id = v_clinic and c.target_kind = 'device'
        and c.target_id = p_device::text
        and c.status in ('sent', 'delivered', 'cancelled')
        -- A command cancelled before it was ever handed over has no result.
        and (c.status <> 'cancelled' or c.sent_at is not null)
        and c.result_status is null
      for update of c;
    continue when not found;

    -- Cut to the byte limit without splitting a character.
    v_detail := left(coalesce(r.rdetail, ''), c_detail_bytes);
    while octet_length(v_detail) > c_detail_bytes loop
      v_detail := left(v_detail, length(v_detail) - 1);
    end loop;

    if v_cmd.was = 'cancelled' then
      -- The device acted on a command that was withdrawn. The command and its
      -- request stay cancelled. This also stands for the acknowledgement.
      update public.commands c
        set result_status = r.rstatus, result_detail = v_detail, result_at = now(),
            ack_after_cancel_at = coalesce(c.ack_after_cancel_at, now())
        where c.id = v_cmd.command_id;
      insert into public.audit_log (clinic_id, actor, event, detail)
        values (v_clinic, 'gateway', 'command.result_after_cancel',
                jsonb_build_object('command_id', v_cmd.command_id,
                                   'action_request_id', v_cmd.action_request_id,
                                   'action', v_cmd.command_action, 'device_id', p_device,
                                   'status', r.rstatus,
                                   'was_sent', v_cmd.sent_at is not null)
                || case when v_cmd.by_detection
                        then jsonb_build_object('detail_bytes', octet_length(v_detail))
                        else jsonb_build_object('detail', v_detail) end);
    else
      if v_cmd.was = 'sent' then
        -- A result is an acknowledgement too.
        update public.commands c set status = 'delivered', delivered_at = now()
          where c.id = v_cmd.command_id;
        insert into public.audit_log (clinic_id, actor, event, detail)
          values (v_clinic, 'gateway', 'command.delivered',
                  jsonb_build_object('command_id', v_cmd.command_id,
                                     'action_request_id', v_cmd.action_request_id,
                                     'action', v_cmd.command_action, 'device_id', p_device));
      end if;
      update public.commands c
        set result_status = r.rstatus, result_detail = v_detail, result_at = now()
        where c.id = v_cmd.command_id;
      if r.rstatus <> 'simulated' then
        update public.action_requests ar
          set status = case when r.rstatus = 'succeeded' then 'completed' else 'failed' end
          where ar.id = v_cmd.action_request_id and ar.clinic_id = v_clinic
            and ar.status = 'dispatched';
      end if;
      insert into public.audit_log (clinic_id, actor, event, detail)
        values (v_clinic, 'gateway', 'command.result',
                jsonb_build_object('command_id', v_cmd.command_id,
                                   'action_request_id', v_cmd.action_request_id,
                                   'action', v_cmd.command_action, 'device_id', p_device,
                                   'status', r.rstatus)
                || case when v_cmd.by_detection
                        then jsonb_build_object('detail_bytes', octet_length(v_detail))
                        else jsonb_build_object('detail', v_detail) end);
    end if;

    -- The isolation flag follows what the device says it did, also for a
    -- withdrawn command, provided the command was really handed over.
    if r.rstatus = 'succeeded' and v_cmd.command_action in ('device.isolate', 'device.release')
       and (v_cmd.was <> 'cancelled' or v_cmd.sent_at is not null) then
      update public.devices d set isolated = (v_cmd.command_action = 'device.isolate')
        where d.id = p_device;
    end if;
  end loop;

  -- Read after the audit lock, so a clinic switch that audits first is seen.
  select s.ai_kill_switch, s.ai_kill_switch or cl.ai_kill_switch,
         greatest(s.ai_kill_switch_off_at, cl.ai_kill_switch_off_at)
    into v_global_kill, v_kill, v_cutoff
    from public.clinics cl, public.platform_settings s where cl.id = v_clinic;

  for r in
    select c.id as command_id, c.status as was, c.action_request_id,
           c.action as command_action, c.created_at
    from public.commands c
    where c.clinic_id = v_clinic and c.target_kind = 'device'
      and c.target_id = p_device::text and c.status in ('queued', 'sent')
      and (v_kill or coalesce(c.created_at <= v_cutoff, false))
      and exists (select from public.action_requests ar
                  where ar.id = c.action_request_id and ar.requested_by in ('ai_operator', 'detection'))
    order by c.created_at, c.id
    for update of c
  loop
    update public.commands c set status = 'cancelled' where c.id = r.command_id;
    update public.action_requests ar set status = 'cancelled'
      where ar.id = r.action_request_id and ar.clinic_id = v_clinic;
    -- was = 'sent' means the device may already hold the command.
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'gateway', 'command.cancelled_by_kill_switch',
              jsonb_build_object('command_id', r.command_id, 'action_request_id', r.action_request_id,
                                 'action', r.command_action, 'device_id', p_device, 'was', r.was,
                                 'reason', case when not v_kill then 'created_before_switch_off'
                                                when v_global_kill then 'global_switch_on'
                                                else 'clinic_switch_on' end));
  end loop;

  for r in
    select c.id as command_id, c.status as was, c.action_request_id,
           c.action as command_action, c.params as command_params
    from public.commands c
    where c.clinic_id = v_clinic and c.target_kind = 'device'
      and c.target_id = p_device::text
      and (c.status = 'queued'
           or (c.status = 'sent' and c.sent_at < now() - make_interval(secs => v_lease)))
      -- An AI command committed since the loop above stays for the next check-in.
      and not ((v_kill or coalesce(c.created_at <= v_cutoff, false)) and exists (
            select from public.action_requests ar
            where ar.id = c.action_request_id and ar.requested_by in ('ai_operator', 'detection')))
    order by c.created_at, c.id
    limit c_batch
    for update of c
  loop
    update public.commands c set status = 'sent', sent_at = now() where c.id = r.command_id;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'gateway', 'command.sent',
              jsonb_build_object('command_id', r.command_id, 'action_request_id', r.action_request_id,
                                 'action', r.command_action, 'device_id', p_device,
                                 'resend', r.was = 'sent'));
    id := r.command_id;
    action := r.command_action;
    params := r.command_params;
    return next;
  end loop;
end $$;

-- 9. Function privileges -------------------------------------------------------------------

revoke all on function alert_kind_ok(text) from public;
revoke all on function alert_dedup_key_ok(text) from public;
revoke all on function alert_text_ok(text, integer) from public;
revoke all on function alert_detail_ok(text, jsonb) from public;
revoke all on function alert_kind_known(text) from public;
revoke all on function alert_response_action(text, text) from public;
revoke all on function alert_transition_allowed(text, text) from public;
revoke all on function alert_reason_ok(text) from public;
revoke all on function device_release_pending(uuid, uuid) from public;
revoke all on function alerts_before_update() from public;
revoke all on function alerts_no_delete() from public;
revoke all on function command_alert_response() from public;
revoke all on function alert_response_clinics(integer) from public;
revoke all on function gateway_report_alert(uuid, text, text, text, text, jsonb) from public;

-- The check constraints run as the caller, so the application role needs the
-- functions they call; it also reads the rule, the transition table and the
-- responder's list.
grant execute on function alert_kind_ok(text), alert_dedup_key_ok(text), alert_text_ok(text, integer),
  alert_detail_ok(text, jsonb), alert_reason_ok(text), alert_response_action(text, text),
  alert_transition_allowed(text, text), alert_response_clinics(integer),
  device_release_pending(uuid, uuid) to cyreva_app;
grant execute on function gateway_report_alert(uuid, text, text, text, text, jsonb) to cyreva_gateway;
