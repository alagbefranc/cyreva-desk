-- The AI operator (ADR 0011).
--
-- The operator is a separate process that holds an API token and nothing
-- else: no database login. Everything in this file is written and read by the
-- API on its behalf. What the operator may ask for is kept here as well as in
-- the API, so that a mistake in the API's own check cannot widen it:
--
--   * an action request of the AI operator must name an alert, and must be
--     the one action the fixed table gives for that alert's kind and
--     severity, on that alert's own device or account (section 2);
--   * a task and a notice for the manager can be written only by a
--     provider-scoped session (section 5).
--
-- Text the model wrote is stored in manager_updates.body (an incident notice
-- only; a daily brief has no body) and in ticket messages written by the AI
-- operator (migration 0008's table). No function, trigger or policy reads it
-- to decide anything; it is bounded, and it is never copied into the audit
-- log. operator_tasks holds ids, fixed words and counts and has no free-text
-- column.
--
-- Lock order: unchanged (ADR 0008). Every writer of the new tables is an
-- audited transaction of the API, which takes the clinic's audit lock before
-- any row, with one exception: the heartbeat, which extends the lease of one
-- operator_tasks row and holds nothing else. The trigger on action_requests
-- locks the alert row FOR SHARE; the API has locked it FOR UPDATE already,
-- under the decision and audit locks.

-- 1. The per-clinic switch --------------------------------------------------------------
-- Off by default: a clinic's tickets may hold patient information and the
-- operator sends what it reads to the model provider, so a clinic is opted in
-- by a person. Off means the operator's token finds no such clinic: it reads
-- nothing there (the API, `inClinic`).

alter table clinics add column operator_enabled boolean not null default false;
grant update (operator_enabled) on clinics to cyreva_app;

-- Since when the clinic's work is the operator's; null while it never was
-- switched on. Only alerts raised and ticket messages written after this
-- moment are the operator's (operator_due, section 6): switching it on does
-- not hand it what happened before anyone opted in. It is stamped at the
-- FIRST switch-on, and again at a switch-on after the operator has been off
-- for more than 24 hours (operator_disabled_at says since when it was off).
-- A switch-on after a shorter time off keeps the earlier moment, so work
-- that was waiting when it was switched off, and what was written while it
-- was off, is not dropped by a brief off and on. Both columns are maintained
-- here only; a value a caller supplies is ignored.
alter table clinics add column operator_enabled_at timestamptz;
alter table clinics add column operator_disabled_at timestamptz;

create function clinics_operator_stamp() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$
begin
  if tg_op = 'INSERT' then
    new.operator_enabled_at := case when new.operator_enabled then clock_timestamp() end;
    new.operator_disabled_at := null;
  elsif new.operator_enabled and not old.operator_enabled then
    new.operator_enabled_at := case when old.operator_enabled_at is null or old.operator_disabled_at is null
                                         or old.operator_disabled_at < clock_timestamp() - interval '24 hours'
                                    then clock_timestamp() else old.operator_enabled_at end;
    new.operator_disabled_at := old.operator_disabled_at;
  elsif old.operator_enabled and not new.operator_enabled then
    new.operator_enabled_at := old.operator_enabled_at;
    new.operator_disabled_at := clock_timestamp();
  else
    new.operator_enabled_at := old.operator_enabled_at;
    new.operator_disabled_at := old.operator_disabled_at;
  end if;
  return new;
end $$;

create trigger clinics_operator_stamp before insert or update on clinics
  for each row execute function clinics_operator_stamp();

-- The hour of the day, in UTC, from which a clinic's daily brief is due.
-- 24 means never.
alter table platform_settings
  add column operator_brief_hour_utc integer not null default 13
    check (operator_brief_hour_utc between 0 and 24);

-- 2. What the operator may ask for --------------------------------------------------------

-- THE TABLE. The one action the AI operator may request while it works on an
-- alert of this kind and severity; null means none. It is wider than
-- detection's (alert_response_action) by one step: medium as well as high and
-- critical. For high and critical the detection responder has already asked
-- by its fixed rule and the operator joins that request; at medium the
-- request is the operator's own, on the model's assessment, and runs only if
-- the clinic has granted autonomy for the action (shadow mode otherwise).
-- Nothing leads to a release, a lock, a password reset or anything of tier 2
-- or 3.
create function operator_alert_action(p_kind text, p_severity text) returns text
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select case when p_kind = 'decoy.touched' and p_severity in ('medium', 'high', 'critical')
                then 'device.isolate'
                when p_kind in ('account.risky_signin', 'account.impossible_travel',
                                'account.inbox_rule', 'account.app_consent')
                     and p_severity in ('medium', 'high', 'critical')
                then 'account.revoke_sessions' end
  $$;

alter table action_requests
  add column alert_id uuid,
  add constraint action_requests_alert_same_clinic
    foreign key (clinic_id, alert_id) references alerts (clinic_id, id);
create index action_requests_by_alert on action_requests (alert_id) where alert_id is not null;

-- Refuses (CY025) an action request of the AI operator that is not the
-- table's action for an alert of its clinic, on that alert's own target:
--   * the alert is in the request's clinic and is open, responding or contained;
--   * the action is operator_alert_action(kind, severity);
--   * for a device alert the target is the alert's device, the clinic has a
--     care-safe allow-list, and the parameters are that list and nothing else;
--   * for an account alert the target is the user the alert's account is
--     linked to, the account is present and is not an administrator's, and
--     there are no parameters;
--   * the clinic has the operator switched on.
-- Only the AI operator's request may name an alert here.
--
-- The rule binds the application role, the only role the API acts as. A
-- session of the database's owner (a migration, a test fixture) is not held
-- to it: such a session could drop the trigger anyway. Rows written before
-- this migration are untouched, which is why this is a trigger on insert and
-- not a check constraint: a check, even NOT VALID, is applied again whenever
-- an old row's status is updated.
create function action_requests_operator_scope() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_kind text;
  v_severity text;
  v_status text;
  v_device uuid;
  v_account uuid;
  v_user uuid;
  v_admin boolean;
  v_removed boolean;
  v_allow text;
  v_enabled boolean;
begin
  if new.requested_by <> 'ai_operator' then
    if new.alert_id is not null then
      raise exception 'only a request of the AI operator names an alert' using errcode = 'CY025';
    end if;
    return new;
  end if;
  if current_setting('role', true) is distinct from 'cyreva_app' then
    return new;
  end if;
  if new.alert_id is null then
    raise exception 'the AI operator may request an action only for an alert' using errcode = 'CY025';
  end if;
  select c.operator_enabled into v_enabled from public.clinics c where c.id = new.clinic_id;
  if not coalesce(v_enabled, false) then
    raise exception 'the AI operator is switched off for this clinic' using errcode = 'CY025';
  end if;
  select a.kind, a.severity, a.status, a.device_id, a.account_id
    into v_kind, v_severity, v_status, v_device, v_account
    from public.alerts a where a.id = new.alert_id and a.clinic_id = new.clinic_id
    for share;
  if not found or v_status not in ('open', 'responding', 'contained') then
    raise exception 'no open alert of this clinic for this request' using errcode = 'CY025';
  end if;
  if new.action is distinct from public.operator_alert_action(v_kind, v_severity) then
    raise exception 'not the action the table gives for this alert' using errcode = 'CY025';
  end if;
  if v_device is not null then
    if new.target_id is distinct from v_device::text then
      raise exception 'the target is not the alert''s device' using errcode = 'CY025';
    end if;
    select l.allow into v_allow from public.clinic_isolation_allowlists l where l.clinic_id = new.clinic_id;
    if not found then
      raise exception 'the clinic has no care-safe allow-list' using errcode = 'CY025';
    end if;
    if new.params is distinct from (case when v_allow = '' then '{}'::jsonb
                                         else jsonb_build_object('allow', v_allow) end) then
      raise exception 'the parameters are not the clinic''s allow-list' using errcode = 'CY025';
    end if;
  else
    select i.user_id, i.is_admin, i.removed_at is not null into v_user, v_admin, v_removed
      from public.identity_accounts i where i.id = v_account and i.clinic_id = new.clinic_id;
    if not found or v_removed or v_admin or v_user is null or new.target_id is distinct from v_user::text then
      raise exception 'the target is not the user of the alert''s account, or that account is not one to act on'
        using errcode = 'CY025';
    end if;
    if new.params is distinct from '{}'::jsonb then
      raise exception 'this action takes no parameters' using errcode = 'CY025';
    end if;
  end if;
  return new;
end $$;

create trigger action_requests_operator_scope before insert on action_requests
  for each row execute function action_requests_operator_scope();

-- 3. What the operator worked on -------------------------------------------------------------
-- One row per piece of work: an alert, a ticket as it stood at one message
-- from the clinic, or a day's brief.
--   subject_id   the alert, the ticket, or (brief) the clinic
--   trigger_id   what made the work due: the alert's id, the id of the
--                ticket's latest public message from the clinic (the ticket's
--                own id when it has none), or the brief's date (UTC)
--   state        running     claimed; lease_until says until when
--                done        finished as intended (a ticket task also when a
--                            newer message from the clinic took its place:
--                            outcome 'superseded', nothing written)
--                handed_off  left to a person: the model escalated or failed,
--                            too many of its calls were refused, or the work
--                            was given up after three attempts ('abandoned';
--                            the API then writes the note or the notice
--                            itself)
--                with_person a ticket task that ended without a write of
--                            its own because a person had the ticket
--                            (assigned, answered, or resolved it). Nothing
--                            is set on the ticket. Not final: if the ticket
--                            is later open and unassigned with no public
--                            message after the task's trigger, the task is
--                            claimed again, and the attempt counts
--                failed      the API did not answer the operator; claimed
--                            again, and the attempt counts
--                stopped     halted by a kill switch; claimed again once the
--                            switch is off, and the attempt counts
--   outcome      a fixed word for how it ended
--   attempts     how often it was claimed
-- Ids, fixed words and counts only. There is no free-text column.
create table operator_tasks (
  id                uuid primary key default gen_random_uuid(),
  clinic_id         uuid not null references clinics (id),
  kind              text not null check (kind in ('alert', 'ticket', 'brief')),
  subject_id        uuid not null,
  trigger_id        text not null constraint operator_tasks_trigger_id_check check (trigger_id ~ '^[0-9a-f-]{10,36}$'),
  state             text not null default 'running'
                      check (state in ('running', 'done', 'handed_off', 'failed', 'stopped', 'with_person')),
  outcome           text check (outcome in (
                      'completed', 'replied', 'escalated',
                      'fallback_model_error', 'fallback_timeout', 'fallback_budget', 'fallback_refusals',
                      'fallback_no_result', 'stopped', 'abandoned', 'api_error', 'superseded', 'with_person')),
  action_request_id uuid,
  attempts          integer not null default 1 check (attempts between 1 and 10),
  lease_until       timestamptz not null,
  turns             integer not null default 0 check (turns between 0 and 1000),
  input_tokens      integer not null default 0 check (input_tokens >= 0),
  output_tokens     integer not null default 0 check (output_tokens >= 0),
  refused_calls     integer not null default 0 check (refused_calls between 0 and 1000),
  model_id          text constraint operator_tasks_model_id_check check (model_id ~ '^[a-z0-9.-]{1,64}$'),
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  finished_at       timestamptz,
  constraint operator_tasks_once unique (clinic_id, kind, subject_id, trigger_id),
  constraint operator_tasks_clinic_id_id_key unique (clinic_id, id),
  constraint operator_tasks_request_same_clinic
    foreign key (clinic_id, action_request_id) references action_requests (clinic_id, id),
  constraint operator_tasks_finished_follows_state
    check ((state in ('done', 'handed_off')) = (finished_at is not null)),
  constraint operator_tasks_outcome_follows_state
    check ((state = 'running') = (outcome is null)
           and (state <> 'stopped' or outcome = 'stopped')
           and (state <> 'done' or outcome in ('completed', 'replied', 'superseded'))
           and (state <> 'failed' or outcome = 'api_error')
           and (state = 'with_person') = (coalesce(outcome, '') = 'with_person')
           and (state <> 'with_person' or kind = 'ticket')),
  constraint operator_tasks_request_only_for_alert
    check (action_request_id is null or kind = 'alert')
);
create index operator_tasks_recent on operator_tasks (clinic_id, created_at desc);
create index operator_tasks_open on operator_tasks (clinic_id, lease_until)
  where state in ('running', 'stopped', 'failed', 'with_person');

-- A finished task (done, handed_off) never changes (CY026); what a task is
-- about never changes; the times are the database's.
create function operator_tasks_before_write() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$
begin
  if tg_op = 'INSERT' then
    new.created_at := now();
    new.updated_at := now();
    new.finished_at := case when new.state in ('done', 'handed_off') then now() end;
    return new;
  end if;
  if old.state in ('done', 'handed_off') then
    raise exception 'a finished operator task does not change' using errcode = 'CY026';
  end if;
  new.id := old.id;
  new.clinic_id := old.clinic_id;
  new.kind := old.kind;
  new.subject_id := old.subject_id;
  new.trigger_id := old.trigger_id;
  new.created_at := old.created_at;
  new.updated_at := now();
  new.finished_at := case when new.state in ('done', 'handed_off') then now() end;
  return new;
end $$;

create trigger operator_tasks_before_write before insert or update on operator_tasks
  for each row execute function operator_tasks_before_write();

create function operator_records_no_delete() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$ begin raise exception '% rows are not deleted', tg_table_name; end $$;

create trigger operator_tasks_no_delete before delete on operator_tasks
  for each row execute function operator_records_no_delete();
create trigger operator_tasks_no_truncate before truncate on operator_tasks
  for each statement execute function operator_records_no_delete();

-- 4. What the manager is told -------------------------------------------------------------------
-- One update per task. `facts` is written by the platform from its own rows
-- (what the alert was, what was requested and what became of it, the day's
-- counts and the sentences the API's code made of them): ids, fixed words,
-- numbers and fixed sentences. `body` is what the model wrote in an incident
-- notice, and is null when the model produced nothing usable and the platform
-- wrote the notice alone. A daily brief never has a body: it is written by
-- the platform from its figures, and no model is asked. The API returns body
-- marked as model-written.

-- Model-written text: 1 to p_max characters, the characters a ticket body may
-- hold less the ones that hide or reorder text (soft hyphen, zero-width space
-- and joiners, direction marks, word joiner, byte order mark, and control
-- characters other than line feed and tab), and nothing that reads as an
-- address. Looked for after Unicode NFKC folding, in lower case, and with the
-- ideographic full stops (U+3002, U+FF0E, U+FF61) read as a dot, so that
-- fullwidth and other compatibility forms are caught: any "://", "mailto:"
-- and "tel:", a UNC path, an e-mail address, a host name (a letter or digit,
-- a dot, two letters: "evil.example", "www.x", and also a file name such as
-- "notes.docx", which is refused too), and a dot written "[.]".
-- The API (operatorTextOk) and the operator (tools.ts) hold the same pattern
-- and the same set of characters, in ASCII classes only so that the three
-- agree.
create function operator_text_ok(p text, p_max integer) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, public, pg_temp
  as $$
    select coalesce(public.ticket_body_ok(p) and char_length(p) <= p_max
                    and p !~ '[\u0001-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]'
                    and regexp_replace(lower(normalize(p, NFKC)), '[\u3002\uff0e\uff61]', '.', 'g')
                        !~ '://|(^|[^a-z])(mailto|tel):|\\\\[a-z0-9]|[a-z0-9]@[a-z0-9]|[a-z0-9]\.[a-z]{2}|\[\.\]',
                    false)
  $$;

-- A notice does not ask for an approval in the model's words: what waits for
-- the manager's approval is in the platform's facts and nowhere else.
create function operator_text_no_approval(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, public, pg_temp
  as $$ select coalesce(lower(normalize(p, NFKC)) !~ 'approv', false) $$;

-- The whole shape of a body: exactly the fields of an incident notice, each bounded.
create function manager_update_body_ok(p_kind text, p_body jsonb) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, public, pg_temp
  as $$
    select coalesce(
      jsonb_typeof(p_body) = 'object'
      and case p_kind
        when 'incident_notice' then
          (select count(*) from jsonb_object_keys(p_body)) = 4
          and p_body->>'assessment' in ('likely_malicious', 'likely_benign', 'unclear')
          and jsonb_typeof(p_body->'whatHappened') = 'string'
          and public.operator_text_ok(p_body->>'whatHappened', 600)
          and public.operator_text_no_approval(p_body->>'whatHappened')
          and jsonb_typeof(p_body->'managerShouldDo') = 'string'
          and public.operator_text_ok(p_body->>'managerShouldDo', 600)
          and public.operator_text_no_approval(p_body->>'managerShouldDo')
          and jsonb_typeof(p_body->'managerActionNeeded') = 'boolean'
        -- A daily brief has no body: no text of a model's is stored for one.
        else false end,
      false)
  $$;

create table manager_updates (
  id         uuid primary key default gen_random_uuid(),
  clinic_id  uuid not null references clinics (id),
  task_id    uuid not null,
  kind       text not null check (kind in ('incident_notice', 'daily_brief')),
  body       jsonb constraint manager_updates_body_check check (body is null or manager_update_body_ok(kind, body)),
  facts      jsonb not null constraint manager_updates_facts_check
               check (jsonb_typeof(facts) = 'object' and octet_length(facts::text) <= 8192),
  created_at timestamptz not null default now(),
  constraint manager_updates_one_per_task unique (task_id),
  constraint manager_updates_task_same_clinic
    foreign key (clinic_id, task_id) references operator_tasks (clinic_id, id)
);
create index manager_updates_recent on manager_updates (clinic_id, created_at desc, id);

-- Append-only; the kind follows the task's (CY027).
create function manager_updates_before_insert() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_kind text;
begin
  select t.kind into v_kind from public.operator_tasks t
    where t.id = new.task_id and t.clinic_id = new.clinic_id;
  if v_kind is null
     or new.kind is distinct from (case v_kind when 'alert' then 'incident_notice' when 'brief' then 'daily_brief' end) then
    raise exception 'this task does not take an update of this kind' using errcode = 'CY027';
  end if;
  new.created_at := now();
  return new;
end $$;

create trigger manager_updates_before_insert before insert on manager_updates
  for each row execute function manager_updates_before_insert();
create trigger manager_updates_no_change before update or delete on manager_updates
  for each row execute function operator_records_no_delete();
create trigger manager_updates_no_truncate before truncate on manager_updates
  for each statement execute function operator_records_no_delete();

-- 4b. Refusals, counted ------------------------------------------------------------------------
-- How often the API or the operator's own code refused something the
-- operator's token asked for, per clinic, token and clock hour. The first
-- twenty of an hour are also written to the audit log, one entry each; after
-- that only this count grows, so that a token that asks for refused things
-- in a loop cannot fill the audit log. Ids, a time and a number.
create table operator_refusals (
  clinic_id uuid not null references clinics (id),
  token_id  text not null constraint operator_refusals_token_id_check check (token_id ~ '^[A-Za-z0-9_.@-]{1,100}$'),
  hour      timestamptz not null constraint operator_refusals_hour_check check (hour = date_trunc('hour', hour)),
  refused   integer not null check (refused between 1 and 1000000000),
  primary key (clinic_id, token_id, hour)
);

create trigger operator_refusals_no_delete before delete on operator_refusals
  for each row execute function operator_records_no_delete();
create trigger operator_refusals_no_truncate before truncate on operator_refusals
  for each statement execute function operator_records_no_delete();

-- 5. Row-level security ------------------------------------------------------------------------
-- A task is the provider's working record: a clinic-scoped session (a
-- manager) sees none. An update is for the manager to read, and only a
-- provider-scoped session writes one.

alter table operator_tasks  enable row level security;
alter table manager_updates enable row level security;
alter table operator_refusals enable row level security;

create policy provider_only on operator_tasks
  using (app_provider_can_access(clinic_id)) with check (app_provider_can_access(clinic_id));
create policy provider_only on operator_refusals
  using (app_provider_can_access(clinic_id)) with check (app_provider_can_access(clinic_id));
create policy tenant_read on manager_updates for select
  using (app_can_access(clinic_id));
create policy provider_insert on manager_updates for insert
  with check (app_provider_can_access(clinic_id));

grant select on operator_tasks, manager_updates to cyreva_app;
grant insert (clinic_id, kind, subject_id, trigger_id, lease_until) on operator_tasks to cyreva_app;
grant update (state, outcome, action_request_id, attempts, lease_until, turns, input_tokens, output_tokens,
              refused_calls, model_id)
  on operator_tasks to cyreva_app;
grant insert (clinic_id, task_id, kind, body, facts) on manager_updates to cyreva_app;
grant select on operator_refusals to cyreva_app;
grant insert (clinic_id, token_id, hour, refused) on operator_refusals to cyreva_app;
grant update (refused) on operator_refusals to cyreva_app;

-- 6. What is due ---------------------------------------------------------------------------------
-- The clinic's work for the operator, in the order it is taken: a task to
-- take up again (stopped by a kill switch, or its lease ran out), then
-- alerts, then tickets, then the day's brief. Runs as the caller, so
-- row-level security applies: it answers only about a clinic the session may
-- see. Reads only; ids and fixed words.
--
--   * A task is taken up again when a kill switch stopped it, when the API
--     did not answer the operator ('failed'), or when its lease ran out; and
--     a ticket task that ended because a person had the ticket
--     ('with_person') when that ticket is open again with nobody: not
--     assigned to a technician, and no public message after the task's
--     trigger (a newer message from the clinic is a task of its own).
--   * An alert is due while it is open, responding or contained, was raised
--     in the last seven days and after the operator was switched on for the
--     clinic, and has no task. Where detection's fixed rule applies to it,
--     it waits for detection's response, for at most two minutes.
--   * A ticket is due while it is open (new, or the clinic has answered),
--     is not assigned to a technician, and has no task for its latest public
--     message from the clinic, which was written in the last seven days and
--     after the operator was switched on. A ticket a technician opened with
--     no word from the clinic is not the operator's.
--   * The brief is due once per UTC date, from the configured hour.
create function operator_due(p_clinic uuid)
  returns table (ord integer, kind text, subject_id uuid, trigger_id text, task_id uuid)
  language sql stable set search_path = pg_catalog, public, pg_temp
  as $$
    (select 0, t.kind, t.subject_id, t.trigger_id, t.id
       from public.operator_tasks t
      where t.clinic_id = p_clinic
        and (t.state in ('stopped', 'failed') or (t.state = 'running' and t.lease_until < clock_timestamp())
             or (t.state = 'with_person' and exists (
                   select from public.tickets k
                    where k.clinic_id = t.clinic_id and k.id = t.subject_id and k.status = 'open'
                      and (k.assigned_to is null or k.assigned_to like 'ai\_operator:%')
                      and not exists (
                            select from public.ticket_messages m
                             where m.clinic_id = k.clinic_id and m.ticket_id = k.id and m.visibility = 'public'
                               and m.created_at > coalesce(
                                     (select x.created_at from public.ticket_messages x
                                       where x.clinic_id = k.clinic_id and x.ticket_id = k.id
                                         and x.id::text = t.trigger_id),
                                     k.created_at)))))
      order by t.created_at, t.id limit 1)
    union all
    (select 1, 'alert', a.id, a.id::text, null::uuid
       from public.alerts a
      where a.clinic_id = p_clinic and a.status in ('open', 'responding', 'contained')
        and a.created_at > now() - interval '7 days'
        and a.created_at > (select c.operator_enabled_at from public.clinics c where c.id = p_clinic)
        and (a.response_outcome is not null
             or public.alert_response_action(a.kind, a.severity) is null
             or a.created_at < now() - interval '2 minutes')
        and not exists (select from public.operator_tasks t
                         where t.clinic_id = p_clinic and t.kind = 'alert' and t.subject_id = a.id)
      order by a.created_at, a.id limit 1)
    union all
    (select 2, 'ticket', k.id, coalesce(m.id::text, k.id::text), null::uuid
       from public.tickets k
       left join lateral (
         select m.id, m.created_at from public.ticket_messages m
          where m.clinic_id = k.clinic_id and m.ticket_id = k.id
            and m.visibility = 'public' and m.author_kind in ('staff', 'manager')
          order by m.created_at desc, m.id desc limit 1) m on true
      where k.clinic_id = p_clinic and k.status = 'open'
        and (k.assigned_to is null or k.assigned_to like 'ai\_operator:%')
        and (m.id is not null or k.opened_via in ('agent', 'manager'))
        and coalesce(m.created_at, k.created_at) > now() - interval '7 days'
        and coalesce(m.created_at, k.created_at)
            > (select c.operator_enabled_at from public.clinics c where c.id = p_clinic)
        and not exists (select from public.operator_tasks t
                         where t.clinic_id = p_clinic and t.kind = 'ticket' and t.subject_id = k.id
                           and t.trigger_id = coalesce(m.id::text, k.id::text))
      order by coalesce(m.created_at, k.created_at), k.id limit 1)
    union all
    (select 3, 'brief', p_clinic, ((now() at time zone 'utc')::date)::text, null::uuid
      where extract(hour from now() at time zone 'utc') >= (select s.operator_brief_hour_utc from public.platform_settings s)
        and exists (select from public.clinics c where c.id = p_clinic)
        and not exists (select from public.operator_tasks t
                         where t.clinic_id = p_clinic and t.kind = 'brief'
                           and t.trigger_id = ((now() at time zone 'utc')::date)::text))
    order by 1
  $$;

-- 6b. Detection joins the operator's request -------------------------------------------------------
-- An alert the operator answered at medium can rise to high or critical, and
-- then detection's fixed rule answers it. Detection must not put a second
-- isolation or revocation beside one of the operator's that is under way or
-- in place: it joins that request (the API, alerts.ts), which means the
-- alert's action_request_id names a request of the AI operator. 0010's
-- alerts_before_update allowed detection's own requests only (CY022); it is
-- restated here with that one change, in two places: the request may be
-- detection's or the AI operator's. Everything else it checks is unchanged
-- and applies to both: the action is the fixed rule's, the target is the
-- alert's own device or the user its account is linked to, never an
-- administrator's, and a join is recorded only while the request is under
-- way, in place, or covers the alert's signal.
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
         or v_request.requested_by not in ('detection', 'ai_operator')
         or v_request.action is distinct from public.alert_response_action(old.kind, new.severity)
         or v_request.target_id is distinct from old.device_id::text then
        raise exception 'the response must be a request of detection or of the AI operator for this alert''s device'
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
         or not ((v_request.requested_by = 'detection' and v_request.requester_id = 'account')
                 or v_request.requested_by = 'ai_operator')
         or v_request.action is distinct from public.alert_response_action(old.kind, new.severity) then
        raise exception 'the response must be a revocation by detection or by the AI operator for this alert''s account'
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

-- 6c. A device's result text stays out of the audit log for the operator's commands too --------
-- 0009 restated gateway_checkin so that the audit entry for the result of a
-- command DETECTION requested (command.result, command.result_after_cancel)
-- holds the size of the device's result text ('detail_bytes') and not the
-- text. Since this migration the AI operator's isolations are started by
-- alerts a device raised, exactly as detection's are, so the same holds for
-- them: the function is restated here with that one change (the flag
-- by_detection is true for a request of detection OR of the AI operator).
-- The text itself is still stored, cut to 512 bytes, in
-- commands.result_detail, and the API returns it marked untrusted. For a
-- command a person requested the entry holds the text as before. Nothing
-- else in the function is changed.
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
           coalesce((select ar.requested_by in ('detection', 'ai_operator') from public.action_requests ar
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

-- 7. Function privileges -------------------------------------------------------------------------

revoke all on function operator_alert_action(text, text) from public;
revoke all on function action_requests_operator_scope() from public;
revoke all on function operator_tasks_before_write() from public;
revoke all on function operator_records_no_delete() from public;
revoke all on function clinics_operator_stamp() from public;
revoke all on function operator_text_ok(text, integer) from public;
revoke all on function operator_text_no_approval(text) from public;
revoke all on function manager_update_body_ok(text, jsonb) from public;
revoke all on function manager_updates_before_insert() from public;
revoke all on function operator_due(uuid) from public;

-- The check constraint on manager_updates runs as the writer; the API reads
-- the table and the list of what is due.
grant execute on function operator_alert_action(text, text), operator_text_ok(text, integer),
  operator_text_no_approval(text), manager_update_body_ok(text, jsonb), operator_due(uuid) to cyreva_app;
