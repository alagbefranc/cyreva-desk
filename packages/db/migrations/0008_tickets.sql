-- End-user IT support tickets.
--
-- A ticket's subject and its message bodies are free text typed by clinic
-- staff, or by anyone who can type on a clinic computer. They are data: no
-- function, trigger or policy here reads them to decide anything, and they
-- are never copied into the audit log. They may contain patient information.
-- The only thing ever looked at in them is their length and whether they hold
-- one of the characters listed in section 0.
--
-- Lock order. Every writer here, and gateway_checkin and gateway_enrol as
-- redefined in section 6, takes the clinic's audit lock,
--   pg_advisory_xact_lock(hashtextextended(clinic_id::text, 0)),
-- before it locks or inserts anything that locks: the enrolment token row,
-- the device row, the clinic's ticket counter, a ticket, a message, a link,
-- and the clinic, user, device and action request rows their foreign keys
-- lock. To learn which clinic's lock to take, the gateway functions first
-- read the device or the token without a lock. The API's audited
-- transactions follow the same order. See ADR 0008.
--
-- gateway_enrol_clinic (section 7) only reads. The gateway calls it before an
-- enrolment waits for anything, to learn the clinic and to refuse a token
-- that gateway_enrol would refuse.
--
-- None of these functions sets a lock timeout. The gateway sets lock_timeout
-- and statement_timeout on its sessions (services/gateway/pgstore.go), and
-- the API sets them in each transaction.

-- 0. Text and identifier rules --------------------------------------------------------
-- The same rules are in internal/protocol/protocol.go (Go) and
-- services/api/src/tickets.ts; one list of test vectors,
-- services/gateway/testdata/ticket_text_vectors.json, is run against all three.
-- The character lists are fixed code point ranges, not Unicode properties, so
-- they do not depend on the server's locale or Unicode version. They assume a
-- UTF8 database.

-- A request nonce: 1 to 64 of A-Z a-z 0-9 _ -. The agent sends 32 hex digits.
create function gateway_nonce_ok(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$ select p ~ '^[A-Za-z0-9_-]{1,64}$' $$;

-- A subject: 1 to 200 characters on one line.
--   * None of: C0 and C1 control characters (U+0001-001F, U+007F-009F), the
--     line and paragraph separators (U+2028, U+2029), the bidirectional
--     embedding, override and isolate controls (U+202A-202E, U+2066-2069).
--   * At least one character that shows: not a space, control, zero-width or
--     formatting character, filler, variation selector or tag.
create function ticket_subject_ok(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select char_length(p) between 1 and 200
       and p !~ '[\u0001-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]'
       and p ~ ('[^\u0001-\u0020\u007f-\u00a0\u00ad\u034f\u061c\u115f\u1160\u1680\u17b4\u17b5\u180b-\u180f'
                || '\u2000-\u200f\u2028-\u202f\u205f-\u206f\u2800\u3000\u3164\ufe00-\ufe0f\ufeff\uffa0'
                || '\ufff9-\ufffb\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]')
  $$;

-- A message body: 1 to 8000 bytes. The characters refused in a subject are
-- refused here too, except tab, line feed, and carriage return directly
-- before a line feed.
create function ticket_body_ok(p text) returns boolean
  language sql immutable parallel safe set search_path = pg_catalog, pg_temp
  as $$
    select octet_length(p) between 1 and 8000
       and p !~ '[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]'
       and p !~ '\r(?!\n)'
  $$;

-- 1. Tables -----------------------------------------------------------------------

-- Last ticket number handed out per clinic. Written only by tickets_before_insert.
create table ticket_counters (
  clinic_id   uuid primary key references clinics (id),
  last_number integer not null check (last_number > 0)
);

-- status:
--   open               new, or the clinic has answered
--   waiting_on_staff   Cyreva is waiting for the clinic
--   waiting_on_cyreva  the clinic is waiting for Cyreva
--   resolved           answered; a reply from the clinic reopens it
--   closed             finished; only a public message from the clinic reopens it
-- opened_by, assigned_to, ticket_messages.author_id and ticket_links.linked_by
-- name principals and are held to a pattern, so none of them can carry a
-- sentence or a line break:
--   opened_by    "<kind>:<id>", the kind fixed by opened_via: "device:<device
--                id>" for 'agent', else "manager:", "technician:" or
--                "ai_operator:". For a clinic-scoped session the id must be a
--                manager of that clinic (row-level security, section 3).
--   assigned_to  "technician:<id>" or "ai_operator:<id>", and the id must be
--                an unrevoked, unexpired API principal of the clinic's
--                provider (tickets_before_update). Only a provider-scoped
--                session may change it.
-- An id is 1 to 100 of A-Z a-z 0-9 _ . @ -.
create table tickets (
  id                uuid primary key default gen_random_uuid(),
  clinic_id         uuid not null references clinics (id),
  -- Per clinic, from 1, in the order tickets were opened. Set by trigger.
  number            integer not null,
  subject           text not null
                      constraint tickets_subject_check check (ticket_subject_ok(subject)),
  category          text not null default 'it_support'
                      check (category in ('it_support', 'security', 'access', 'other')),
  priority          text not null default 'normal'
                      check (priority in ('low', 'normal', 'high', 'urgent')),
  status            text not null default 'open'
                      check (status in ('open', 'waiting_on_staff', 'waiting_on_cyreva', 'resolved', 'closed')),
  requester_user    uuid,
  device_id         uuid,
  opened_via        text not null check (opened_via in ('agent', 'manager', 'technician', 'ai_operator')),
  opened_by         text not null
                      constraint tickets_opened_by_check
                        check (opened_by ~ '^(device|manager|technician|ai_operator):[A-Za-z0-9_.@-]{1,100}$'),
  security_flag     boolean not null default false,
  assigned_to       text constraint tickets_assigned_to_check
                        check (assigned_to ~ '^(technician|ai_operator):[A-Za-z0-9_.@-]{1,100}$'),
  created_at        timestamptz not null default now(),
  first_response_at timestamptz,
  resolved_at       timestamptz,
  constraint tickets_clinic_id_id_key unique (clinic_id, id),
  constraint tickets_clinic_id_number_key unique (clinic_id, number),
  constraint tickets_requester_same_clinic
    foreign key (clinic_id, requester_user) references users (clinic_id, id),
  constraint tickets_device_same_clinic
    foreign key (clinic_id, device_id) references devices (clinic_id, id),
  constraint tickets_resolved_at_follows_status
    check ((resolved_at is not null) = (status in ('resolved', 'closed'))),
  constraint tickets_opened_by_matches_origin
    check (split_part(opened_by, ':', 1) = case opened_via when 'agent' then 'device' else opened_via end)
);
create index tickets_by_status on tickets (clinic_id, status, number desc);
-- For the per-device rate limit.
create index tickets_from_device on tickets (device_id, created_at) where opened_via = 'agent';

-- Append-only. An internal note is never written by the clinic side.
-- author_id is the author's id as the token or the gateway gave it (a user
-- id, "tech-1", "device:<device id>"): 1 to 128 of A-Z a-z 0-9 _ . : @ -.
create table ticket_messages (
  id          uuid primary key default gen_random_uuid(),
  clinic_id   uuid not null references clinics (id),
  ticket_id   uuid not null,
  author_kind text not null check (author_kind in ('staff', 'manager', 'technician', 'ai_operator', 'system')),
  author_id   text not null
                constraint ticket_messages_author_id_check check (author_id ~ '^[A-Za-z0-9_.:@-]{1,128}$'),
  body        text not null constraint ticket_messages_body_check check (ticket_body_ok(body)),
  visibility  text not null default 'public' check (visibility in ('public', 'internal')),
  created_at  timestamptz not null default now(),
  constraint ticket_messages_ticket_same_clinic
    foreign key (clinic_id, ticket_id) references tickets (clinic_id, id),
  constraint ticket_messages_internal_author
    check (visibility = 'public' or author_kind in ('technician', 'ai_operator', 'system'))
);
create index ticket_messages_by_ticket on ticket_messages (clinic_id, ticket_id, created_at, id);

-- A ticket and an action request that concern the same thing. A link records
-- a relation and nothing else: it does not request, approve or change the action.
create table ticket_links (
  clinic_id         uuid not null references clinics (id),
  ticket_id         uuid not null,
  action_request_id uuid not null,
  linked_by         text not null
                      constraint ticket_links_linked_by_check
                        check (linked_by ~ '^(manager|technician|ai_operator):[A-Za-z0-9_.@-]{1,100}$'),
  created_at        timestamptz not null default now(),
  primary key (ticket_id, action_request_id),
  constraint ticket_links_ticket_same_clinic
    foreign key (clinic_id, ticket_id) references tickets (clinic_id, id),
  constraint ticket_links_request_same_clinic
    foreign key (clinic_id, action_request_id) references action_requests (clinic_id, id)
);

alter table platform_settings
  add column agent_tickets_per_hour integer not null default 5
    check (agent_tickets_per_hour >= 0);

-- 2. Rules kept by triggers -------------------------------------------------------

-- The fixed table of status changes a caller may ask for. Nothing leaves
-- 'closed' this way: see ticket_message_before_insert.
create function ticket_transition_allowed(p_from text, p_to text) returns boolean
  language sql immutable set search_path = pg_catalog, public, pg_temp
  as $$
    select (p_from, p_to) in (
      ('open', 'waiting_on_staff'), ('open', 'waiting_on_cyreva'), ('open', 'resolved'),
      ('waiting_on_staff', 'open'), ('waiting_on_staff', 'waiting_on_cyreva'), ('waiting_on_staff', 'resolved'),
      ('waiting_on_cyreva', 'open'), ('waiting_on_cyreva', 'waiting_on_staff'), ('waiting_on_cyreva', 'resolved'),
      ('resolved', 'open'), ('resolved', 'closed'))
  $$;

-- True when p_assignee is "technician:<id>" or "ai_operator:<id>" and that
-- kind and id belong to an API token of the clinic's provider that is neither
-- revoked nor expired. security definer: api_tokens has no grants. Not
-- executable by the application role, so a clinic-scoped session cannot use
-- it to probe for the provider's principals.
create function ticket_assignable(p_clinic uuid, p_assignee text) returns boolean
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select exists (
      select from public.api_tokens t
      join public.clinics c on c.provider_id = t.provider_id
      where c.id = p_clinic
        and t.principal_kind in ('technician', 'ai_operator')
        and p_assignee = t.principal_kind || ':' || t.principal_id
        and t.revoked_at is null and (t.expires_at is null or t.expires_at > now()))
  $$;

-- Hands out the clinic's next number. Caller-supplied number, status and
-- times are overwritten, and a ticket starts unassigned. security definer:
-- the counter table has no grants.
create function tickets_before_insert() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
begin
  new.assigned_to := null;
  insert into public.ticket_counters as tc (clinic_id, last_number) values (new.clinic_id, 1)
    on conflict (clinic_id) do update set last_number = tc.last_number + 1
    returning tc.last_number into new.number;
  new.status := 'open';
  new.created_at := now();
  new.first_response_at := null;
  new.resolved_at := null;
  return new;
end $$;

create trigger tickets_before_insert before insert on tickets
  for each row execute function tickets_before_insert();

-- A direct update may change status only along ticket_transition_allowed and
-- cannot set first_response_at. The update made by ticket_message_before_insert
-- (one trigger level down) may set first_response_at and reopen the ticket.
-- resolved_at follows status. Raises CY013 for a status change not allowed.
-- assigned_to may be changed only by a session that is not clinic-scoped
-- (42501 otherwise), and only to null or to an active principal of the
-- clinic's provider (CY014). security definer: it calls ticket_assignable.
create function tickets_before_update() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
begin
  new.id := old.id;
  new.clinic_id := old.clinic_id;
  new.number := old.number;
  new.created_at := old.created_at;
  if new.assigned_to is distinct from old.assigned_to then
    if public.app_clinic_id() is not null then
      raise exception 'a clinic-scoped session cannot assign a ticket' using errcode = '42501';
    end if;
    -- A value that is not even shaped like a principal is left to
    -- tickets_assigned_to_check.
    if new.assigned_to ~ '^(technician|ai_operator):[A-Za-z0-9_.@-]{1,100}$'
       and not public.ticket_assignable(old.clinic_id, new.assigned_to) then
      raise exception 'assignee is not an active technician or AI operator of the clinic''s provider'
        using errcode = 'CY014';
    end if;
  end if;
  if pg_trigger_depth() < 2 then
    new.first_response_at := old.first_response_at;
    if new.status <> old.status and not public.ticket_transition_allowed(old.status, new.status) then
      raise exception 'ticket status cannot change from % to %', old.status, new.status
        using errcode = 'CY013';
    end if;
  elsif new.status <> old.status and new.status <> 'open' then
    raise exception 'ticket status cannot change from % to %', old.status, new.status
      using errcode = 'CY013';
  end if;
  new.resolved_at := case when new.status in ('resolved', 'closed')
                          then coalesce(old.resolved_at, now()) end;
  return new;
end $$;

create trigger tickets_before_update before update on tickets
  for each row execute function tickets_before_update();

-- What a new message does to its ticket. It looks at who wrote the message
-- and whether it is public, never at the text.
--   * The first public message from a technician or the AI operator sets
--     first_response_at.
--   * A public message from the clinic side (staff, manager) reopens a ticket
--     that is waiting on staff, resolved or closed.
--   * A technician or the AI operator cannot post publicly on a closed
--     ticket (CY012); an internal note is always accepted.
-- security definer: the writer of a message has no right to set these columns.
create function ticket_message_before_insert() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_status text;
  v_first timestamptz;
begin
  select t.status, t.first_response_at into v_status, v_first
    from public.tickets t
    where t.id = new.ticket_id and t.clinic_id = new.clinic_id
    for update;
  if not found then
    raise exception 'ticket not found in this clinic' using errcode = 'foreign_key_violation';
  end if;
  new.created_at := clock_timestamp();
  if new.visibility = 'public' then
    if new.author_kind in ('technician', 'ai_operator') then
      if v_status = 'closed' then
        raise exception 'ticket is closed' using errcode = 'CY012';
      end if;
      if v_first is null then
        update public.tickets t set first_response_at = new.created_at where t.id = new.ticket_id;
      end if;
    elsif new.author_kind in ('staff', 'manager')
          and v_status in ('waiting_on_staff', 'resolved', 'closed') then
      update public.tickets t set status = 'open' where t.id = new.ticket_id;
    end if;
  end if;
  return new;
end $$;

create trigger ticket_message_before_insert before insert on ticket_messages
  for each row execute function ticket_message_before_insert();

create function ticket_messages_immutable() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$ begin raise exception 'ticket_messages is append-only'; end $$;

create trigger ticket_messages_no_change before update or delete on ticket_messages
  for each row execute function ticket_messages_immutable();
create trigger ticket_messages_no_truncate before truncate on ticket_messages
  for each statement execute function ticket_messages_immutable();

-- 3. Row-level security -------------------------------------------------------------

-- True when the caller is provider-scoped (a technician or the AI operator)
-- and the clinic belongs to that provider. A clinic-scoped caller is a manager.
create function app_provider_can_access(target_clinic uuid) returns boolean
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select exists (
      select from public.clinics c
      where c.id = target_clinic and c.provider_id = public.app_provider_id())
  $$;

-- True when p_user is the id of a manager among the clinic's users. A
-- clinic-scoped session is a manager's, so the identity it stores on a
-- ticket, a message or a link must be one. The database cannot tell which
-- manager is calling; the API takes that from the token.
create function ticket_clinic_manager(p_clinic uuid, p_user text) returns boolean
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select exists (
      select from public.users u
      where u.clinic_id = p_clinic and u.id::text = p_user and u.role = 'manager'
        -- Answers only about a clinic the caller may see.
        and public.app_can_access(p_clinic))
  $$;

alter table ticket_counters enable row level security; -- no policies, no grants
alter table tickets         enable row level security;
alter table ticket_messages enable row level security;
alter table ticket_links    enable row level security;

create policy tenant_read on tickets for select
  using (app_can_access(clinic_id));
create policy tenant_update on tickets for update
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
-- Only the gateway function opens a ticket "from a clinic computer".
create policy tenant_insert on tickets for insert
  with check ((clinic_id = app_clinic_id() and opened_via = 'manager'
               and ticket_clinic_manager(clinic_id, substr(opened_by, 9)))
              or (app_provider_can_access(clinic_id) and opened_via in ('technician', 'ai_operator')));

-- A manager never sees an internal note, whatever query the API runs.
create policy tenant_read on ticket_messages for select
  using (app_provider_can_access(clinic_id)
         or (clinic_id = app_clinic_id() and visibility = 'public'));
create policy tenant_insert on ticket_messages for insert
  with check ((clinic_id = app_clinic_id() and author_kind = 'manager' and visibility = 'public'
               and ticket_clinic_manager(clinic_id, author_id))
              or (app_provider_can_access(clinic_id) and author_kind in ('technician', 'ai_operator')));

create policy tenant_read on ticket_links for select
  using (app_can_access(clinic_id));
create policy tenant_insert on ticket_links for insert
  with check ((clinic_id = app_clinic_id() and linked_by like 'manager:%'
               and ticket_clinic_manager(clinic_id, substr(linked_by, 9)))
              or (app_provider_can_access(clinic_id) and linked_by ~ '^(technician|ai_operator):'));

-- number, status at creation, created_at, first_response_at and resolved_at
-- are set by the triggers; the subject and the references never change.
grant select on tickets, ticket_messages, ticket_links to cyreva_app;
grant insert (clinic_id, subject, category, priority, requester_user, device_id, opened_via, opened_by,
              security_flag)
  on tickets to cyreva_app;
grant update (category, priority, status, security_flag, assigned_to) on tickets to cyreva_app;
grant insert (clinic_id, ticket_id, author_kind, author_id, body, visibility) on ticket_messages to cyreva_app;
grant insert (clinic_id, ticket_id, action_request_id, linked_by) on ticket_links to cyreva_app;

-- 4. Opening a ticket from a clinic computer ------------------------------------------

-- Opens a ticket for an enrolled device, linked to the device and to its
-- assigned user if it has one. p_details, when not empty, becomes the first
-- message. Both texts are stored as given.
--   * The nonce must pass gateway_nonce_ok. It is shared with check-ins: one
--     seen in the last 15 minutes is refused.
--   * The subject must pass ticket_subject_ok and the details, if any,
--     ticket_body_ok.
--   * At most platform_settings.agent_tickets_per_hour tickets per device in
--     any hour.
-- Locks, in this order: the clinic's audit lock, the device row (FOR UPDATE,
-- as gateway_checkin takes it), then through the inserts the nonce, the
-- clinic's counter, the ticket and the message. The audit lock also makes
-- the requests of one device run one at a time, so the hourly count holds.
-- Opening a ticket does not count as a check-in. The audit entry holds ids
-- and sizes, never the text. A refused request writes nothing.
-- Raises CY006 nonce not acceptable, CY005 subject or details not
-- acceptable, CY002 unknown device, CY001 repeated nonce, CY004 too many
-- tickets, in that order of checking.
create function gateway_open_ticket(p_device uuid, p_nonce text, p_subject text, p_details text)
  returns table (ticket_id uuid, ticket_number integer)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_clinic uuid;
  v_locked_clinic uuid;
  v_user uuid;
  v_limit integer;
  v_recent integer;
  v_ticket uuid;
  v_number integer;
  v_message uuid;
  v_details text := coalesce(p_details, '');
begin
  if not coalesce(public.gateway_nonce_ok(p_nonce), false) then
    raise exception 'nonce not acceptable' using errcode = 'CY006';
  end if;
  if not coalesce(public.ticket_subject_ok(p_subject), false)
     or (v_details <> '' and not public.ticket_body_ok(v_details)) then
    raise exception 'subject or details not acceptable' using errcode = 'CY005';
  end if;

  -- Read without a lock, only to learn which clinic's audit lock to take.
  select d.clinic_id into v_clinic
    from public.devices d where d.id = p_device and d.public_key is not null;
  if v_clinic is null then
    raise exception 'unknown device' using errcode = 'CY002';
  end if;

  -- Same key as audit_log_chain. Held until commit.
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));

  select d.clinic_id, d.assigned_user into v_locked_clinic, v_user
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

  select s.agent_tickets_per_hour into v_limit from public.platform_settings s;
  select count(*) into v_recent from public.tickets t
    where t.device_id = p_device and t.opened_via = 'agent'
      and t.created_at > now() - interval '1 hour';
  if v_recent >= v_limit then
    raise exception 'too many tickets from this device' using errcode = 'CY004';
  end if;

  insert into public.tickets (clinic_id, subject, requester_user, device_id, opened_via, opened_by)
    values (v_clinic, p_subject, v_user, p_device, 'agent', 'device:' || p_device::text)
    returning tickets.id, tickets.number into v_ticket, v_number;
  if v_details <> '' then
    insert into public.ticket_messages (clinic_id, ticket_id, author_kind, author_id, body)
      values (v_clinic, v_ticket, 'staff', 'device:' || p_device::text, v_details)
      returning ticket_messages.id into v_message;
  end if;
  insert into public.audit_log (clinic_id, actor, event, detail)
    values (v_clinic, 'gateway', 'ticket.opened',
            jsonb_build_object('ticket_id', v_ticket, 'number', v_number, 'opened_via', 'agent',
                               'device_id', p_device, 'requester_user', v_user,
                               'subject_chars', char_length(p_subject),
                               'message_id', v_message, 'body_bytes', octet_length(v_details)));
  ticket_id := v_ticket;
  ticket_number := v_number;
  return next;
end $$;

-- 5. Function privileges ------------------------------------------------------------

revoke all on function ticket_transition_allowed(text, text) from public;
revoke all on function tickets_before_insert() from public;
revoke all on function tickets_before_update() from public;
revoke all on function ticket_message_before_insert() from public;
revoke all on function ticket_messages_immutable() from public;
revoke all on function app_provider_can_access(uuid) from public;
revoke all on function gateway_open_ticket(uuid, text, text, text) from public;
revoke all on function gateway_nonce_ok(text) from public;
revoke all on function ticket_subject_ok(text) from public;
revoke all on function ticket_body_ok(text) from public;
revoke all on function ticket_assignable(uuid, text) from public;
revoke all on function ticket_clinic_manager(uuid, text) from public;

-- The check constraints and policies run as the caller, so the application
-- role needs the functions they call. ticket_assignable is not among them.
grant execute on function ticket_transition_allowed(text, text), app_provider_can_access(uuid),
  ticket_subject_ok(text), ticket_body_ok(text), ticket_clinic_manager(uuid, text) to cyreva_app;
grant execute on function gateway_open_ticket(uuid, text, text, text) to cyreva_gateway;

-- 6. One lock order for the gateway functions ----------------------------------------
-- gateway_checkin (0006) locked the device row first and took the clinic's
-- audit lock afterwards; gateway_enrol (0005) locked a device row found by
-- its key and audited afterwards. A ticket write takes the audit lock first
-- and the device row second, so the two orders could deadlock. Both
-- functions are restated here with the audit lock first and are otherwise
-- as they were, except that gateway_checkin now also refuses a nonce that
-- fails gateway_nonce_ok (CY006) before it looks at anything else.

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
           c.action as command_action, c.sent_at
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
                                   'status', r.rstatus, 'detail', v_detail,
                                   'was_sent', v_cmd.sent_at is not null));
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
                                   'status', r.rstatus, 'detail', v_detail));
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
                  where ar.id = c.action_request_id and ar.requested_by = 'ai_operator')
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
            where ar.id = c.action_request_id and ar.requested_by = 'ai_operator'))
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

-- As in 0005, with the clinic's audit lock taken before the token row is
-- updated and before any device row is locked or inserted.
create or replace function gateway_enrol(p_token_hash bytea, p_hostname text, p_platform text, p_public_key bytea)
  returns uuid
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_clinic uuid;
  v_device uuid;
  v_device_clinic uuid;
  v_seen timestamptz;
begin
  -- Read without a lock, only to learn which clinic's audit lock to take. A
  -- token never changes its clinic.
  select t.clinic_id into v_clinic
    from public.enrolment_tokens t
    where t.token_hash = p_token_hash and t.used_at is null and t.expires_at > now();
  if v_clinic is not null then
    -- Same key as audit_log_chain. Held until commit.
    perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));
    -- Null again if the token was used or ran out while this waited.
    update public.enrolment_tokens t set used_at = now()
      where t.token_hash = p_token_hash and t.used_at is null and t.expires_at > now()
      returning t.clinic_id into v_clinic;
  end if;
  if v_clinic is null then
    select d.id into v_device
      from public.enrolment_tokens t
      join public.devices d on d.id = t.device_id and d.clinic_id = t.clinic_id
      where t.token_hash = p_token_hash and t.expires_at > now()
        and d.public_key = p_public_key;
    return v_device;
  end if;

  select d.id, d.clinic_id, d.last_seen_at into v_device, v_device_clinic, v_seen
    from public.devices d where d.public_key = p_public_key for update;
  if found then
    if v_device_clinic = v_clinic and v_seen is null then
      update public.enrolment_tokens t set device_id = v_device where t.token_hash = p_token_hash;
      insert into public.audit_log (clinic_id, actor, event, detail)
        values (v_clinic, 'gateway', 'device.enrolment_retried',
                jsonb_build_object('device_id', v_device, 'hostname', p_hostname, 'platform', p_platform));
      return v_device;
    end if;
    -- Another clinic's device, or one already in use. Raising also leaves the
    -- token unused.
    raise exception 'public key already enrolled' using errcode = 'unique_violation';
  end if;

  insert into public.devices (clinic_id, hostname, platform, public_key)
    values (v_clinic, p_hostname, p_platform, p_public_key)
    returning devices.id into v_device;
  update public.enrolment_tokens t set device_id = v_device where t.token_hash = p_token_hash;
  insert into public.audit_log (clinic_id, actor, event, detail)
    values (v_clinic, 'gateway', 'device.enrolled',
            jsonb_build_object('device_id', v_device, 'hostname', p_hostname, 'platform', p_platform));
  return v_device;
end $$;

-- 7. Which clinic an enrolment goes to -----------------------------------------------
-- The clinic gateway_enrol would enrol into with this token and key, or null
-- where it would return null: the token is unknown, has expired, or was used
-- by a device with another key. A plain read: no lock, nothing written, no
-- audit entry. The gateway calls it first, so that a request with a bad token
-- is refused without waiting for anything and a good one waits with the
-- other requests of its own clinic. gateway_enrol decides again under the
-- audit lock; this answer can be out of date by then.
create function gateway_enrol_clinic(p_token_hash bytea, p_public_key bytea) returns uuid
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
  select t.clinic_id
    from public.enrolment_tokens t
    where t.token_hash = p_token_hash and t.expires_at > now()
      and (t.used_at is null
           or exists (select 1 from public.devices d
                      where d.id = t.device_id and d.clinic_id = t.clinic_id
                        and d.public_key = p_public_key))
$$;
revoke all on function gateway_enrol_clinic(bytea, bytea) from public;
grant execute on function gateway_enrol_clinic(bytea, bytea) to cyreva_gateway;
