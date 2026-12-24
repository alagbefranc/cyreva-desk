-- Hardening from the first security review.

-- 1. search_path on privileged functions --------------------------------------
-- "set search_path = public" still searches pg_temp first for tables, so a
-- caller could shadow public.devices (and friends) with a temp table and
-- steer a security definer function. pg_temp must be listed explicitly, last.
-- Functions recreated below also schema-qualify every relation.

alter function app_can_access(uuid)  set search_path = pg_catalog, public, pg_temp;
alter function app_clinic_id()       set search_path = pg_catalog, public, pg_temp;
alter function app_provider_id()     set search_path = pg_catalog, public, pg_temp;
alter function gateway_device(uuid)  set search_path = pg_catalog, public, pg_temp;
alter function audit_row_hash(uuid, bigint, timestamptz, text, text, jsonb, bytea)
  set search_path = pg_catalog, public, pg_temp;
alter function audit_log_immutable() set search_path = pg_catalog, public, pg_temp;

-- Defence in depth: the service roles have no business creating temp objects.
do $$
begin
  execute format('revoke temporary on database %I from public', current_database());
end $$;

-- 2. Tenant-scoped foreign keys -----------------------------------------------
-- A row in one clinic must not be able to reference a row in another.

alter table sites           add constraint sites_clinic_id_id_key unique (clinic_id, id);
alter table users           add constraint users_clinic_id_id_key unique (clinic_id, id);
alter table devices         add constraint devices_clinic_id_id_key unique (clinic_id, id);
alter table action_requests add constraint action_requests_clinic_id_id_key unique (clinic_id, id);

alter table devices
  add constraint devices_site_same_clinic
    foreign key (clinic_id, site_id) references sites (clinic_id, id),
  add constraint devices_user_same_clinic
    foreign key (clinic_id, assigned_user) references users (clinic_id, id);
alter table device_facts
  add constraint device_facts_device_same_clinic
    foreign key (clinic_id, device_id) references devices (clinic_id, id);
alter table action_approvals
  add constraint action_approvals_request_same_clinic
    foreign key (clinic_id, action_request_id) references action_requests (clinic_id, id);
alter table commands
  add constraint commands_request_same_clinic
    foreign key (clinic_id, action_request_id) references action_requests (clinic_id, id);

-- Facts are written only by the gateway function; the API never needed this.
revoke insert on device_facts from cyreva_app;

-- A device key identifies exactly one device. Older releases accepted the
-- same key twice: the earliest device keeps it, later ones must enrol again.
do $$
declare
  r record;
begin
  for r in
    select d.id, d.clinic_id from public.devices d
    where d.public_key is not null and exists (
      select from public.devices o
      where o.public_key = d.public_key
        and (o.enrolled_at, o.id) < (d.enrolled_at, d.id))
    order by d.clinic_id, d.id
  loop
    update public.devices set public_key = null where id = r.id;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (r.clinic_id, 'migration', 'device.duplicate_key_cleared',
              jsonb_build_object('device_id', r.id));
  end loop;
end $$;
create unique index devices_public_key on devices (public_key) where public_key is not null;

-- 3. Manager tokens are tied to a real user -----------------------------------

alter table api_tokens add column user_id uuid;
-- principal_id used to be free text. A manager token that does not name a
-- user of its own clinic cannot be tied to anyone, so it is revoked.
update api_tokens t set user_id = u.id
  from users u
  where t.principal_kind = 'manager'
    and u.clinic_id = t.clinic_id and u.id::text = lower(t.principal_id);
update api_tokens set revoked_at = coalesce(revoked_at, now())
  where principal_kind = 'manager' and user_id is null;
alter table api_tokens
  add constraint api_tokens_manager_is_user
    check (principal_kind <> 'manager' or user_id is not null or revoked_at is not null),
  add constraint api_tokens_user_same_clinic
    foreign key (clinic_id, user_id) references users (clinic_id, id);

-- A manager token stops working the moment its user is no longer an active
-- manager of that clinic.
create or replace function auth_lookup_token(p_hash bytea)
  returns table (principal_kind text, principal_id text, provider_id uuid, clinic_id uuid)
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select t.principal_kind,
           case when t.principal_kind = 'manager' then t.user_id::text else t.principal_id end,
           t.provider_id, t.clinic_id
    from public.api_tokens t
    where t.token_hash = p_hash
      and t.revoked_at is null
      and (t.expires_at is null or t.expires_at > now())
      and (t.principal_kind <> 'manager' or exists (
            select from public.users u
            where u.id = t.user_id and u.clinic_id = t.clinic_id
              and u.role = 'manager' and u.status = 'active'))
  $$;

-- 4. Audit log ------------------------------------------------------------------
-- Version 2 hashes an unambiguous encoding (a JSON array) instead of fields
-- joined with '|'. Rows keep the version they were written with.

alter table audit_log add column hash_version smallint not null default 1;

create function audit_row_hash_v2(
  p_clinic uuid, p_seq bigint, p_at timestamptz, p_actor text,
  p_event text, p_detail jsonb, p_prev bytea
) returns bytea
  language sql immutable set search_path = pg_catalog, public, pg_temp
  as $$
    select sha256(convert_to(jsonb_build_array(
      p_clinic::text, p_seq,
      to_char(p_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
      p_actor, p_event, p_detail, encode(p_prev, 'hex'))::text, 'UTF8'))
  $$;

create or replace function audit_log_chain() returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  tail record;
begin
  perform pg_advisory_xact_lock(hashtextextended(new.clinic_id::text, 0));
  select a.seq, a.hash into tail
    from public.audit_log a where a.clinic_id = new.clinic_id
    order by a.seq desc limit 1;
  new.seq := coalesce(tail.seq, 0) + 1;
  new.prev_hash := coalesce(tail.hash, '\x'::bytea);
  new.at := clock_timestamp();
  new.hash_version := 2;
  new.hash := public.audit_row_hash_v2(new.clinic_id, new.seq, new.at, new.actor,
                                       new.event, new.detail, new.prev_hash);
  return new;
end $$;

-- Returns the first broken sequence number, or null if the chain is intact.
-- Raises when the caller cannot see the clinic, so "not visible" can never be
-- mistaken for "intact". This detects edits and gaps; detecting removal of
-- the newest entries needs the tail stored outside the database (not built).
create or replace function audit_log_verify(p_clinic uuid) returns bigint
  language plpgsql stable set search_path = pg_catalog, public, pg_temp
  as $$
declare
  r record;
  expected_prev bytea := '\x';
  expected_seq bigint := 1;
  expected_hash bytea;
begin
  if not exists (select from public.clinics c where c.id = p_clinic) then
    raise exception 'clinic not found or not accessible';
  end if;
  for r in select * from public.audit_log a where a.clinic_id = p_clinic order by a.seq loop
    expected_hash := case r.hash_version
      when 1 then public.audit_row_hash(r.clinic_id, r.seq, r.at, r.actor, r.event, r.detail, r.prev_hash)
      when 2 then public.audit_row_hash_v2(r.clinic_id, r.seq, r.at, r.actor, r.event, r.detail, r.prev_hash)
    end;
    if r.seq <> expected_seq or r.prev_hash <> expected_prev
       or expected_hash is null or r.hash <> expected_hash then
      return r.seq;
    end if;
    expected_prev := r.hash;
    expected_seq := r.seq + 1;
  end loop;
  return null;
end $$;

-- 5. Command lifecycle ----------------------------------------------------------
-- queued -> sent (handed to the device, awaiting acknowledgement)
--        -> delivered (device acknowledged) | cancelled (kill switch)
-- A sent command that is not acknowledged is handed over again after a lease.

alter table commands drop constraint commands_status_check;
alter table commands add constraint commands_status_check
  check (status in ('queued', 'sent', 'delivered', 'cancelled'));
alter table action_requests drop constraint action_requests_status_check;
alter table action_requests add constraint action_requests_status_check
  check (status in ('dispatched', 'pending_approval', 'not_run', 'cancelled'));

-- Older releases stored device and account ids as the caller typed them.
-- Lower-case them before the check below. A command that was still queued
-- under a mis-cased id never reached its device; it is cancelled and audited
-- rather than delivered late.
update action_requests set target_id = lower(target_id)
  where target_id <> lower(target_id)
    and target_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
do $$
declare
  r record;
begin
  for r in
    select c.id, c.clinic_id, c.action_request_id, c.action, c.status from public.commands c
    where c.target_kind in ('device', 'account') and c.target_id <> lower(c.target_id)
    order by c.clinic_id, c.created_at, c.id
  loop
    update public.commands c
      set target_id = lower(c.target_id),
          status = case when r.status = 'queued' then 'cancelled' else c.status end
      where c.id = r.id;
    if r.status = 'queued' then
      update public.action_requests ar set status = 'cancelled' where ar.id = r.action_request_id;
      insert into public.audit_log (clinic_id, actor, event, detail)
        values (r.clinic_id, 'migration', 'command.cancelled_by_migration',
                jsonb_build_object('command_id', r.id, 'action_request_id', r.action_request_id,
                                   'action', r.action, 'reason', 'target id was not canonical'));
    end if;
  end loop;
end $$;

alter table commands
  add constraint commands_target_canonical
    check (target_kind not in ('device', 'account')
           or target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  add column sent_at timestamptz;
drop index commands_queue;
create index commands_pending on commands (clinic_id, target_kind, target_id)
  where status in ('queued', 'sent');
grant update (status) on commands to cyreva_app;

alter table platform_settings
  add column min_checkin_interval_seconds integer not null default 5
    check (min_checkin_interval_seconds >= 0),
  add column command_lease_seconds integer not null default 120
    check (command_lease_seconds > 0);

alter table enrolment_tokens add column device_id uuid references devices (id);

-- 6. Gateway functions ----------------------------------------------------------

-- Consumes a single-use token and creates the device in one step. Returns
-- null when the token is unknown, expired or already used. Repeating the
-- call with the same token and the same key returns the same device, so an
-- agent whose first response was lost can retry safely.
create or replace function gateway_enrol(p_token_hash bytea, p_hostname text, p_platform text, p_public_key bytea)
  returns uuid
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_clinic uuid;
  v_device uuid;
begin
  update public.enrolment_tokens t set used_at = now()
    where t.token_hash = p_token_hash and t.used_at is null and t.expires_at > now()
    returning t.clinic_id into v_clinic;
  if v_clinic is null then
    select d.id into v_device
      from public.enrolment_tokens t
      join public.devices d on d.id = t.device_id
      where t.token_hash = p_token_hash and t.expires_at > now()
        and d.public_key = p_public_key;
    return v_device;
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

drop function gateway_checkin(uuid, text, jsonb);

-- Records a check-in. Acknowledged commands become delivered (and audited);
-- queued commands, and sent ones whose lease has run out, are handed over.
-- While a kill switch is on, commands requested by the AI operator are held.
-- Raises CY001 repeated nonce, CY002 unknown device, CY003 checking in too often.
create function gateway_checkin(p_device uuid, p_nonce text, p_facts jsonb, p_acks uuid[])
  returns table (id uuid, action text, params jsonb)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_clinic uuid;
  v_last timestamptz;
  v_min integer;
  v_lease integer;
  v_kill boolean;
  r record;
begin
  select d.clinic_id, d.last_seen_at into v_clinic, v_last
    from public.devices d where d.id = p_device for update;
  if v_clinic is null then
    raise exception 'unknown device' using errcode = 'CY002';
  end if;

  select s.min_checkin_interval_seconds, s.command_lease_seconds, s.ai_kill_switch
    into v_min, v_lease, v_kill from public.platform_settings s;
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

  -- Only store a fact when its value differs from the latest one on record.
  insert into public.device_facts (clinic_id, device_id, key, value, source)
    select v_clinic, p_device, f.key, f.value, 'agent'
    from jsonb_each(coalesce(p_facts, '{}'::jsonb)) f
    where f.value is distinct from (
      select df.value from public.device_facts df
      where df.device_id = p_device and df.clinic_id = v_clinic and df.key = f.key
      order by df.observed_at desc, df.id desc limit 1);

  for r in
    update public.commands c set status = 'delivered', delivered_at = now()
    where c.id = any (coalesce(p_acks, '{}'::uuid[]))
      and c.clinic_id = v_clinic and c.target_kind = 'device'
      and c.target_id = p_device::text and c.status = 'sent'
    returning c.id as command_id, c.action_request_id, c.action as command_action
  loop
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'gateway', 'command.delivered',
              jsonb_build_object('command_id', r.command_id, 'action_request_id', r.action_request_id,
                                 'action', r.command_action, 'device_id', p_device));
  end loop;

  select v_kill or cl.ai_kill_switch into v_kill from public.clinics cl where cl.id = v_clinic;

  return query
    update public.commands c set status = 'sent', sent_at = now()
    where c.clinic_id = v_clinic and c.target_kind = 'device'
      and c.target_id = p_device::text
      and (c.status = 'queued'
           or (c.status = 'sent' and c.sent_at < now() - make_interval(secs => v_lease)))
      and not (v_kill and exists (
            select from public.action_requests ar
            where ar.id = c.action_request_id and ar.requested_by = 'ai_operator'))
    returning c.id, c.action, c.params;
end $$;

-- 7. Function privileges --------------------------------------------------------
-- Functions are executable by PUBLIC unless revoked. Lock all of them down
-- and grant each role exactly what it calls.

alter default privileges revoke execute on functions from public;

do $$
declare
  f regprocedure;
begin
  for f in select p.oid::regprocedure from pg_proc p where p.pronamespace = 'public'::regnamespace loop
    execute format('revoke all on function %s from public', f);
  end loop;
end $$;

grant execute on function app_clinic_id(), app_provider_id(), app_can_access(uuid),
  audit_log_verify(uuid), auth_lookup_token(bytea),
  audit_row_hash(uuid, bigint, timestamptz, text, text, jsonb, bytea),
  audit_row_hash_v2(uuid, bigint, timestamptz, text, text, jsonb, bytea)
  to cyreva_app;
grant execute on function gateway_enrol(bytea, text, text, bytea), gateway_device(uuid),
  gateway_checkin(uuid, text, jsonb, uuid[])
  to cyreva_gateway;
