-- Fixes from the security re-test.

-- 1. Tenant-scoped references ---------------------------------------------------
-- Only the composite (clinic_id, ...) foreign keys remain. With the old
-- single-column keys also present, the name of the failing constraint told a
-- caller whether an id existed in another clinic.

update enrolment_tokens t set device_id = null
  where t.device_id is not null and not exists (
    select from devices d where d.id = t.device_id and d.clinic_id = t.clinic_id);

alter table enrolment_tokens
  drop constraint enrolment_tokens_device_id_fkey,
  add constraint enrolment_tokens_device_same_clinic
    foreign key (clinic_id, device_id) references devices (clinic_id, id);
alter table action_approvals drop constraint action_approvals_action_request_id_fkey;
alter table commands         drop constraint commands_action_request_id_fkey;
alter table devices
  drop constraint devices_site_id_fkey,
  drop constraint devices_assigned_user_fkey;
alter table device_facts     drop constraint device_facts_device_id_fkey;

-- used_at and device_id are set only by gateway_enrol.
revoke insert on enrolment_tokens from cyreva_app;
grant insert (token_hash, clinic_id, expires_at, created_by) on enrolment_tokens to cyreva_app;

-- Same definition 0003 now creates; restated for databases that ran the
-- earlier 0003. A manager token without a user can only exist revoked.
alter table api_tokens drop constraint api_tokens_manager_is_user;
alter table api_tokens add constraint api_tokens_manager_is_user
  check (principal_kind <> 'manager' or user_id is not null or revoked_at is not null);

-- 2. Kill switch: remember when it was last turned off ----------------------------
-- AI commands created up to that moment are cancelled at check-in, so a
-- command queued before or during a stop is never delivered afterwards,
-- even if the device was offline for the whole stop.

alter table clinics           add column ai_kill_switch_off_at timestamptz;
alter table platform_settings add column ai_kill_switch_off_at timestamptz;

create function ai_kill_switch_stamp() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$
begin
  -- The column is maintained here only; a caller-supplied value is ignored.
  if old.ai_kill_switch and not new.ai_kill_switch then
    new.ai_kill_switch_off_at := clock_timestamp();
  else
    new.ai_kill_switch_off_at := old.ai_kill_switch_off_at;
  end if;
  return new;
end $$;
revoke all on function ai_kill_switch_stamp() from public;

create trigger ai_kill_switch_stamp before update on clinics
  for each row execute function ai_kill_switch_stamp();
create trigger ai_kill_switch_stamp before update on platform_settings
  for each row execute function ai_kill_switch_stamp();

-- Set once, when a device acknowledges a command that was cancelled.
alter table commands add column ack_after_cancel_at timestamptz;

-- 3. Gateway functions ------------------------------------------------------------
--
-- The gateway should connect with a login role that can do nothing but switch
-- to cyreva_gateway, so RESET ROLE leads nowhere. Create it outside the
-- migrations (it needs a credential, which does not belong here):
--   create role cyreva_gateway_login login noinherit;   -- then set a password
--   grant cyreva_gateway to cyreva_gateway_login with inherit false, set true;
-- The gateway refuses to start as a superuser, a BYPASSRLS role or an owner
-- of the tables unless CYREVA_ALLOW_PRIVILEGED_DB=1 (development only).

-- Consumes a single-use token and creates the device in one step. Returns
-- null when the token is unknown, expired or already used. Repeating the
-- call with the same token and the same key returns the same device. A fresh
-- token presented with the key of a device of the same clinic that has never
-- checked in adopts that device, so a machine whose first response was lost
-- can still enrol after the first token has expired.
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
  update public.enrolment_tokens t set used_at = now()
    where t.token_hash = p_token_hash and t.used_at is null and t.expires_at > now()
    returning t.clinic_id into v_clinic;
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

-- Records a check-in.
--   * Acknowledged commands become delivered. An acknowledgement for a
--     cancelled command is recorded once; the command stays cancelled.
--   * AI-requested commands are cancelled, not held, while a kill switch is
--     on, and when they were created before a switch was last turned off.
--   * At most 50 commands are handed over, oldest first: queued ones and
--     sent ones whose lease has run out.
--   * Fact history is capped at 20 rows per key and 128 keys per device.
-- Every command state change is audited. The clinic's audit chain lock is
-- taken before any command row, the same order every other writer must use.
-- Raises CY001 repeated nonce, CY002 unknown device, CY003 checking in too often.
create or replace function gateway_checkin(p_device uuid, p_nonce text, p_facts jsonb, p_acks uuid[])
  returns table (id uuid, action text, params jsonb)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_batch constant integer := 50;
  c_fact_history constant integer := 20;
  c_fact_keys constant integer := 128;
  v_clinic uuid;
  v_last timestamptz;
  v_min integer;
  v_lease integer;
  v_kill boolean;
  v_global_kill boolean;
  v_cutoff timestamptz;
  v_rows bigint;
  r record;
begin
  select d.clinic_id, d.last_seen_at into v_clinic, v_last
    from public.devices d where d.id = p_device for update;
  if v_clinic is null then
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

  -- Same key as audit_log_chain. Held until commit.
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));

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
