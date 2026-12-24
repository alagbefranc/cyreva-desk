-- Command results: a device reports the final outcome of a command it was
-- handed, and the platform records it.

-- 1. Columns --------------------------------------------------------------------

alter table commands
  add column result_status text
    check (result_status in ('succeeded', 'failed', 'refused', 'simulated')),
  add column result_detail text check (octet_length(result_detail) <= 512),
  add column result_at timestamptz,
  -- The three are set together, once, by gateway_checkin.
  add constraint commands_result_complete
    check ((result_status is null) = (result_at is null)
           and (result_status is null) = (result_detail is null)),
  -- A command that was never handed over has no result.
  add constraint commands_result_not_queued
    check (result_status is null or status <> 'queued');

-- The API lists each action with its command.
create index commands_by_request on commands (clinic_id, action_request_id);

-- The application role queues commands; it never writes a result. Its
-- table-wide INSERT becomes a list of the columns that existed before.
revoke insert on commands from cyreva_app;
grant insert (id, clinic_id, action_request_id, target_kind, target_id, action, params,
              status, created_at, delivered_at, sent_at, ack_after_cancel_at)
  on commands to cyreva_app;

-- 'completed': the device reported success. 'failed': it reported failure
-- or refused. A simulated result leaves the request 'dispatched'.
alter table action_requests drop constraint action_requests_status_check;
alter table action_requests add constraint action_requests_status_check
  check (status in ('dispatched', 'pending_approval', 'not_run', 'cancelled', 'completed', 'failed'));

-- 2. Check-in with results ------------------------------------------------------

drop function gateway_checkin(uuid, text, jsonb, uuid[]);

-- Records a check-in.
--   * Acknowledged commands become delivered. An acknowledgement for a
--     cancelled command is recorded once; the command stays cancelled.
--   * p_results is a JSON array of {id, status, detail}. Only the first 64
--     entries are read. An entry is ignored unless it names a command of this
--     device that was handed over and has no result yet, with one of the four
--     statuses. The detail is cut to 512 bytes. The first result for a
--     command is final. A result also acknowledges the command.
--   * AI-requested commands are cancelled, not held, while a kill switch is
--     on, and when they were created before a switch was last turned off.
--   * At most 50 commands are handed over, oldest first: queued ones and
--     sent ones whose lease has run out.
--   * Fact history is capped at 20 rows per key and 128 keys per device.
-- Every command state change is audited. The clinic's audit chain lock is
-- taken before any command row, the same order every other writer must use.
-- Raises CY001 repeated nonce, CY002 unknown device, CY003 checking in too often.
create function gateway_checkin(p_device uuid, p_nonce text, p_facts jsonb, p_acks uuid[], p_results jsonb)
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

revoke all on function gateway_checkin(uuid, text, jsonb, uuid[], jsonb) from public;
grant execute on function gateway_checkin(uuid, text, jsonb, uuid[], jsonb) to cyreva_gateway;

-- The API never changes a device row: enrolment, check-in and results all go
-- through the gateway functions. Without this the application role could set
-- devices.isolated itself.
revoke update on devices from cyreva_app;
