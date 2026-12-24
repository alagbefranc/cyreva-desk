-- API authentication, action lifecycle, command queue and the gateway's
-- database surface.

-- Action lifecycle -----------------------------------------------------------
-- outcome is the engine's first decision and never changes; status tracks
-- what has happened since (for example a tier 3 request being approved).

alter table action_requests
  add column params jsonb not null default '{}'::jsonb,
  add column status text not null default 'not_run'
    check (status in ('dispatched', 'pending_approval', 'not_run'));

grant update (status) on action_requests to cyreva_app;

create table action_approvals (
  action_request_id uuid primary key references action_requests (id),
  clinic_id         uuid not null references clinics (id),
  approver_id       text not null,
  approved_at       timestamptz not null default now()
);

-- Work for an executor: the agent gateway delivers device commands; account
-- and message commands wait for the integration workers.
create table commands (
  id                uuid primary key default gen_random_uuid(),
  clinic_id         uuid not null references clinics (id),
  action_request_id uuid not null references action_requests (id),
  target_kind       text not null check (target_kind in ('device', 'account', 'clinic', 'message')),
  target_id         text not null,
  action            text not null,
  params            jsonb not null default '{}'::jsonb,
  status            text not null default 'queued' check (status in ('queued', 'delivered')),
  created_at        timestamptz not null default now(),
  delivered_at      timestamptz
);
create index commands_queue on commands (clinic_id, target_kind, target_id) where status = 'queued';

-- Action types the AI operator may run on its own, per clinic.
create table clinic_autonomy (
  clinic_id   uuid not null references clinics (id),
  action      text not null,
  granted_by  text not null,
  granted_at  timestamptz not null default now(),
  primary key (clinic_id, action)
);

-- Single row. The global kill switch is changed only by a privileged role.
create table platform_settings (
  id              boolean primary key default true check (id),
  ai_kill_switch  boolean not null default false
);
insert into platform_settings default values;

create table enrolment_tokens (
  token_hash  bytea primary key,
  clinic_id   uuid not null references clinics (id),
  expires_at  timestamptz not null,
  used_at     timestamptz,
  created_by  text not null,
  created_at  timestamptz not null default now()
);

create table device_nonces (
  device_id  uuid not null references devices (id),
  nonce      text not null,
  seen_at    timestamptz not null default now(),
  primary key (device_id, nonce)
);

-- Bearer tokens for API callers. Only the hash is stored. A manager is tied
-- to one clinic; technicians and the AI operator are tied to a provider.
create table api_tokens (
  id              uuid primary key default gen_random_uuid(),
  token_hash      bytea not null unique,
  principal_kind  text not null check (principal_kind in ('ai_operator', 'technician', 'manager')),
  principal_id    text not null,
  provider_id     uuid references providers (id),
  clinic_id       uuid references clinics (id),
  expires_at      timestamptz,
  revoked_at      timestamptz,
  created_at      timestamptz not null default now(),
  check ((provider_id is null) <> (clinic_id is null)),
  check (principal_kind <> 'manager' or clinic_id is not null),
  check (principal_kind = 'manager' or provider_id is not null)
);

alter table action_approvals  enable row level security;
alter table commands          enable row level security;
alter table clinic_autonomy   enable row level security;
alter table platform_settings enable row level security;
alter table enrolment_tokens  enable row level security;
-- No policies and no grants: reachable only through the functions below.
alter table device_nonces     enable row level security;
alter table api_tokens        enable row level security;

create policy tenant on action_approvals
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on commands
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on clinic_autonomy
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on enrolment_tokens
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy read_all on platform_settings for select using (true);

grant select, insert on action_approvals, commands, enrolment_tokens to cyreva_app;
grant select, insert, delete on clinic_autonomy to cyreva_app;
grant select on platform_settings to cyreva_app;

create function auth_lookup_token(p_hash bytea)
  returns table (principal_kind text, principal_id text, provider_id uuid, clinic_id uuid)
  language sql stable security definer set search_path = public
  as $$
    select t.principal_kind, t.principal_id, t.provider_id, t.clinic_id
    from api_tokens t
    where t.token_hash = p_hash
      and t.revoked_at is null
      and (t.expires_at is null or t.expires_at > now())
  $$;
revoke all on function auth_lookup_token(bytea) from public;
grant execute on function auth_lookup_token(bytea) to cyreva_app;

-- Gateway surface ------------------------------------------------------------
-- The gateway role has no table access at all. Everything it can do is one
-- of these three functions.

do $$
begin
  if not exists (select from pg_roles where rolname = 'cyreva_gateway') then
    create role cyreva_gateway nologin;
  end if;
end $$;

-- Consumes a single-use token and creates the device in one step.
-- Returns null when the token is unknown, expired or already used.
create function gateway_enrol(p_token_hash bytea, p_hostname text, p_platform text, p_public_key bytea)
  returns uuid
  language plpgsql security definer set search_path = public
  as $$
declare
  v_clinic uuid;
  v_device uuid;
begin
  update enrolment_tokens t set used_at = now()
    where t.token_hash = p_token_hash and t.used_at is null and t.expires_at > now()
    returning t.clinic_id into v_clinic;
  if v_clinic is null then
    return null;
  end if;
  insert into devices (clinic_id, hostname, platform, public_key)
    values (v_clinic, p_hostname, p_platform, p_public_key)
    returning devices.id into v_device;
  insert into audit_log (clinic_id, actor, event, detail)
    values (v_clinic, 'gateway', 'device.enrolled',
            jsonb_build_object('device_id', v_device, 'hostname', p_hostname, 'platform', p_platform));
  return v_device;
end $$;

create function gateway_device(p_device uuid)
  returns table (clinic_id uuid, hostname text, platform text, public_key bytea)
  language sql stable security definer set search_path = public
  as $$
    select d.clinic_id, d.hostname, d.platform, d.public_key
    from devices d
    where d.id = p_device and d.public_key is not null
  $$;

-- Records a check-in, stores changed facts, and hands over queued commands.
-- Raises CY001 for a repeated nonce and CY002 for an unknown device.
create function gateway_checkin(p_device uuid, p_nonce text, p_facts jsonb)
  returns table (id uuid, action text, params jsonb)
  language plpgsql security definer set search_path = public
  as $$
declare
  v_clinic uuid;
begin
  select d.clinic_id into v_clinic from devices d where d.id = p_device;
  if v_clinic is null then
    raise exception 'unknown device' using errcode = 'CY002';
  end if;

  delete from device_nonces n
    where n.device_id = p_device and n.seen_at < now() - interval '15 minutes';
  insert into device_nonces (device_id, nonce) values (p_device, p_nonce)
    on conflict do nothing;
  if not found then
    raise exception 'replayed check-in' using errcode = 'CY001';
  end if;

  update devices d set last_seen_at = now() where d.id = p_device;

  -- Only store a fact when its value differs from the latest one on record.
  insert into device_facts (clinic_id, device_id, key, value, source)
    select v_clinic, p_device, f.key, f.value, 'agent'
    from jsonb_each(coalesce(p_facts, '{}'::jsonb)) f
    where f.value is distinct from (
      select df.value from device_facts df
      where df.device_id = p_device and df.key = f.key
      order by df.observed_at desc, df.id desc limit 1);

  return query
    update commands c set status = 'delivered', delivered_at = now()
    where c.clinic_id = v_clinic and c.target_kind = 'device'
      and c.target_id = p_device::text and c.status = 'queued'
    returning c.id, c.action, c.params;
end $$;

revoke all on function gateway_enrol(bytea, text, text, bytea) from public;
revoke all on function gateway_device(uuid) from public;
revoke all on function gateway_checkin(uuid, text, jsonb) from public;
grant execute on function gateway_enrol(bytea, text, text, bytea) to cyreva_gateway;
grant execute on function gateway_device(uuid) to cyreva_gateway;
grant execute on function gateway_checkin(uuid, text, jsonb) to cyreva_gateway;

-- Clinic row permissions -------------------------------------------------------
-- A clinic-scoped caller (a manager) must be able to update their own clinic,
-- for example to turn on the kill switch. Only named columns can be changed,
-- so no caller can move a clinic to another provider.

drop policy clinic_scope on clinics;
create policy clinic_read on clinics for select
  using (id = app_clinic_id() or provider_id = app_provider_id());
create policy clinic_update on clinics for update
  using (id = app_clinic_id() or provider_id = app_provider_id())
  with check (id = app_clinic_id() or provider_id = app_provider_id());
create policy clinic_insert on clinics for insert
  with check (provider_id = app_provider_id());

revoke update on clinics from cyreva_app;
grant update (name, ai_kill_switch) on clinics to cyreva_app;
