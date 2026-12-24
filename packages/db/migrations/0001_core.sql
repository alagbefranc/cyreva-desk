-- Core schema: tenancy, people, devices, audit log, action requests.
-- Tenant isolation is enforced by row-level security on every clinic table.
--
-- The API connects as cyreva_app (no table ownership, no BYPASSRLS) and sets,
-- per transaction:
--   app.clinic_id    the clinic the caller is acting in, or
--   app.provider_id  the provider whose clinics the caller may act in.
-- With neither set, every policy evaluates to false and no rows are visible.

do $$
begin
  if not exists (select from pg_roles where rolname = 'cyreva_app') then
    create role cyreva_app nologin;
  end if;
end $$;

create function app_clinic_id() returns uuid
  language sql stable
  as $$ select nullif(current_setting('app.clinic_id', true), '')::uuid $$;

create function app_provider_id() returns uuid
  language sql stable
  as $$ select nullif(current_setting('app.provider_id', true), '')::uuid $$;

create table providers (
  id         uuid primary key default gen_random_uuid(),
  name       text not null,
  created_at timestamptz not null default now()
);

create table clinics (
  id                  uuid primary key default gen_random_uuid(),
  provider_id         uuid not null references providers (id),
  name                text not null,
  jurisdiction        text not null check (jurisdiction in ('CA-MB', 'US')),
  ai_kill_switch      boolean not null default false,
  created_at          timestamptz not null default now()
);

-- security definer so the lookup itself is not subject to RLS on clinics.
create function app_can_access(target_clinic uuid) returns boolean
  language sql stable security definer set search_path = public
  as $$
    select target_clinic = app_clinic_id()
        or exists (
             select from clinics c
             where c.id = target_clinic and c.provider_id = app_provider_id()
           )
  $$;

create table sites (
  id         uuid primary key default gen_random_uuid(),
  clinic_id  uuid not null references clinics (id),
  name       text not null
);

create table users (
  id           uuid primary key default gen_random_uuid(),
  clinic_id    uuid not null references clinics (id),
  email        text not null,
  display_name text not null,
  role         text not null check (role in ('staff', 'manager')),
  status       text not null default 'active' check (status in ('active', 'locked', 'disabled')),
  created_at   timestamptz not null default now(),
  unique (clinic_id, email)
);

create table devices (
  id             uuid primary key default gen_random_uuid(),
  clinic_id      uuid not null references clinics (id),
  site_id        uuid references sites (id),
  assigned_user  uuid references users (id),
  hostname       text not null,
  platform       text not null check (platform in ('windows', 'macos', 'linux', 'ios', 'android', 'other')),
  public_key     bytea,
  isolated       boolean not null default false,
  enrolled_at    timestamptz not null default now(),
  last_seen_at   timestamptz
);

-- One row per observed fact; each fact records where it came from and when,
-- so the agent and an integration can both feed the same device.
create table device_facts (
  id           bigint generated always as identity primary key,
  clinic_id    uuid not null references clinics (id),
  device_id    uuid not null references devices (id),
  key          text not null,
  value        jsonb not null,
  source       text not null check (source in ('agent', 'intune', 'defender', 'google', 'manual')),
  observed_at  timestamptz not null default now()
);
create index device_facts_latest on device_facts (device_id, key, observed_at desc);

-- Every request to change a device or account, with the policy decision.
create table action_requests (
  id            uuid primary key default gen_random_uuid(),
  clinic_id     uuid not null references clinics (id),
  action        text not null,
  target_id     text not null,
  requested_by  text not null check (requested_by in ('ai_operator', 'technician', 'manager')),
  requester_id  text not null,
  outcome       text not null check (outcome in (
                  'execute', 'execute_pending_confirmation', 'require_approval',
                  'shadow', 'pause_and_escalate', 'deny')),
  reason        text not null,
  confirm_by    timestamptz,
  created_at    timestamptz not null default now()
);
create index action_requests_recent on action_requests (clinic_id, created_at desc);

-- Append-only, hash-chained per clinic. Each row's hash covers the previous
-- row's hash, so removing or altering a row breaks the chain.
create table audit_log (
  clinic_id   uuid not null references clinics (id),
  seq         bigint not null,
  at          timestamptz not null default clock_timestamp(),
  actor       text not null,
  event       text not null,
  detail      jsonb not null default '{}'::jsonb,
  prev_hash   bytea not null,
  hash        bytea not null,
  primary key (clinic_id, seq)
);

create function audit_row_hash(
  p_clinic uuid, p_seq bigint, p_at timestamptz, p_actor text,
  p_event text, p_detail jsonb, p_prev bytea
) returns bytea
  language sql immutable
  as $$
    select sha256(convert_to(
      p_clinic::text || '|' || p_seq::text || '|' ||
      to_char(p_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '|' ||
      p_actor || '|' || p_event || '|' || p_detail::text || '|' || encode(p_prev, 'hex'),
      'UTF8'))
  $$;

-- security definer: reads the true chain tail regardless of the caller's RLS
-- scope. Caller-supplied seq, at, prev_hash and hash are always overwritten.
create function audit_log_chain() returns trigger
  language plpgsql security definer set search_path = public
  as $$
declare
  tail record;
begin
  perform pg_advisory_xact_lock(hashtextextended(new.clinic_id::text, 0));
  select seq, hash into tail
    from audit_log where clinic_id = new.clinic_id
    order by seq desc limit 1;
  new.seq := coalesce(tail.seq, 0) + 1;
  new.prev_hash := coalesce(tail.hash, '\x'::bytea);
  new.at := clock_timestamp();
  new.hash := audit_row_hash(new.clinic_id, new.seq, new.at, new.actor,
                             new.event, new.detail, new.prev_hash);
  return new;
end $$;

create trigger audit_log_chain before insert on audit_log
  for each row execute function audit_log_chain();

create function audit_log_immutable() returns trigger
  language plpgsql
  as $$ begin raise exception 'audit_log is append-only'; end $$;

create trigger audit_log_no_change before update or delete on audit_log
  for each row execute function audit_log_immutable();
create trigger audit_log_no_truncate before truncate on audit_log
  for each statement execute function audit_log_immutable();

-- Returns the first broken sequence number, or null if the chain is intact.
create function audit_log_verify(p_clinic uuid) returns bigint
  language plpgsql stable
  as $$
declare
  r record;
  expected_prev bytea := '\x';
  expected_seq bigint := 1;
begin
  for r in select * from audit_log where clinic_id = p_clinic order by seq loop
    if r.seq <> expected_seq
       or r.prev_hash <> expected_prev
       or r.hash <> audit_row_hash(r.clinic_id, r.seq, r.at, r.actor,
                                   r.event, r.detail, r.prev_hash) then
      return r.seq;
    end if;
    expected_prev := r.hash;
    expected_seq := r.seq + 1;
  end loop;
  return null;
end $$;

-- Row-level security -------------------------------------------------------

alter table providers       enable row level security;
alter table clinics         enable row level security;
alter table sites           enable row level security;
alter table users           enable row level security;
alter table devices         enable row level security;
alter table device_facts    enable row level security;
alter table action_requests enable row level security;
alter table audit_log       enable row level security;

create policy provider_scope on providers
  using (id = app_provider_id());

create policy clinic_scope on clinics
  using (id = app_clinic_id() or provider_id = app_provider_id())
  with check (provider_id = app_provider_id());

create policy tenant on sites
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on users
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on devices
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on device_facts
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on action_requests
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on audit_log
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));

grant usage on schema public to cyreva_app;
grant select on providers to cyreva_app;
grant select, insert, update on clinics, sites, users, devices to cyreva_app;
grant select, insert on device_facts, action_requests, audit_log to cyreva_app;
