-- Microsoft 365 connection: the link between a clinic and its Microsoft
-- tenant, what a directory and Intune sync stores, and the database surface of
-- the connector that syncs and carries out account commands.
--
-- No credential is stored here. The app registration's secret or certificate
-- is read by the API and the connector from their environment at run time.

-- 0. Text that is safe to store and show ------------------------------------------

-- Printable ASCII only, at most p_max characters (which are then bytes).
-- Anything else becomes one "?" per character. The database should be UTF8.
-- In an SQL_ASCII database Postgres sees bytes, not characters, so a UTF-8
-- sequence is first folded into one mark; the result is then the same in
-- both encodings.
create function printable_ascii(p_text text, p_max integer)
  returns text
  language sql stable set search_path = pg_catalog, public, pg_temp
  as $$
    select left(regexp_replace(
      case when getdatabaseencoding() = 'SQL_ASCII'
           then regexp_replace(coalesce(p_text, ''), '[\xC0-\xFF][\x80-\xBF]*', '?', 'g')
           else coalesce(p_text, '') end,
      '[^ -~]', '?', 'g'), p_max)
  $$;

-- A clinic's and a provider's name are shown to a Microsoft administrator on
-- the pages where they decide whom they are connecting their organisation
-- to. They are plain, short text: at most 80 characters, no control
-- characters, line or paragraph separators (each becomes a space), none of
-- the invisible formatting characters listed below (bidirectional marks,
-- embeddings, overrides and isolates, zero-width characters, the soft
-- hyphen, the byte order mark, tag characters; each is removed), no run of
-- spaces and no space at either end. The list is a fixed one, not "whatever
-- Unicode calls a format character"; the API filters by Unicode category
-- again before it shows a name. In an SQL_ASCII database the same
-- characters are matched as their UTF-8 bytes and the limit is 80 bytes.
create function display_name_clean(p_text text)
  returns text
  language sql stable set search_path = pg_catalog, public, pg_temp
  as $$
    with cut as (
      select getdatabaseencoding() = 'SQL_ASCII' as bytes,
             btrim(regexp_replace(regexp_replace(regexp_replace(coalesce(p_text, ''),
               case when getdatabaseencoding() = 'SQL_ASCII'
                    then '[\x01-\x1F\x7F]|\xC2[\x80-\x9F]|\xE2\x80[\xA8\xA9]'
                    else '[\u0001-\u001F\u007F-\u009F\u2028\u2029]' end, ' ', 'g'),
               case when getdatabaseencoding() = 'SQL_ASCII'
                    then '\xC2\xAD|\xD8\x9C|\xE1\xA0\x8E|\xE2\x80[\x8B-\x8F\xAA-\xAE]|\xE2\x81[\xA0-\xAF]'
                         || '|\xEF\xBB\xBF|\xEF\xBF[\xB9-\xBB]|\xF3\xA0[\x80\x81][\x80-\xBF]'
                    else '[\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB'
                         || '\U000E0000-\U000E007F]' end, '', 'g'),
               ' +', ' ', 'g'), ' ') as t
    )
    select rtrim(case when length(t) <= 80 then t
                      -- Bytes, not characters: do not leave half a character at the cut.
                      when bytes then regexp_replace(left(t, 80), '[\xC0-\xFF][\x80-\xBF]*$', '')
                      else left(t, 80) end, ' ')
    from cut
  $$;

-- Names that were stored before this rule are brought under it, and each
-- changed clinic name is audited (the audit chain lock first, as everywhere).
update providers p set name = coalesce(nullif(display_name_clean(p.name), ''), 'Unnamed provider')
  where p.name is distinct from display_name_clean(p.name) or p.name = '';
do $$
declare
  r record;
begin
  for r in
    select c.id from public.clinics c
    where c.name is distinct from public.display_name_clean(c.name) or c.name = ''
    order by c.id
  loop
    perform pg_advisory_xact_lock(hashtextextended(r.id::text, 0));
    update public.clinics c set name = coalesce(nullif(public.display_name_clean(c.name), ''), 'Unnamed clinic')
      where c.id = r.id;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (r.id, 'migration', 'clinic.name_normalised_by_migration',
              jsonb_build_object('reason', 'name_not_displayable'));
  end loop;
end $$;
alter table providers add constraint providers_name_displayable
  check (name <> '' and name = display_name_clean(name));
alter table clinics add constraint clinics_name_displayable
  check (name <> '' and name = display_name_clean(name));

-- 1. Integrations -----------------------------------------------------------------

-- One row per clinic and kind. status:
--   pending       a connection was started and consent has not come back
--   unverified    a consent callback named unverified_tenant_id. That is a
--                 claim made by whoever held the state, and nothing more:
--                 nothing was read from Microsoft for it, nothing is synced,
--                 no account command runs, and the tenant is not reserved.
--   connected     a Global Administrator of the tenant signed in, and the
--                 clinic's manager then confirmed the link with the code
--                 that sign-in was shown; the last sync, if any, succeeded
--   error         the last sync failed (last_error says why); it is retried
--   disconnected  a manager or technician ended the link
-- tenant_id is only ever a verified tenant. A consent that has not been
-- verified is held in unverified_tenant_id, which reserves nothing; a clinic
-- that is already connected stays connected to tenant_id meanwhile.
-- unverified_state_hash names the consent state whose callback recorded the
-- claim: a sign-in and a confirmation count only for that same claim.
create table integrations (
  id            uuid primary key default gen_random_uuid(),
  clinic_id     uuid not null references clinics (id),
  kind          text not null check (kind in ('microsoft365')),
  tenant_id     uuid,
  tenant_name   text check (octet_length(tenant_name) <= 1024),
  status        text not null default 'pending'
                  check (status in ('pending', 'unverified', 'connected', 'error', 'disconnected')),
  consented_at  timestamptz,
  verified_at   timestamptz,
  unverified_tenant_id    uuid,
  unverified_tenant_name  text check (octet_length(unverified_tenant_name) <= 1024),
  unverified_state_hash   bytea check (octet_length(unverified_state_hash) = 32),
  last_sync_at  timestamptz,
  -- A short reason written by our own code. Never a response body or a token.
  last_error    text check (octet_length(last_error) <= 256),
  created_at    timestamptz not null default now(),
  unique (clinic_id, kind),
  constraint integrations_clinic_id_id_key unique (clinic_id, id),
  -- A live link always has a tenant whose administrator was verified.
  constraint integrations_live_has_tenant
    check (status not in ('connected', 'error')
           or (tenant_id is not null and consented_at is not null and verified_at is not null)),
  constraint integrations_unverified_has_claim
    check (status <> 'unverified' or unverified_tenant_id is not null)
);
-- A Microsoft tenant is the current tenant of at most one clinic.
create unique index integrations_tenant on integrations (kind, tenant_id) where tenant_id is not null;

-- Every tenant that was ever verified for a clinic, and the clinic it is
-- reserved for. The row outlives a disconnect and a move of the clinic to
-- another tenant, so a tenant once linked cannot be taken by another clinic.
-- Only integration_release_tenant removes a row.
create table integration_tenants (
  kind         text not null check (kind in ('microsoft365')),
  tenant_id    uuid not null,
  clinic_id    uuid not null references clinics (id),
  reserved_at  timestamptz not null default now(),
  primary key (kind, tenant_id)
);
create index integration_tenants_clinic on integration_tenants (clinic_id);

-- Whatever writes integrations.tenant_id, the tenant is reserved for that
-- clinic first, and the write fails if another clinic holds it.
create function integrations_reserve_tenant()
  returns trigger
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
begin
  if new.tenant_id is null then
    return new;
  end if;
  insert into public.integration_tenants (kind, tenant_id, clinic_id)
    values (new.kind, new.tenant_id, new.clinic_id)
    on conflict (kind, tenant_id) do nothing;
  if not exists (select from public.integration_tenants t
                 where t.kind = new.kind and t.tenant_id = new.tenant_id and t.clinic_id = new.clinic_id) then
    raise exception 'the tenant is reserved for another clinic (integrations_tenant)'
      using errcode = '23505', constraint = 'integrations_tenant';
  end if;
  return new;
end $$;
create trigger integrations_reserve_tenant
  before insert or update of tenant_id, clinic_id, kind on integrations
  for each row execute function integrations_reserve_tenant();

-- Single-use state for a redirect back from Microsoft. Only the hash is
-- stored. Bound to the clinic and to the manager or technician who started
-- it, and to the API session they started it with: started_with is the ID of
-- that row of api_tokens (an ID, not the token or its hash), and the state
-- is refused once that very session is revoked or has expired. purpose:
--   consent  the admin-consent redirect
--   verify   the administrator sign-in that verifies the link. It is for one
--            tenant and for one recorded consent (consent_state_hash).
--            The row has two lives:
--            1. Not begun (begun_at is null). state_hash is the hash of a
--               one-time start token: the address of our own page that
--               names the clinic and its provider. It opens nothing at
--               Microsoft. At most 15 minutes.
--            2. Begun, when somebody pressed "continue" on that page
--               (integration_sign_in_begin). state_hash is replaced by the
--               hash of the state that goes to Microsoft and comes back;
--               the row gets the SHA-256 of the nonce, the PKCE code
--               verifier, and browser_hash: the SHA-256 of a random cookie
--               set in the browser that pressed "continue". At most 5
--               minutes from that moment. The start token is gone.
--            The verifier is erased when the state is used, spent or has
--            expired. It is not a Microsoft credential and opens nothing
--            without the app's own credential, which is never stored here.
-- completed_at is set when the state has done what it was for: its consent
-- was recorded, or its sign-in was accepted. Each happens at most once.
create table integration_consent_states (
  state_hash       bytea primary key check (octet_length(state_hash) = 32),
  clinic_id        uuid not null references clinics (id),
  kind             text not null check (kind in ('microsoft365')),
  started_by_kind  text not null check (started_by_kind in ('manager', 'technician')),
  started_by_id    text not null,
  started_with     uuid not null,
  purpose          text not null default 'consent' check (purpose in ('consent', 'verify')),
  tenant_id        uuid,
  consent_state_hash bytea check (octet_length(consent_state_hash) = 32),
  code_verifier    text check (code_verifier ~ '^[A-Za-z0-9_-]{43,128}$'),
  nonce_hash       bytea check (octet_length(nonce_hash) = 32),
  browser_hash     bytea check (octet_length(browser_hash) = 32),
  created_at       timestamptz not null default now(),
  begun_at         timestamptz,
  expires_at       timestamptz not null,
  used_at          timestamptz,
  completed_at     timestamptz,
  -- Never valid for more than 15 minutes, whatever the caller asked for; a
  -- sign-in that has begun, for no more than 5 minutes from then.
  constraint integration_consent_states_short_lived
    check (expires_at <= created_at + interval '15 minutes'
           or (begun_at is not null and expires_at <= begun_at + interval '5 minutes')),
  constraint integration_consent_states_begun_short_lived
    check (begun_at is null
           or (begun_at <= created_at + interval '15 minutes' and expires_at <= begun_at + interval '5 minutes')),
  constraint integration_consent_states_purpose
    check ((purpose = 'consent' and tenant_id is null and code_verifier is null and nonce_hash is null
            and consent_state_hash is null and begun_at is null and browser_hash is null)
           or (purpose = 'verify' and tenant_id is not null and consent_state_hash is not null
               and ((begun_at is null and nonce_hash is null and code_verifier is null and browser_hash is null)
                    or (begun_at is not null and nonce_hash is not null and browser_hash is not null)))),
  constraint integration_consent_states_completed_after_use
    check (completed_at is null or used_at is not null)
);
create index integration_consent_states_expiry on integration_consent_states (expires_at);
create index integration_consent_states_clinic on integration_consent_states (clinic_id) where used_at is null;

-- A Global Administrator of tenant_id has signed in for this clinic, and the
-- link waits for the clinic's manager to confirm it. The sign-in was shown a
-- short code on our own page, next to the names of the clinic and its
-- provider; only the SHA-256 of that code (salted with the clinic's ID by
-- the API) is kept. The row lives for ten minutes at most and for five wrong
-- attempts at most, and belongs to one chain: the consent state that
-- recorded the claim and the sign-in state that proved it. started_with is
-- the API session the sign-in was started with: the confirmation is refused
-- and discarded once that session has ended. One row per clinic; a new
-- sign-in replaces it. No role but the owner can read or write
-- this table: it is reached only through integration_sign_in_verified,
-- integration_confirm, integration_confirmation and the functions that
-- discard it.
create table integration_confirmations (
  clinic_id           uuid not null references clinics (id),
  kind                text not null check (kind in ('microsoft365')),
  tenant_id           uuid not null,
  tenant_name         text check (octet_length(tenant_name) <= 1024),
  consent_state_hash  bytea not null check (octet_length(consent_state_hash) = 32),
  verify_state_hash   bytea not null unique check (octet_length(verify_state_hash) = 32),
  code_hash           bytea not null check (octet_length(code_hash) = 32),
  administrator_object_id uuid,
  started_by_kind     text not null check (started_by_kind in ('manager', 'technician')),
  started_by_id       text not null,
  started_with        uuid not null,
  attempts            integer not null default 0 check (attempts between 0 and 4),
  created_at          timestamptz not null default now(),
  expires_at          timestamptz not null,
  primary key (clinic_id, kind),
  constraint integration_confirmations_short_lived
    check (expires_at <= created_at + interval '10 minutes')
);

-- 2. What a sync stores -------------------------------------------------------------

-- A directory account as the provider reports it. user_id links it to one of
-- our users when exactly one user of the same clinic has that address. The
-- sync never writes the users table.
create table identity_accounts (
  id                   uuid primary key default gen_random_uuid(),
  clinic_id            uuid not null references clinics (id),
  integration_id       uuid not null,
  provider             text not null check (provider in ('microsoft365')),
  external_id          text not null check (octet_length(external_id) between 1 and 128),
  user_principal_name  text not null check (octet_length(user_principal_name) <= 1024),
  display_name         text not null check (octet_length(display_name) <= 1024),
  enabled              boolean not null,
  user_type            text not null check (user_type in ('member', 'guest')),
  -- Holds a privileged directory role.
  is_admin             boolean not null default false,
  -- Null: not known (the report needs a licence the tenant may not have).
  mfa_registered       boolean,
  last_sign_in_at      timestamptz,
  synced_at            timestamptz not null,
  -- Set when a sync no longer returns the account. Rows are never deleted.
  removed_at           timestamptz,
  user_id              uuid,
  unique (clinic_id, provider, external_id),
  constraint identity_accounts_integration_same_clinic
    foreign key (clinic_id, integration_id) references integrations (clinic_id, id),
  constraint identity_accounts_user_same_clinic
    foreign key (clinic_id, user_id) references users (clinic_id, id),
  constraint identity_accounts_removed_unlinked check (removed_at is null or user_id is null)
);
-- A user maps to at most one account per provider.
create unique index identity_accounts_user on identity_accounts (clinic_id, provider, user_id)
  where user_id is not null;

-- A device as the provider's device management reports it. device_id links it
-- to an enrolled device only on an exact, unique host name match.
create table managed_devices (
  id                uuid primary key default gen_random_uuid(),
  clinic_id         uuid not null references clinics (id),
  integration_id    uuid not null,
  provider          text not null check (provider in ('microsoft365')),
  external_id       text not null check (octet_length(external_id) between 1 and 128),
  name              text not null check (octet_length(name) <= 1024),
  serial            text check (octet_length(serial) <= 512),
  os                text not null check (octet_length(os) <= 256),
  os_version        text not null check (octet_length(os_version) <= 256),
  compliance_state  text not null check (octet_length(compliance_state) <= 128),
  encrypted         boolean,
  last_contact_at   timestamptz,
  synced_at         timestamptz not null,
  removed_at        timestamptz,
  device_id         uuid,
  unique (clinic_id, provider, external_id),
  constraint managed_devices_integration_same_clinic
    foreign key (clinic_id, integration_id) references integrations (clinic_id, id),
  constraint managed_devices_device_same_clinic
    foreign key (clinic_id, device_id) references devices (clinic_id, id),
  constraint managed_devices_removed_unlinked check (removed_at is null or device_id is null)
);
create unique index managed_devices_device on managed_devices (clinic_id, provider, device_id)
  where device_id is not null;

alter table integrations               enable row level security;
alter table integration_tenants        enable row level security;
alter table integration_consent_states enable row level security;
alter table integration_confirmations  enable row level security;
alter table identity_accounts          enable row level security;
alter table managed_devices            enable row level security;

create policy tenant on integrations
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on integration_tenants
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on integration_consent_states
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on integration_confirmations
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on identity_accounts
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
create policy tenant on managed_devices
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));

-- The API reads the link, the reservations and what was synced. It writes
-- none of those tables: a link changes only through the integration_*
-- functions below, and accounts, managed devices and sync times are written
-- only by the connector's functions.
grant select on integrations, integration_tenants, identity_accounts, managed_devices to cyreva_app;
-- The API creates states and cannot read them back. used_at is set, and the
-- code verifier returned, only by the consume functions; the nonce hash, the
-- verifier and the browser hash are written only by integration_sign_in_begin.
grant insert (state_hash, clinic_id, kind, started_by_kind, started_by_id, started_with, expires_at,
              purpose, tenant_id, consent_state_hash)
  on integration_consent_states to cyreva_app;
-- integration_confirmations is granted to nobody.

-- 3. Account commands ---------------------------------------------------------------
-- Account commands use the commands table and the life cycle device commands
-- have: queued -> sent (claimed by the connector, under a lease) -> delivered
-- with a result, or cancelled. started_at is written, and committed, before
-- the connector calls the provider; a command found started, without a
-- result and past its lease is reported failed and never run again.

--
-- started_by names the connector process that started the command (a random
-- ID it makes when it starts; not a secret). interrupted_at is set when a
-- claim gave the command the result "interrupted", and late_result_at when
-- the process that started it reported what really happened afterwards.

alter table commands
  add column started_at timestamptz,
  add column started_by text check (octet_length(started_by) between 1 and 64),
  add column interrupted_at timestamptz,
  add column late_result_at timestamptz,
  add constraint commands_started_not_queued check (started_at is null or status <> 'queued'),
  add constraint commands_late_after_interrupt check (late_result_at is null or interrupted_at is not null);

-- An account command is carried out only while it is fresh. One that has
-- waited longer than this (a connector outage, a backlog) is cancelled and
-- audited as expired instead of acting on an account long after the request.
alter table platform_settings
  add column account_command_max_age_seconds integer not null default 900
    check (account_command_max_age_seconds between 60 and 86400);

-- The API has queued account commands since before any connector existed.
-- Whatever is still waiting was requested for a moment that has passed: it is
-- cancelled and audited here rather than carried out by the first connector.
do $$
declare
  r record;
begin
  for r in
    select c.id, c.clinic_id, c.action_request_id, c.action, c.target_id, c.status, c.created_at
    from public.commands c
    where c.target_kind = 'account' and c.status in ('queued', 'sent')
    order by c.clinic_id, c.created_at, c.id
  loop
    -- The audit chain lock first, as everywhere.
    perform pg_advisory_xact_lock(hashtextextended(r.clinic_id::text, 0));
    update public.commands c set status = 'cancelled' where c.id = r.id;
    update public.action_requests ar set status = 'cancelled'
      where ar.id = r.action_request_id and ar.clinic_id = r.clinic_id and ar.status = 'dispatched';
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (r.clinic_id, 'migration', 'command.cancelled_by_migration',
              jsonb_build_object('command_id', r.id, 'action_request_id', r.action_request_id,
                                 'action', r.action, 'user_id', r.target_id, 'was', r.status,
                                 'queued_at', r.created_at, 'reason', 'queued_before_connector'));
  end loop;
end $$;

-- 4. Functions for the API ----------------------------------------------------------
-- A link changes only through these. Each one that changes anything takes the
-- clinic's audit chain lock first, then the rows: the order the connector's
-- functions, the gateway and the kill switch use.
-- app_can_access answers null, not false, for a provider scope that does not
-- cover the clinic, so every check below is "is not true".

-- The ID of the live API session behind a bearer token's hash, for
-- integration_consent_states.started_with. Null when the token is unknown,
-- revoked or expired. It returns an ID only; nothing of the token.
create function integration_starter_token(p_token_hash bytea)
  returns uuid
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select t.id from public.api_tokens t
    where t.token_hash = p_token_hash and t.revoked_at is null
      and (t.expires_at is null or t.expires_at > now())
  $$;

-- Whether the person who started a state may still act for the clinic: an
-- active manager of that clinic, or a technician of its provider, and in both
-- cases the API session the state was started with (p_started_with) is
-- neither revoked nor expired. Another live session of the same person does
-- not count.
create function integration_starter_live(p_clinic uuid, p_by_kind text, p_by_id text, p_started_with uuid)
  returns boolean
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select case p_by_kind
      when 'manager' then exists (
        select from public.users u
        join public.api_tokens t on t.user_id = u.id and t.clinic_id = u.clinic_id
        where u.id::text = p_by_id and u.clinic_id = p_clinic
          and u.role = 'manager' and u.status = 'active'
          and t.id = p_started_with
          and t.principal_kind = 'manager' and t.revoked_at is null
          and (t.expires_at is null or t.expires_at > now()))
      when 'technician' then exists (
        select from public.api_tokens t
        join public.clinics cl on cl.provider_id = t.provider_id
        where cl.id = p_clinic and t.principal_kind = 'technician'
          and t.id = p_started_with
          and t.principal_id = p_by_id and t.revoked_at is null
          and (t.expires_at is null or t.expires_at > now()))
      else false end
  $$;

-- Opens a connection attempt: a pending link for a clinic that has none, and
-- a disconnected link becomes pending again. A live or unverified link is
-- left as it is. False when the caller may not act for the clinic.
create function integration_begin(p_clinic uuid, p_kind text)
  returns boolean
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
begin
  if p_clinic is null or public.app_can_access(p_clinic) is not true then
    return false;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_clinic::text, 0));
  insert into public.integrations as i (clinic_id, kind, status) values (p_clinic, p_kind, 'pending')
    on conflict (clinic_id, kind) do update set status = 'pending', last_error = null
      where i.status = 'disconnected';
  return true;
end $$;

-- Consumes an admin-consent state: at most once, and only before it expires.
-- Returns nothing for an unknown, used or expired state, for a sign-in state,
-- and also when the person who started it may no longer act for the clinic
-- or the session they started it with has ended (the state is then spent
-- too). The callback is not authenticated, so it runs with no clinic scope;
-- this function is how it learns which clinic the state belongs to.
create function integration_consent_consume(p_state_hash bytea)
  returns table (clinic_id uuid, kind text, started_by_kind text, started_by_id text)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v record;
begin
  delete from public.integration_consent_states s where s.expires_at < now() - interval '1 day';
  update public.integration_consent_states s set code_verifier = null
    where s.expires_at <= now() and s.code_verifier is not null;
  update public.integration_consent_states s set used_at = now()
    where s.state_hash = p_state_hash and s.purpose = 'consent'
      and s.used_at is null and s.expires_at > now()
    returning s.clinic_id, s.kind, s.started_by_kind, s.started_by_id, s.started_with into v;
  if not found then
    return;
  end if;
  if not public.integration_starter_live(v.clinic_id, v.started_by_kind, v.started_by_id, v.started_with) then
    return;
  end if;
  clinic_id := v.clinic_id;
  kind := v.kind;
  started_by_kind := v.started_by_kind;
  started_by_id := v.started_by_id;
  return next;
end $$;

-- Whether a start token, a consent state or a begun sign-in state with this
-- hash is still open (not used, not expired). The callback's rate limit asks
-- this before it turns a request away, so that a flood of made-up states
-- cannot keep a real one from arriving. It says nothing else about the row.
create function integration_state_live(p_state_hash bytea)
  returns boolean
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select exists (select from public.integration_consent_states s
                   where s.state_hash = p_state_hash and s.used_at is null and s.expires_at > now())
  $$;

-- Whom a sign-in link was made for: the names our own page shows before
-- anything is sent to Microsoft. Nothing for a start token that is unknown,
-- used, begun or expired, whose starter's session has ended, or whose
-- consent is no longer the one waiting. Reads only; opening the page spends
-- nothing (a link preview must not use the link up).
create function integration_sign_in_start(p_start_hash bytea)
  returns table (clinic_name text, provider_name text)
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select cl.name, p.name
    from public.integration_consent_states s
    join public.clinics cl on cl.id = s.clinic_id
    join public.providers p on p.id = cl.provider_id
    where s.state_hash = p_start_hash and s.purpose = 'verify' and s.begun_at is null
      and s.used_at is null and s.expires_at > now()
      and public.integration_starter_live(s.clinic_id, s.started_by_kind, s.started_by_id, s.started_with)
      and exists (select from public.integrations i
                  where i.clinic_id = s.clinic_id and i.kind = s.kind
                    and i.unverified_tenant_id = s.tenant_id
                    and i.unverified_state_hash = s.consent_state_hash)
  $$;

-- Somebody pressed "continue" on our page: the start token is exchanged, at
-- most once, for the state that goes to Microsoft. The row keeps the hash of
-- that state in place of the start token's, the hash of the nonce, the PKCE
-- verifier, and the hash of the cookie the API sets in that browser; from
-- now it lives five minutes. Returns the clinic and tenant, or nothing (and
-- the row is spent) when the starter's session has ended or the consent is
-- no longer the one waiting. Nothing for an unknown, used, begun or expired
-- start token.
create function integration_sign_in_begin(p_start_hash bytea, p_state_hash bytea, p_nonce_hash bytea,
                                          p_code_verifier text, p_browser_hash bytea)
  returns table (clinic_id uuid, kind text, started_by_kind text, started_by_id text, tenant_id uuid,
                 expires_at timestamptz)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v record;
begin
  if p_start_hash is null or p_state_hash is null or p_nonce_hash is null or p_code_verifier is null
     or p_browser_hash is null or p_state_hash = p_start_hash then
    return;
  end if;
  select s.clinic_id, s.kind, s.started_by_kind, s.started_by_id, s.started_with, s.tenant_id, s.consent_state_hash
    into v
    from public.integration_consent_states s
    where s.state_hash = p_start_hash and s.purpose = 'verify' and s.begun_at is null
      and s.used_at is null and s.expires_at > now()
    for update;
  if not found then
    return;
  end if;
  if not public.integration_starter_live(v.clinic_id, v.started_by_kind, v.started_by_id, v.started_with)
     or not exists (select from public.integrations i
                    where i.clinic_id = v.clinic_id and i.kind = v.kind
                      and i.unverified_tenant_id = v.tenant_id
                      and i.unverified_state_hash = v.consent_state_hash) then
    update public.integration_consent_states s set used_at = now() where s.state_hash = p_start_hash;
    return;
  end if;
  update public.integration_consent_states s
    set state_hash = p_state_hash, nonce_hash = p_nonce_hash, code_verifier = p_code_verifier,
        browser_hash = p_browser_hash, begun_at = now(), expires_at = now() + interval '5 minutes'
    where s.state_hash = p_start_hash;
  clinic_id := v.clinic_id;
  kind := v.kind;
  started_by_kind := v.started_by_kind;
  started_by_id := v.started_by_id;
  tenant_id := v.tenant_id;
  expires_at := now() + interval '5 minutes';
  return next;
end $$;

-- Consumes a begun sign-in state, with the same rules as a consent state.
-- Presenting a known, open state spends it whatever else is true of the
-- request, and erases the verifier. What comes back:
--   outcome 'ok'             p_browser_hash is the hash stored when the
--                            sign-in was begun: the browser that pressed
--                            "continue" on our page is the one presenting
--                            the answer. With it come the tenant the sign-in
--                            was started for, the PKCE verifier and the hash
--                            of the nonce.
--   outcome 'wrong_browser'  any other presentation (no cookie, another
--                            browser's). No verifier and no nonce hash: the
--                            API shows nothing but its failure page.
-- Nothing is returned (the state is spent all the same) when the starter's
-- session has ended or the consent the sign-in was started for (the same
-- tenant, recorded by the same consent state) is no longer the one waiting
-- for the clinic.
create function integration_verify_consume(p_state_hash bytea, p_browser_hash bytea)
  returns table (clinic_id uuid, kind text, started_by_kind text, started_by_id text,
                 tenant_id uuid, code_verifier text, nonce_hash bytea, outcome text)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v record;
begin
  delete from public.integration_consent_states s where s.expires_at < now() - interval '1 day';
  update public.integration_consent_states s set code_verifier = null
    where s.expires_at <= now() and s.code_verifier is not null;
  select s.clinic_id, s.kind, s.started_by_kind, s.started_by_id, s.started_with, s.tenant_id,
         s.consent_state_hash, s.code_verifier, s.nonce_hash, s.browser_hash
    into v
    from public.integration_consent_states s
    where s.state_hash = p_state_hash and s.purpose = 'verify' and s.begun_at is not null
      and s.used_at is null and s.expires_at > now()
    for update;
  if not found then
    return;
  end if;
  update public.integration_consent_states s set used_at = now(), code_verifier = null
    where s.state_hash = p_state_hash;
  if v.code_verifier is null
     or not public.integration_starter_live(v.clinic_id, v.started_by_kind, v.started_by_id, v.started_with)
     or not exists (select from public.integrations i
                    where i.clinic_id = v.clinic_id and i.kind = v.kind
                      and i.unverified_tenant_id = v.tenant_id
                      and i.unverified_state_hash = v.consent_state_hash) then
    return;
  end if;
  clinic_id := v.clinic_id;
  kind := v.kind;
  started_by_kind := v.started_by_kind;
  started_by_id := v.started_by_id;
  tenant_id := v.tenant_id;
  if p_browser_hash is null or v.browser_hash is distinct from p_browser_hash then
    outcome := 'wrong_browser';
    return next;
    return;
  end if;
  code_verifier := v.code_verifier;
  nonce_hash := v.nonce_hash;
  outcome := 'ok';
  return next;
end $$;

-- Spends a state without doing anything else with it: for an answer that
-- arrived in a way the API does not accept (a form post, or a fragment whose
-- state our page hands in). A consent state or a begun sign-in state; the
-- verifier is erased. Returns whose it was, for the audit entry, or nothing
-- when no open state has that hash or its starter's session has ended.
create function integration_state_spend(p_state_hash bytea)
  returns table (clinic_id uuid, kind text, started_by_kind text, started_by_id text, purpose text, tenant_id uuid)
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v record;
begin
  update public.integration_consent_states s set used_at = now(), code_verifier = null
    where s.state_hash = p_state_hash and s.used_at is null and s.expires_at > now()
      and (s.purpose = 'consent' or s.begun_at is not null)
    returning s.clinic_id, s.kind, s.started_by_kind, s.started_by_id, s.started_with, s.purpose, s.tenant_id into v;
  if not found then
    return;
  end if;
  if not public.integration_starter_live(v.clinic_id, v.started_by_kind, v.started_by_id, v.started_with) then
    return;
  end if;
  clinic_id := v.clinic_id;
  kind := v.kind;
  started_by_kind := v.started_by_kind;
  started_by_id := v.started_by_id;
  purpose := v.purpose;
  tenant_id := v.tenant_id;
  return next;
end $$;

-- Records what a consent callback said: that p_tenant let the app in. The
-- callback is not signed by Microsoft, so this is a claim by whoever held
-- the state, and it is treated as one: nothing is read from Microsoft for
-- it, the tenant is held as unverified and is not reserved, a link that is
-- live stays on its verified tenant, and the answer is the same whether or
-- not the tenant exists, has consented, or belongs to another clinic.
-- p_state_hash must be a consent state of this clinic that was consumed in
-- the last five minutes and has not recorded anything yet; that state
-- becomes the head of the chain a sign-in and a confirmation must belong to.
-- A confirmation that was waiting for an earlier claim is discarded.
-- Returns 'recorded'; 'no_state' when p_state_hash is not such a state; null
-- when the caller may not act for the clinic.
create function integration_consent_received(p_clinic uuid, p_kind text, p_tenant uuid, p_state_hash bytea)
  returns text
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
begin
  if p_clinic is null or p_tenant is null or p_state_hash is null
     or public.app_can_access(p_clinic) is not true then
    return null;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_clinic::text, 0));
  update public.integration_consent_states s set completed_at = now()
    where s.state_hash = p_state_hash and s.clinic_id = p_clinic and s.kind = p_kind
      and s.purpose = 'consent' and s.completed_at is null
      and s.used_at is not null and s.used_at > now() - interval '5 minutes';
  if not found then
    return 'no_state';
  end if;
  insert into public.integrations (clinic_id, kind, status) values (p_clinic, p_kind, 'pending')
    on conflict (clinic_id, kind) do nothing;
  perform 1 from public.integrations i where i.clinic_id = p_clinic and i.kind = p_kind for update;
  delete from public.integration_confirmations f where f.clinic_id = p_clinic and f.kind = p_kind;
  update public.integrations i
    set unverified_tenant_id = p_tenant,
        unverified_tenant_name = null,
        unverified_state_hash = p_state_hash,
        consented_at = now(),
        status = case when i.status in ('pending', 'disconnected') then 'unverified' else i.status end,
        last_error = case when i.status in ('pending', 'disconnected') then null else i.last_error end
    where i.clinic_id = p_clinic and i.kind = p_kind;
  return 'recorded';
end $$;

-- Records that a Global Administrator of the waiting tenant has signed in
-- (the API checked the ID token; see ADR 0007). This connects nothing. It
-- stores a pending confirmation: the hash of the code the API is about to
-- show that administrator, valid for ten minutes and five attempts. The link
-- is made only by integration_confirm.
-- p_state_hash must be a sign-in state of this clinic that was consumed in
-- the last five minutes, has not been accepted before, and was started for
-- the consent that is still waiting (same tenant, same consent state).
-- Returns
--   {"result": "pending", "clinic_name", "provider_name", "expires_at"}
--   {"result": "tenant_reserved"}  another clinic holds the tenant
--   {"result": "no_consent"}       the state, or the consent it was for, no longer stands
-- or null when the caller may not act for the clinic. The two names are what
-- the API shows the administrator next to the code.
create function integration_sign_in_verified(p_clinic uuid, p_kind text, p_state_hash bytea, p_code_hash bytea,
                                             p_administrator uuid, p_tenant_name text)
  returns jsonb
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  s record;
  v record;
  v_expires timestamptz;
  v_clinic_name text;
  v_provider_name text;
begin
  if p_clinic is null or p_state_hash is null or public.app_can_access(p_clinic) is not true then
    return null;
  end if;
  if p_code_hash is null or octet_length(p_code_hash) <> 32 then
    raise exception 'a confirmation needs the SHA-256 of its code' using errcode = 'CY012';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_clinic::text, 0));
  update public.integration_consent_states x set completed_at = now()
    where x.state_hash = p_state_hash and x.clinic_id = p_clinic and x.kind = p_kind
      and x.purpose = 'verify' and x.completed_at is null
      and x.used_at is not null and x.used_at > now() - interval '5 minutes'
    returning x.tenant_id, x.consent_state_hash, x.started_by_kind, x.started_by_id, x.started_with into s;
  if not found then
    return jsonb_build_object('result', 'no_consent');
  end if;
  select i.id into v
    from public.integrations i
    where i.clinic_id = p_clinic and i.kind = p_kind
      and i.unverified_tenant_id = s.tenant_id and i.unverified_state_hash = s.consent_state_hash
    for update;
  if not found then
    return jsonb_build_object('result', 'no_consent');
  end if;
  if exists (select from public.integration_tenants t
             where t.kind = p_kind and t.tenant_id = s.tenant_id and t.clinic_id <> p_clinic) then
    return jsonb_build_object('result', 'tenant_reserved');
  end if;
  v_expires := now() + interval '10 minutes';
  delete from public.integration_confirmations f where f.clinic_id = p_clinic and f.kind = p_kind;
  insert into public.integration_confirmations
      (clinic_id, kind, tenant_id, tenant_name, consent_state_hash, verify_state_hash, code_hash,
       administrator_object_id, started_by_kind, started_by_id, started_with, created_at, expires_at)
    values (p_clinic, p_kind, s.tenant_id, left(p_tenant_name, 256), s.consent_state_hash, p_state_hash,
            p_code_hash, p_administrator, s.started_by_kind, s.started_by_id, s.started_with, now(), v_expires);
  select cl.name, p.name into v_clinic_name, v_provider_name
    from public.clinics cl join public.providers p on p.id = cl.provider_id
    where cl.id = p_clinic;
  return jsonb_build_object('result', 'pending', 'clinic_name', v_clinic_name,
                            'provider_name', v_provider_name, 'expires_at', v_expires);
end $$;

-- Whether a confirmation is waiting for the clinic: when it expires and how
-- many attempts are left. Null when there is none, and when the session the
-- sign-in was started with has ended (integration_confirm then discards the
-- row). Never the code's hash.
create function integration_confirmation(p_clinic uuid, p_kind text)
  returns jsonb
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select jsonb_build_object('tenant_id', f.tenant_id, 'expires_at', f.expires_at,
                              'attempts_left', 5 - f.attempts)
    from public.integration_confirmations f
    where f.clinic_id = p_clinic and f.kind = p_kind and f.expires_at > now()
      and public.app_can_access(p_clinic) is true
      and public.integration_starter_live(f.clinic_id, f.started_by_kind, f.started_by_id, f.started_with)
  $$;

-- Completes a link: the clinic's manager gives the code that was shown to
-- the Global Administrator who signed in. For a caller scoped to the clinic
-- itself only, never for a provider scope; the API lets only a manager call
-- it. The pending confirmation must be unexpired, must belong to the
-- consent that is still waiting (same tenant, same consent state), and the
-- API session its sign-in was started with must still be live: once that
-- session is revoked or has expired, or its holder may no longer act for the
-- clinic, the confirmation is discarded, whoever asks. A wrong
-- code is counted, and the fifth discards the confirmation: the sign-in has
-- to be made again. On success the tenant is reserved for the clinic, and
-- stays reserved if the clinic later moves to another tenant; moving away
-- from a tenant retires what it synced, and only if the move happens: a
-- clinic that loses the tenant to another clinic in the same moment keeps
-- its current tenant and everything synced from it. Returns
--   {"result": "connected", "tenant_id", "previous_tenant_id",
--    "administrator_object_id", "sign_in_started_by"}
--   {"result": "wrong_code", "attempts_left": n}
--   {"result": "discarded"}        that was the fifth wrong code
--   {"result": "expired"}          the ten minutes are over
--   {"result": "no_pending"}       nothing is waiting to be confirmed
--   {"result": "starter_session_ended"}  see above; the confirmation is gone
--   {"result": "tenant_reserved"}  another clinic holds the tenant
-- or null when the caller may not do this. No result ever holds the code.
create function integration_confirm(p_clinic uuid, p_kind text, p_code_hash bytea)
  returns jsonb
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_attempts constant integer := 5;
  f record;
  v record;
begin
  if p_clinic is null or p_code_hash is null
     or public.app_clinic_id() is distinct from p_clinic then
    return null;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_clinic::text, 0));
  select i.id, i.tenant_id, i.unverified_tenant_id, i.unverified_state_hash into v
    from public.integrations i where i.clinic_id = p_clinic and i.kind = p_kind
    for update;
  select x.* into f from public.integration_confirmations x
    where x.clinic_id = p_clinic and x.kind = p_kind
    for update;
  if not found then
    return jsonb_build_object('result', 'no_pending');
  end if;
  if f.expires_at <= now() then
    delete from public.integration_confirmations x where x.clinic_id = p_clinic and x.kind = p_kind;
    return jsonb_build_object('result', 'expired');
  end if;
  -- The same chain: the consent this sign-in proved is still the one waiting.
  if v.id is null or v.unverified_tenant_id is distinct from f.tenant_id
     or v.unverified_state_hash is distinct from f.consent_state_hash then
    delete from public.integration_confirmations x where x.clinic_id = p_clinic and x.kind = p_kind;
    return jsonb_build_object('result', 'no_pending');
  end if;
  -- The sign-in was started in an API session; when that has ended, so has this.
  if not public.integration_starter_live(p_clinic, f.started_by_kind, f.started_by_id, f.started_with) then
    delete from public.integration_confirmations x where x.clinic_id = p_clinic and x.kind = p_kind;
    return jsonb_build_object('result', 'starter_session_ended');
  end if;
  if f.code_hash <> p_code_hash then
    if f.attempts + 1 >= c_attempts then
      delete from public.integration_confirmations x where x.clinic_id = p_clinic and x.kind = p_kind;
      return jsonb_build_object('result', 'discarded', 'tenant_id', f.tenant_id);
    end if;
    update public.integration_confirmations x set attempts = x.attempts + 1
      where x.clinic_id = p_clinic and x.kind = p_kind;
    return jsonb_build_object('result', 'wrong_code', 'tenant_id', f.tenant_id,
                              'attempts_left', c_attempts - f.attempts - 1);
  end if;

  -- The code is right, and is spent whatever happens next.
  delete from public.integration_confirmations x where x.clinic_id = p_clinic and x.kind = p_kind;
  if exists (select from public.integration_tenants t
             where t.kind = p_kind and t.tenant_id = f.tenant_id and t.clinic_id <> p_clinic) then
    return jsonb_build_object('result', 'tenant_reserved', 'tenant_id', f.tenant_id);
  end if;
  -- One block, so one savepoint: the link is written first, and what the old
  -- tenant synced is retired only if that write stands. If another clinic
  -- reserved the tenant in the moment between the check and the write, the
  -- block is undone as a whole and nothing of the current tenant is touched.
  begin
    update public.integrations i
      set tenant_id = f.tenant_id, tenant_name = f.tenant_name, status = 'connected',
          verified_at = now(), last_sync_at = null, last_error = null,
          unverified_tenant_id = null, unverified_tenant_name = null, unverified_state_hash = null
      where i.id = v.id;
    if v.tenant_id is not null and v.tenant_id <> f.tenant_id then
      -- Another tenant from now on: what the old one synced is retired.
      update public.identity_accounts a set removed_at = now(), user_id = null
        where a.clinic_id = p_clinic and a.integration_id = v.id and a.removed_at is null;
      update public.managed_devices m set removed_at = now(), device_id = null
        where m.clinic_id = p_clinic and m.integration_id = v.id and m.removed_at is null;
    end if;
  exception when unique_violation then
    return jsonb_build_object('result', 'tenant_reserved', 'tenant_id', f.tenant_id);
  end;
  return jsonb_build_object('result', 'connected', 'tenant_id', f.tenant_id,
                            'previous_tenant_id', case when v.tenant_id <> f.tenant_id then v.tenant_id end,
                            'administrator_object_id', f.administrator_object_id,
                            'sign_in_started_by', f.started_by_kind || ':' || f.started_by_id);
end $$;

-- Ends a clinic's link: the integration becomes disconnected, everything it
-- synced is marked removed, a consent that was waiting to be verified and a
-- confirmation that was waiting for its code are dropped, and every state
-- still open for the clinic is spent, so a connection started before the
-- disconnect cannot complete after it. The tenant stays reserved for the
-- clinic. Returns the counts, or null when the clinic has no link to end or
-- the caller may not act for it.
create function integration_disconnect(p_clinic uuid, p_kind text)
  returns jsonb
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_integration uuid;
  v_tenant uuid;
  v_accounts bigint;
  v_devices bigint;
begin
  if p_clinic is null or public.app_can_access(p_clinic) is not true then
    return null;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_clinic::text, 0));
  update public.integrations i
    set status = 'disconnected', last_error = null,
        unverified_tenant_id = null, unverified_tenant_name = null, unverified_state_hash = null
    where i.clinic_id = p_clinic and i.kind = p_kind and i.status <> 'disconnected'
    returning i.id, i.tenant_id into v_integration, v_tenant;
  if not found then
    return null;
  end if;
  delete from public.integration_confirmations f where f.clinic_id = p_clinic and f.kind = p_kind;
  update public.integration_consent_states s set used_at = now(), code_verifier = null
    where s.clinic_id = p_clinic and s.kind = p_kind and s.used_at is null;
  update public.identity_accounts a set removed_at = now(), user_id = null
    where a.clinic_id = p_clinic and a.integration_id = v_integration and a.removed_at is null;
  get diagnostics v_accounts = row_count;
  update public.managed_devices m set removed_at = now(), device_id = null
    where m.clinic_id = p_clinic and m.integration_id = v_integration and m.removed_at is null;
  get diagnostics v_devices = row_count;
  return jsonb_build_object('tenant_id', v_tenant, 'accounts_removed', v_accounts,
                            'devices_removed', v_devices);
end $$;

-- Gives up a clinic's reservation of a tenant, so that another clinic can be
-- linked to it. For the provider's technicians only: the caller must be
-- scoped to the provider, not to the clinic. Returns
--   'released'      the reservation is gone
--   'in_use'        the clinic's link to that tenant is live; disconnect first
--   'not_reserved'  the clinic holds no reservation of that tenant
-- or null when the caller may not do this.
create function integration_release_tenant(p_clinic uuid, p_kind text, p_tenant uuid)
  returns text
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v record;
begin
  if p_clinic is null or p_tenant is null or public.app_provider_id() is null
     or public.app_can_access(p_clinic) is not true then
    return null;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(p_clinic::text, 0));
  select i.id, i.status, i.tenant_id into v
    from public.integrations i where i.clinic_id = p_clinic and i.kind = p_kind
    for update;
  if found then
    if v.tenant_id = p_tenant and v.status in ('connected', 'error') then
      return 'in_use';
    end if;
  end if;
  delete from public.integration_tenants t
    where t.kind = p_kind and t.tenant_id = p_tenant and t.clinic_id = p_clinic;
  if not found then
    return 'not_reserved';
  end if;
  update public.integrations i set tenant_id = null, tenant_name = null, verified_at = null
    where i.clinic_id = p_clinic and i.kind = p_kind and i.tenant_id = p_tenant;
  return 'released';
end $$;

-- 5. Connector surface --------------------------------------------------------------
-- Like the gateway, the connector role has no table access at all.
-- Everything it can do is one of the functions below.
--
-- The connector should connect with a login role that can do nothing but
-- switch to cyreva_connector. Create it outside the migrations:
--   create role cyreva_connector_login login noinherit;   -- then set a password
--   grant cyreva_connector to cyreva_connector_login with inherit false, set true;

do $$
begin
  if not exists (select from pg_roles where rolname = 'cyreva_connector') then
    create role cyreva_connector nologin;
  end if;
end $$;

-- Links that should be synced: connected ones, and ones whose last sync failed.
create function connector_integrations()
  returns table (integration_id uuid, clinic_id uuid, tenant_id uuid, status text, last_sync_at timestamptz)
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select i.id, i.clinic_id, i.tenant_id, i.status, i.last_sync_at
    from public.integrations i
    where i.kind = 'microsoft365' and i.status in ('connected', 'error') and i.tenant_id is not null
    order by i.clinic_id
  $$;

-- Stores one sync for one clinic. p_batch:
--   accounts   array of {external_id, user_principal_name, display_name,
--              enabled, user_type, is_admin, mfa_registered, last_sign_in_at}
--   mfa_known  false when the registration report could not be read; every
--              account's mfa_registered is then stored as null
--   devices    array of {external_id, name, serial, os, os_version,
--              compliance_state, encrypted, last_contact_at}, or null when
--              device management could not be read: device rows are then left
--              as they are
-- Rows are upserted by external id. Accounts and devices the batch no longer
-- holds are marked removed, never deleted. Links to users and devices are
-- recomputed. The users and devices tables are only read.
-- Returns the counts, which is also all the audit entry holds. Returns null,
-- and changes nothing, unless p_integration is a live link to p_tenant.
create function connector_store_sync(p_integration uuid, p_tenant uuid, p_batch jsonb)
  returns jsonb
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_max constant integer := 20000;
  c_guid constant text := '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$';
  v_clinic uuid;
  v_now timestamptz := clock_timestamp();
  v_mfa_known boolean := coalesce((p_batch->>'mfa_known')::boolean, false);
  v_devices_known boolean := jsonb_typeof(p_batch->'devices') = 'array';
  v_accounts bigint;
  v_accounts_removed bigint;
  v_accounts_linked bigint;
  v_devices bigint;
  v_devices_removed bigint;
  v_devices_linked bigint;
  v_counts jsonb;
begin
  if jsonb_typeof(p_batch->'accounts') is distinct from 'array'
     or jsonb_array_length(p_batch->'accounts') = 0 then
    raise exception 'a sync batch needs at least one account' using errcode = 'CY010';
  end if;
  if jsonb_array_length(p_batch->'accounts') > c_max
     or (v_devices_known and jsonb_array_length(p_batch->'devices') > c_max) then
    raise exception 'sync batch too large' using errcode = 'CY011';
  end if;

  -- The audit chain lock first, then the row, as everywhere. The clinic of a
  -- link never changes, so it can be read before the lock; everything else
  -- is checked again under it.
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

  insert into public.identity_accounts as a
      (clinic_id, integration_id, provider, external_id, user_principal_name, display_name,
       enabled, user_type, is_admin, mfa_registered, last_sign_in_at, synced_at)
    select distinct on (lower(x.external_id))
           v_clinic, p_integration, 'microsoft365', lower(x.external_id),
           left(x.user_principal_name, 256), left(coalesce(x.display_name, ''), 256),
           coalesce(x.enabled, false),
           case when lower(x.user_type) = 'guest' then 'guest' else 'member' end,
           coalesce(x.is_admin, false),
           case when v_mfa_known then x.mfa_registered end,
           x.last_sign_in_at, v_now
    from jsonb_to_recordset(p_batch->'accounts') as x(
           external_id text, user_principal_name text, display_name text, enabled boolean,
           user_type text, is_admin boolean, mfa_registered boolean, last_sign_in_at timestamptz)
    where x.external_id ~ c_guid and x.user_principal_name is not null
    order by lower(x.external_id)
    on conflict (clinic_id, provider, external_id) do update
      set integration_id = excluded.integration_id,
          user_principal_name = excluded.user_principal_name,
          display_name = excluded.display_name,
          enabled = excluded.enabled,
          user_type = excluded.user_type,
          is_admin = excluded.is_admin,
          mfa_registered = excluded.mfa_registered,
          last_sign_in_at = coalesce(excluded.last_sign_in_at, a.last_sign_in_at),
          synced_at = excluded.synced_at,
          removed_at = null;
  get diagnostics v_accounts = row_count;
  if v_accounts = 0 then
    raise exception 'a sync batch needs at least one account' using errcode = 'CY010';
  end if;

  update public.identity_accounts a set removed_at = v_now, user_id = null
    where a.clinic_id = v_clinic and a.provider = 'microsoft365'
      and a.removed_at is null and a.synced_at <> v_now;
  get diagnostics v_accounts_removed = row_count;

  -- Link by address: the user principal name against users.email, ignoring
  -- case, and only when exactly one user and exactly one account have it.
  -- Wrong links are cleared first, so the unique index never sees two rows
  -- claiming one user.
  update public.identity_accounts a set user_id = null
    where a.clinic_id = v_clinic and a.provider = 'microsoft365' and a.user_id is not null
      and a.user_id is distinct from (
        select case when count(*) = 1 then (array_agg(u.id))[1] end from public.users u
        where u.clinic_id = v_clinic and lower(u.email) = lower(a.user_principal_name)
          and (select count(*) from public.identity_accounts o
               where o.clinic_id = v_clinic and o.provider = 'microsoft365' and o.removed_at is null
                 and lower(o.user_principal_name) = lower(a.user_principal_name)) = 1);
  update public.identity_accounts a set user_id = m.user_id
    from (
      select a2.id, (
        select case when count(*) = 1 then (array_agg(u.id))[1] end from public.users u
        where u.clinic_id = v_clinic and lower(u.email) = lower(a2.user_principal_name)
          and (select count(*) from public.identity_accounts o
               where o.clinic_id = v_clinic and o.provider = 'microsoft365' and o.removed_at is null
                 and lower(o.user_principal_name) = lower(a2.user_principal_name)) = 1) as user_id
      from public.identity_accounts a2
      where a2.clinic_id = v_clinic and a2.provider = 'microsoft365'
        and a2.removed_at is null and a2.user_id is null) m
    where a.id = m.id and m.user_id is not null;
  select count(*) into v_accounts_linked from public.identity_accounts a
    where a.clinic_id = v_clinic and a.provider = 'microsoft365' and a.user_id is not null;

  if v_devices_known then
    insert into public.managed_devices as m
        (clinic_id, integration_id, provider, external_id, name, serial, os, os_version,
         compliance_state, encrypted, last_contact_at, synced_at)
      select distinct on (lower(x.external_id))
             v_clinic, p_integration, 'microsoft365', lower(x.external_id),
             left(coalesce(x.name, ''), 256), left(nullif(x.serial, ''), 128),
             left(coalesce(x.os, ''), 64), left(coalesce(x.os_version, ''), 64),
             left(coalesce(x.compliance_state, 'unknown'), 32), x.encrypted, x.last_contact_at, v_now
      from jsonb_to_recordset(p_batch->'devices') as x(
             external_id text, name text, serial text, os text, os_version text,
             compliance_state text, encrypted boolean, last_contact_at timestamptz)
      where x.external_id ~ c_guid
      order by lower(x.external_id)
      on conflict (clinic_id, provider, external_id) do update
        set integration_id = excluded.integration_id,
            name = excluded.name,
            serial = excluded.serial,
            os = excluded.os,
            os_version = excluded.os_version,
            compliance_state = excluded.compliance_state,
            encrypted = excluded.encrypted,
            last_contact_at = excluded.last_contact_at,
            synced_at = excluded.synced_at,
            removed_at = null;
    get diagnostics v_devices = row_count;

    update public.managed_devices m set removed_at = v_now, device_id = null
      where m.clinic_id = v_clinic and m.provider = 'microsoft365'
        and m.removed_at is null and m.synced_at <> v_now;
    get diagnostics v_devices_removed = row_count;

    -- Link by host name: exact, and only when exactly one enrolled device and
    -- exactly one managed device carry the name.
    update public.managed_devices m set device_id = null
      where m.clinic_id = v_clinic and m.provider = 'microsoft365' and m.device_id is not null
        and m.device_id is distinct from (
          select case when count(*) = 1 then (array_agg(d.id))[1] end from public.devices d
          where d.clinic_id = v_clinic and d.hostname = m.name
            and (select count(*) from public.managed_devices o
                 where o.clinic_id = v_clinic and o.provider = 'microsoft365' and o.removed_at is null
                   and o.name = m.name) = 1);
    update public.managed_devices m set device_id = l.device_id
      from (
        select m2.id, (
          select case when count(*) = 1 then (array_agg(d.id))[1] end from public.devices d
          where d.clinic_id = v_clinic and d.hostname = m2.name
            and (select count(*) from public.managed_devices o
                 where o.clinic_id = v_clinic and o.provider = 'microsoft365' and o.removed_at is null
                   and o.name = m2.name) = 1) as device_id
        from public.managed_devices m2
        where m2.clinic_id = v_clinic and m2.provider = 'microsoft365'
          and m2.removed_at is null and m2.device_id is null) l
      where m.id = l.id and l.device_id is not null;
    select count(*) into v_devices_linked from public.managed_devices m
      where m.clinic_id = v_clinic and m.provider = 'microsoft365' and m.device_id is not null;
  end if;

  update public.integrations i set status = 'connected', last_sync_at = v_now, last_error = null
    where i.id = p_integration;

  v_counts := jsonb_build_object(
    'accounts', v_accounts, 'accounts_removed', v_accounts_removed,
    'accounts_linked', v_accounts_linked, 'mfa_known', v_mfa_known,
    'devices_known', v_devices_known, 'devices', v_devices,
    'devices_removed', v_devices_removed, 'devices_linked', v_devices_linked);
  insert into public.audit_log (clinic_id, actor, event, detail)
    values (v_clinic, 'connector', 'integration.synced',
            v_counts || jsonb_build_object('integration_id', p_integration));
  return v_counts;
end $$;

-- Records a failed sync. Nothing that was synced before is changed. The
-- reason is cut to 256 bytes of printable ASCII. Returns false unless
-- p_integration is a live link to p_tenant.
create function connector_sync_failed(p_integration uuid, p_tenant uuid, p_error text)
  returns boolean
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  v_clinic uuid;
  v_error text := public.printable_ascii(p_error, 256);
begin
  select i.clinic_id into v_clinic from public.integrations i where i.id = p_integration;
  if not found then
    return false;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));
  update public.integrations i set status = 'error', last_error = v_error
    where i.id = p_integration and i.kind = 'microsoft365' and i.tenant_id = p_tenant
      and i.status in ('connected', 'error');
  if not found then
    return false;
  end if;
  insert into public.audit_log (clinic_id, actor, event, detail)
    values (v_clinic, 'connector', 'integration.sync_failed',
            jsonb_build_object('integration_id', p_integration, 'error', v_error));
  return true;
end $$;

-- Clinics with an account command the connector could claim now.
create function connector_command_clinics()
  returns table (clinic_id uuid)
  language sql stable security definer set search_path = pg_catalog, public, pg_temp
  as $$
    select distinct c.clinic_id
    from public.commands c, public.platform_settings s
    where c.target_kind = 'account' and c.result_status is null
      and (c.status = 'queued'
           or (c.status = 'sent' and c.sent_at < now() - make_interval(secs => s.command_lease_seconds)))
    order by c.clinic_id
  $$;

-- Claims one clinic's account commands, the way gateway_checkin hands device
-- commands over.
--   * A command that was started, has no result and is past its lease is
--     given the result failed. It is not handed out again. The lease of a
--     started command runs from the moment it was started.
--   * AI-requested commands are cancelled, not held, while a kill switch is
--     on, and when they were created before a switch was last turned off.
--   * A command that was never started and was queued longer ago than
--     platform_settings.account_command_max_age_seconds is cancelled and
--     audited as command.expired: after an outage or a backlog, an account
--     is not locked or unlocked for a request that is no longer current.
--   * At most 50 commands are claimed, oldest first: queued ones, and sent
--     ones that were never started and whose lease has run out. Rows another
--     transaction holds are skipped.
-- Each claimed command comes back with what the connector needs to act and
-- cannot read itself: the state of the clinic's link, its tenant, the
-- directory account linked to the target user (null when there is none), and
-- the lease in seconds, which bounds how long the connector may work on it.
-- Every state change is audited. The audit chain lock is taken first.
create function connector_claim_commands(p_clinic uuid)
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
                  where ar.id = c.action_request_id and ar.requested_by = 'ai_operator')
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
            where ar.id = c.action_request_id and ar.requested_by = 'ai_operator'))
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

-- Marks a claimed command as started. The connector calls this, and commits,
-- before it calls the provider, and goes on only if it returns true.
-- p_tenant and p_account are what the claim told the connector to act on;
-- p_worker names the connector process. Under the clinic's audit chain lock,
-- which every change to a link or to a synced account also takes:
--   * False when the command is not this connector's to run (not claimed,
--     already started, finished or cancelled).
--   * An AI-requested command is cancelled instead if a kill switch came on
--     after the claim, and a command that has become too old is cancelled as
--     expired.
--   * The link and the account are read again. Unless the clinic is still
--     connected to exactly p_tenant and the target user is still linked to
--     exactly p_account, the command gets the final result refused, audited
--     with the reason, and nothing may be sent to the provider.
-- Starting a command renews its lease: sent_at is set to now, so the lease
-- measures the work itself and not the time the command waited in a batch.
create function connector_command_started(p_command uuid, p_tenant uuid, p_account text, p_worker text)
  returns boolean
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_changed constant text := 'the clinic''s Microsoft 365 link or the user''s account changed after the command was claimed; not run';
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
         ar.requested_by = 'ai_operator' as by_ai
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
  select a.external_id into v_account
    from public.identity_accounts a
    where a.clinic_id = v_clinic and a.provider = 'microsoft365' and a.user_id = v.target_id::uuid;
  v_reason := case
    when p_tenant is null or p_account is null then 'nothing_to_act_on'
    when v_link_status is distinct from 'connected' then 'link_not_connected'
    when v_link_tenant is distinct from p_tenant then 'tenant_changed'
    when v_account is distinct from lower(p_account) then 'account_changed'
  end;
  if v_reason is not null then
    update public.commands c
      set status = 'delivered', delivered_at = now(),
          result_status = 'refused', result_detail = c_changed, result_at = now()
      where c.id = p_command;
    update public.action_requests ar set status = 'failed'
      where ar.id = v.action_request_id and ar.clinic_id = v_clinic and ar.status = 'dispatched';
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'command.result',
              jsonb_build_object('command_id', p_command, 'action_request_id', v.action_request_id,
                                 'action', v.caction, 'user_id', v.target_id,
                                 'status', 'refused', 'detail', c_changed,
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

-- Records the final result of an account command, with the statuses and the
-- request-status mapping device results have: succeeded -> completed, failed
-- and refused -> failed, simulated leaves the request dispatched.
--   * Only a claimed command without a result takes one; the first is final,
--     with the one exception below.
--   * succeeded is accepted only for a command that was marked started.
--   * A result for a cancelled command is recorded; the command and its
--     request stay cancelled.
--   * The detail is stored as at most 512 bytes of printable ASCII.
--   * p_account_disabled: a lock that was started, disabled the account and
--     then failed to revoke its sessions reports failed with this flag. The
--     stored account is then marked disabled, as the tenant's is; the flag
--     is ignored for every other action and status.
--   * A late result. A command whose lease ran out while it was being
--     carried out was given the result "interrupted" by a claim, without
--     anyone knowing what happened. When the connector process that started
--     it (p_worker) then reports succeeded or failed, that report replaces
--     the interrupted result, once, and is audited as command.late_result,
--     so that the record and the stored account match the tenant. Nobody
--     else's late result is accepted.
-- Returns false when nothing was recorded.
create function connector_command_result(p_command uuid, p_status text, p_detail text, p_worker text default null,
                                         p_account_disabled boolean default false)
  returns boolean
  language plpgsql security definer set search_path = pg_catalog, public, pg_temp
  as $$
declare
  c_detail_bytes constant integer := 512;
  v_clinic uuid;
  v_detail text := public.printable_ascii(p_detail, c_detail_bytes);
  v_cmd record;
  v_late boolean := false;
  v_disabled boolean := false;
begin
  if p_status is null or p_status not in ('succeeded', 'failed', 'refused', 'simulated') then
    return false;
  end if;
  select c.clinic_id into v_clinic from public.commands c
    where c.id = p_command and c.target_kind = 'account';
  if not found then
    return false;
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_clinic::text, 0));

  select c.id as cid, c.status as was, c.action_request_id, c.action as caction, c.target_id,
         c.started_at, c.result_status as previous
    into v_cmd
    from public.commands c
    where c.id = p_command and c.target_kind = 'account'
      and c.status in ('sent', 'cancelled')
      -- A command cancelled before it was ever claimed has no result.
      and (c.status <> 'cancelled' or c.sent_at is not null)
      and c.result_status is null
      and (p_status <> 'succeeded' or c.started_at is not null)
    for update of c;
  if not found then
    select c.id as cid, c.status as was, c.action_request_id, c.action as caction, c.target_id,
           c.started_at, c.result_status as previous
      into v_cmd
      from public.commands c
      where c.id = p_command and c.target_kind = 'account'
        and c.status = 'delivered' and c.interrupted_at is not null and c.late_result_at is null
        and c.started_by is not null and c.started_by = p_worker
        and p_status in ('succeeded', 'failed')
      for update of c;
    if not found then
      return false;
    end if;
    v_late := true;
  end if;
  -- A lock that failed half way: the account was disabled and its sessions
  -- could not be revoked. Believed only from a command that was started.
  v_disabled := coalesce(p_account_disabled, false) and p_status = 'failed'
                and v_cmd.caction = 'account.lock' and v_cmd.started_at is not null;

  if v_late then
    update public.commands c
      set result_status = p_status, result_detail = v_detail, result_at = now(), late_result_at = now()
      where c.id = p_command;
    if p_status = 'succeeded' then
      update public.action_requests ar set status = 'completed'
        where ar.id = v_cmd.action_request_id and ar.clinic_id = v_clinic and ar.status = 'failed';
    end if;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'command.late_result',
              jsonb_build_object('command_id', p_command, 'action_request_id', v_cmd.action_request_id,
                                 'action', v_cmd.caction, 'user_id', v_cmd.target_id,
                                 'status', p_status, 'detail', v_detail,
                                 'replaces', v_cmd.previous, 'worker', p_worker)
              || case when v_disabled then jsonb_build_object('account_disabled', true) else '{}'::jsonb end);
  elsif v_cmd.was = 'cancelled' then
    update public.commands c
      set result_status = p_status, result_detail = v_detail, result_at = now(),
          ack_after_cancel_at = coalesce(c.ack_after_cancel_at, now())
      where c.id = p_command;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'command.result_after_cancel',
              jsonb_build_object('command_id', p_command, 'action_request_id', v_cmd.action_request_id,
                                 'action', v_cmd.caction, 'user_id', v_cmd.target_id,
                                 'status', p_status, 'detail', v_detail,
                                 'was_started', v_cmd.started_at is not null)
              || case when v_disabled then jsonb_build_object('account_disabled', true) else '{}'::jsonb end);
  else
    update public.commands c
      set status = 'delivered', delivered_at = now(),
          result_status = p_status, result_detail = v_detail, result_at = now()
      where c.id = p_command;
    if p_status <> 'simulated' then
      update public.action_requests ar
        set status = case when p_status = 'succeeded' then 'completed' else 'failed' end
        where ar.id = v_cmd.action_request_id and ar.clinic_id = v_clinic
          and ar.status = 'dispatched';
    end if;
    insert into public.audit_log (clinic_id, actor, event, detail)
      values (v_clinic, 'connector', 'command.result',
              jsonb_build_object('command_id', p_command, 'action_request_id', v_cmd.action_request_id,
                                 'action', v_cmd.caction, 'user_id', v_cmd.target_id,
                                 'status', p_status, 'detail', v_detail)
              || case when v_disabled then jsonb_build_object('account_disabled', true) else '{}'::jsonb end);
  end if;

  -- The stored account follows what the connector says it did, also when a
  -- lock got only as far as disabling the account.
  if p_status = 'succeeded' and v_cmd.caction in ('account.lock', 'account.unlock') then
    update public.identity_accounts a set enabled = (v_cmd.caction = 'account.unlock')
      where a.clinic_id = v_clinic and a.provider = 'microsoft365'
        and a.user_id = v_cmd.target_id::uuid;
  elsif v_disabled then
    update public.identity_accounts a set enabled = false
      where a.clinic_id = v_clinic and a.provider = 'microsoft365'
        and a.user_id = v_cmd.target_id::uuid;
  end if;
  return true;
end $$;

-- 6. Function privileges ------------------------------------------------------------

revoke all on function printable_ascii(text, integer) from public;
revoke all on function integrations_reserve_tenant() from public;
revoke all on function integration_starter_token(bytea) from public;
revoke all on function integration_starter_live(uuid, text, text, uuid) from public;
revoke all on function integration_begin(uuid, text) from public;
revoke all on function integration_consent_consume(bytea) from public;
revoke all on function integration_verify_consume(bytea, bytea) from public;
revoke all on function integration_state_live(bytea) from public;
revoke all on function integration_sign_in_start(bytea) from public;
revoke all on function integration_sign_in_begin(bytea, bytea, bytea, text, bytea) from public;
revoke all on function integration_state_spend(bytea) from public;
revoke all on function display_name_clean(text) from public;
revoke all on function integration_consent_received(uuid, text, uuid, bytea) from public;
revoke all on function integration_sign_in_verified(uuid, text, bytea, bytea, uuid, text) from public;
revoke all on function integration_confirmation(uuid, text) from public;
revoke all on function integration_confirm(uuid, text, bytea) from public;
revoke all on function integration_disconnect(uuid, text) from public;
revoke all on function integration_release_tenant(uuid, text, uuid) from public;
revoke all on function connector_integrations() from public;
revoke all on function connector_store_sync(uuid, uuid, jsonb) from public;
revoke all on function connector_sync_failed(uuid, uuid, text) from public;
revoke all on function connector_command_clinics() from public;
revoke all on function connector_claim_commands(uuid) from public;
revoke all on function connector_command_started(uuid, uuid, text, text) from public;
revoke all on function connector_command_result(uuid, text, text, text, boolean) from public;

-- printable_ascii, integrations_reserve_tenant and integration_starter_live
-- are granted to nobody: only the functions above call them, as their owner.
-- display_name_clean is called by the check constraints on clinics.name and
-- providers.name, which run as whoever writes the row.
grant execute on function display_name_clean(text) to cyreva_app;
grant execute on function integration_begin(uuid, text), integration_consent_consume(bytea),
  integration_verify_consume(bytea, bytea), integration_state_live(bytea),
  integration_sign_in_start(bytea), integration_sign_in_begin(bytea, bytea, bytea, text, bytea),
  integration_state_spend(bytea), integration_consent_received(uuid, text, uuid, bytea),
  integration_sign_in_verified(uuid, text, bytea, bytea, uuid, text),
  integration_confirmation(uuid, text), integration_confirm(uuid, text, bytea),
  integration_starter_token(bytea), integration_disconnect(uuid, text),
  integration_release_tenant(uuid, text, uuid)
  to cyreva_app;
grant execute on function connector_integrations(), connector_store_sync(uuid, uuid, jsonb),
  connector_sync_failed(uuid, uuid, text), connector_command_clinics(),
  connector_claim_commands(uuid), connector_command_started(uuid, uuid, text, text),
  connector_command_result(uuid, text, text, text, boolean)
  to cyreva_connector;

-- As 0004 does for the other service roles: SET-only, nothing inherited.
grant cyreva_connector to current_user with inherit false, set true;
