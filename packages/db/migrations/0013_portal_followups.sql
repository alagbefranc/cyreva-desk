-- Three follow-ups to the manager portal's first slice (ADR 0012, "After the
-- review"). Nothing here changes a function or a trigger of migrations 0001
-- to 0012.
--
-- Lock order: unchanged (ADR 0008). The two triggers below take no lock of
-- their own and read no other row.

-- 1. An approved request that nothing can carry out ---------------------------------------------
--
-- A request for an action that has no executor (a report to the regulator,
-- a deletion of the clinic's data or of an account: everything that is
-- neither a device action nor one of the connector's account actions) used
-- to be 'dispatched' on approval, with a command queued for nothing to
-- collect. The API now records the approval and queues no command; the
-- request's status says so. A device action still goes to the device's
-- agent as before.
--
--   approved_not_run   a clinic manager approved it (there is a row in
--                      action_approvals and an 'action.approved' audit entry)
--                      and no command was queued, because the platform has
--                      nothing that carries the action out.
--
-- No function or trigger reads this status: the command functions change the
-- status of a request that has a command, and such a request has none; the
-- alert triggers compare with 'dispatched' only.

alter table action_requests drop constraint action_requests_status_check;
alter table action_requests add constraint action_requests_status_check
  check (status in ('dispatched', 'pending_approval', 'not_run', 'cancelled', 'completed', 'failed', 'declined',
                    'approved_not_run'));

-- 2. A version on the care-safe allow-list ------------------------------------------------------
--
-- So that a save can say which list it was based on, and be refused when the
-- list has changed since (the API answers 409). A count, not set_at: set_at
-- is a transaction's start time, which two changes can share and which a
-- client reads with less precision than the database keeps.
--
-- Existing rows start at 1. The database counts: every update adds one,
-- whatever the writer sends, and the application role has no update grant on
-- the column.

alter table clinic_isolation_allowlists
  add column version integer not null default 1
    constraint clinic_isolation_allowlists_version_check check (version >= 1);

create function clinic_isolation_allowlists_count() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$
begin
  if tg_op = 'INSERT' then
    new.version := 1;
  else
    new.version := old.version + 1;
  end if;
  return new;
end $$;

create trigger clinic_isolation_allowlists_count before insert or update on clinic_isolation_allowlists
  for each row execute function clinic_isolation_allowlists_count();

-- 3. A device's name is one line of text --------------------------------------------------------
--
-- A hostname is whatever the device said at enrolment, and it is shown to
-- the manager beside the request to wipe that device. One with line breaks
-- could draw extra rows into that card. Refused from now on: control
-- characters (C0, DEL, C1), which include every line break and tab, and the
-- Unicode line and paragraph separators.
--
-- A trigger and not a check constraint, on purpose: a check constraint is
-- evaluated again on every update of a row, so a device enrolled earlier
-- under such a name could no longer check in (devices.last_seen_at). The
-- trigger looks only at a new row and at an update that changes the name.
-- Existing rows are left as they are; the screens treat every name as
-- untrusted text regardless.
--
-- It covers every writer: gateway_enrol (which inserts the row; its refusal
-- rolls the enrolment back, so the token is not used up) and anything else
-- that ever sets the column. The gateway refuses such a name before it asks
-- the database (services/gateway/server.go).

create function device_hostname_ok(p_hostname text) returns boolean
  language sql immutable set search_path = pg_catalog, pg_temp
  as $$ select p_hostname !~ '[\u0001-\u001f\u007f-\u009f\u2028\u2029]' $$;

create function devices_hostname_one_line() returns trigger
  language plpgsql set search_path = pg_catalog, public, pg_temp
  as $$
begin
  if not public.device_hostname_ok(new.hostname) then
    raise exception 'hostname must be one line of text without control characters' using errcode = 'CY028';
  end if;
  return new;
end $$;

create trigger devices_hostname_one_line_insert before insert on devices
  for each row execute function devices_hostname_one_line();
create trigger devices_hostname_one_line_update before update of hostname on devices
  for each row when (new.hostname is distinct from old.hostname)
  execute function devices_hostname_one_line();

revoke all on function clinic_isolation_allowlists_count() from public;
revoke all on function devices_hostname_one_line() from public;
revoke all on function device_hostname_ok(text) from public;
-- The trigger on devices runs as whoever writes the row.
grant execute on function device_hostname_ok(text) to cyreva_app;
