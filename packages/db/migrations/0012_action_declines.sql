-- A manager's refusal of a request that waits for approval (ADR 0012).
--
-- Until now a tier 3 request could only be approved: one the manager did not
-- want stayed 'pending_approval' for ever. A refusal is recorded the way an
-- approval is: the request's status changes once, and one row says who
-- decided and when.
--
-- The word is "declined". "refused" already means a device refusing a command
-- (commands.result_status) and a failed approval attempt
-- (action.approval_refused in the audit log).
--
-- Lock order: unchanged (ADR 0008). The one writer is the API's decline
-- route, an audited decision: the clinic's decision lock, the audit lock,
-- then the action request row FOR UPDATE, exactly as an approval.
--
-- No function or trigger of migrations 0001 to 0011 reads this status: the
-- command functions change the status of a request that has a command, and a
-- declined request never had one; the alert trigger compares a response's
-- request with 'dispatched' only.

alter table action_requests drop constraint action_requests_status_check;
alter table action_requests add constraint action_requests_status_check
  check (status in ('dispatched', 'pending_approval', 'not_run', 'cancelled', 'completed', 'failed', 'declined'));

-- One row per declined request. Append-only for the application role
-- (select and insert, like action_approvals), and tied to a request of the
-- same clinic by the composite key, so that another clinic's id fails
-- exactly like an unknown one.
create table action_declines (
  action_request_id uuid primary key,
  clinic_id         uuid not null references clinics (id),
  declined_by       text not null,
  created_at        timestamptz not null default now(),
  constraint action_declines_request_same_clinic
    foreign key (clinic_id, action_request_id) references action_requests (clinic_id, id)
);

alter table action_declines enable row level security;
create policy tenant on action_declines
  using (app_can_access(clinic_id)) with check (app_can_access(clinic_id));
grant select, insert on action_declines to cyreva_app;
