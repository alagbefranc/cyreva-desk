# ADR 0001: Tenancy and tenant isolation

Status: accepted

## Decision

- Three levels: provider > clinic > site. Cyreva is the first provider.
- Every clinic-owned table carries `clinic_id` and has a row-level security
  policy. The API connects as `cyreva_app`, which owns no tables and cannot
  bypass RLS, and sets `app.clinic_id` or `app.provider_id` per transaction
  with `set local`, so scope cannot leak between requests on a pooled
  connection.
- With no scope set, policies evaluate to false and nothing is visible.
- A CI test fails if any table in `public` lacks RLS.
- Each region (`us`, `ca`) is a separate deployment with its own database.
  A clinic lives in exactly one.

## Why

A cross-tenant leak is the worst failure this product can have short of an
agent compromise. Enforcing isolation in the database means one forgotten
`where` clause in application code does not become a breach.

## Consequences

- Migrations and background jobs that span clinics run as a separate,
  privileged role and need their own review.
- `app_can_access` is `security definer`; changes to it are security changes.
