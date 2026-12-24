# 0005: Neon for development and production, in AWS US East 2 (Ohio)

## Status
Accepted. On 2026-12-24 the owner chose Neon for production as well, in the
region closest to Manitoba. Two conditions below must be met before any real
clinic data is stored.

## What was checked (2026-12-24)
A Neon project `cyreva-desk-dev` (Postgres 16, AWS US East 2, database `cyreva`)
was created and migrations 0001 to 0004 were applied to it. In a transaction
that was rolled back, the following held on Neon exactly as on local Postgres:

- a clinic-scoped `cyreva_app` session sees only its own clinic,
- writing an audit entry for another clinic is refused by row-level security,
- the audit log cannot be updated, and its hash chain verifies,
- `cyreva_app` cannot create temporary tables,
- `cyreva_gateway` has no table access and can execute only its three functions,
- no security definer function is executable by PUBLIC.

One difference was found and fixed: the migrating role on Neon is not a
superuser and could not `set role` to the service roles. Migration 0004 grants
it SET-only membership.

## Constraints that shape how we use it
- **No Canadian region.** Neon lists US, EU, UK, Asia-Pacific and South America
  regions only. The closest to Winnipeg is `aws-us-east-2` (Ohio, about
  1,560 km), ahead of Oregon (about 1,740 km) and N. Virginia (about 1,960 km).
  Ohio also has every Neon backend service. Production therefore runs in Ohio,
  and Manitoba clinic data is stored in the United States. This replaces the
  plan's earlier "data stays in Canada" design and needs two things before a
  Manitoba pilot: privacy counsel confirming it is acceptable under PHIA, and
  clinics being told in their agreement that data is held in the US. If Neon
  adds a Canadian region, Canadian clinics move there.
- **HIPAA needs the Scale plan** and a BAA accepted at organisation level; the
  account is on Launch. Enabling HIPAA on a project cannot be undone. Until
  then no real clinic data goes into Neon.
- **The owner role bypasses row-level security.** Services must connect with
  dedicated login roles that are not owners, before any pilot.
- **The Data API is out.** It is not covered by Neon's HIPAA terms and it would
  let clients reach tables without passing the policy engine.

## What we intend to use
- Branches: a throwaway database copy per pull request for migration checks.
- Point-in-time restore and scheduled snapshots.
- pgaudit (on HIPAA projects), pg_cron, pg_partman and pgvector are available.
- Candidates, each needing its own decision: managed sign-in (Microsoft and
  Google) for the manager and technician consoles; object storage for ticket
  attachments and compliance evidence; the AI gateway for the AI operator.
