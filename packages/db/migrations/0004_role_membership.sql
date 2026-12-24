-- Let the role that runs migrations switch into the service roles.
--
-- On a managed Postgres (Neon, RDS and similar) the migrating role is not a
-- superuser, so creating cyreva_app and cyreva_gateway does not by itself allow
-- `set role` to them, and the API and gateway would fail at their first query.
-- The membership is SET-only: nothing is inherited, so a connection has the
-- service role's rights only after it has explicitly switched to it.
grant cyreva_app to current_user with inherit false, set true;
grant cyreva_gateway to current_user with inherit false, set true;
