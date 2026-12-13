-- The secret (`sk`) key's role is `service`: it bypasses RLS (BYPASSRLS) and gets full DML on the
-- tables in `public`, so the project owner does not have to write a GRANT for each table.
-- The Data API still shows only exposed tables (RLS enabled, and listed if the allow list is used).
-- Default privileges are set for the role that creates tables: user SQL runs as `{owner}`.
SET LOCAL ROLE {owner};
GRANT USAGE ON SCHEMA public TO {service};
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {service};
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {service};
ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {service};
ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {service};
SET LOCAL ROLE {system};
