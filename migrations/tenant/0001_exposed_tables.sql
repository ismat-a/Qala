-- Data API allow list (`qala.exposed_tables`).
-- While the list is empty the rule is unchanged: ENABLE + FORCE RLS tables in `public` are exposed.
-- Once at least one table is listed, only listed tables are exposed (still subject to RLS).
-- The project owner manages the list with `qala db push`:
--   INSERT INTO qala.exposed_tables (table_name) VALUES ('notes');
CREATE TABLE IF NOT EXISTS qala.exposed_tables (
    table_name name PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);
GRANT USAGE ON SCHEMA qala TO {readers};
GRANT SELECT ON qala.exposed_tables TO {readers};
GRANT INSERT, DELETE ON qala.exposed_tables TO {owner};
