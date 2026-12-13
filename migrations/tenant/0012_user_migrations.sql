-- Versioned user migrations (`qala db migrate`): one row per applied file, written in the same
-- transaction as the file's SQL. The checksum detects a file that changed after it was applied.
CREATE TABLE IF NOT EXISTS qala.user_migrations (
    version    text PRIMARY KEY,
    name       text NOT NULL,
    checksum   text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON qala.user_migrations FROM PUBLIC;
GRANT SELECT ON qala.user_migrations TO {owner};

CREATE OR REPLACE FUNCTION qala.record_user_migration(p_version text, p_name text, p_checksum text)
RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO qala.user_migrations (version, name, checksum) VALUES (p_version, p_name, p_checksum)
$$;
REVOKE ALL ON FUNCTION qala.record_user_migration(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.record_user_migration(text, text, text) TO {owner};
