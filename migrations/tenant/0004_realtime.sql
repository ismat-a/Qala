-- Realtime (Phase 5, first slice): change log. The project owner attaches the trigger to each
-- table it wants to watch (`qala db push`):
--   CREATE TRIGGER notes_realtime AFTER INSERT OR UPDATE OR DELETE ON notes
--       FOR EACH ROW EXECUTE FUNCTION qala.capture_change();
-- The log holds only the table name, operation and primary key; the row itself is read at
-- broadcast time with the listener's role (under RLS), so nobody receives a row they cannot see.
-- The primary key must be a single column. The log bounds itself: once every 1000 entries,
-- entries older than the last 100 000 are deleted.
CREATE TABLE IF NOT EXISTS qala.changes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    table_name name NOT NULL,
    op         text NOT NULL CHECK (op IN ('INSERT', 'UPDATE', 'DELETE')),
    pk         text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS changes_table_id ON qala.changes (table_name, id);
GRANT SELECT ON qala.changes TO {readers};

CREATE OR REPLACE FUNCTION qala.capture_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    col     name;
    n       int;
    rec     jsonb;
    k       text;
    new_id  bigint;
BEGIN
    IF TG_TABLE_SCHEMA <> 'public' OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' THEN
        RAISE EXCEPTION 'qala.capture_change: must be AFTER ... FOR EACH ROW in the public schema';
    END IF;
    SELECT min(a.attname), count(*) INTO col, n
    FROM pg_index i
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
    WHERE i.indrelid = TG_RELID AND i.indisprimary;
    IF n <> 1 THEN
        RAISE EXCEPTION 'qala.capture_change: table % must have a single-column primary key',
            TG_TABLE_NAME;
    END IF;
    IF TG_OP = 'DELETE' THEN
        rec := to_jsonb(OLD);
    ELSE
        rec := to_jsonb(NEW);
    END IF;
    k := rec ->> col;
    INSERT INTO qala.changes (table_name, op, pk)
    VALUES (TG_TABLE_NAME, TG_OP, k)
    RETURNING id INTO new_id;
    IF new_id % 1000 = 0 THEN
        DELETE FROM qala.changes WHERE id <= new_id - 100000;
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION qala.capture_change() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.capture_change() TO {owner};
