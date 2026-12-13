-- Realtime (Faz 5, ilk dilim): değişiklik günlüğü. Proje sahibi izlemek istediği tabloya
-- tetikleyiciyi kendisi bağlar (`qala db push`):
--   CREATE TRIGGER notes_realtime AFTER INSERT OR UPDATE OR DELETE ON notes
--       FOR EACH ROW EXECUTE FUNCTION qala.capture_change();
-- Günlükte yalnızca tablo adı, işlem ve birincil anahtar durur; satırın kendisi yayın anında
-- dinleyicinin rolüyle (RLS altında) okunur, böylece kimse göremediği satırı almaz.
-- Birincil anahtar tek kolon olmalı. Günlük kendini sınırlar: her 1000 kayıtta bir, son
-- 100 000 kayıttan eskileri silinir.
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
        RAISE EXCEPTION 'qala.capture_change: public şemasında AFTER ... FOR EACH ROW olmalı';
    END IF;
    SELECT min(a.attname), count(*) INTO col, n
    FROM pg_index i
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
    WHERE i.indrelid = TG_RELID AND i.indisprimary;
    IF n <> 1 THEN
        RAISE EXCEPTION 'qala.capture_change: % tablosunun tek kolonlu birincil anahtarı olmalı',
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
