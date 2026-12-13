-- Personal data rights (KVKK Art. 11, GDPR Art. 15, 17, 20): exporting a user's data and
-- forgetting the user. "The user's data": rows in every table linked to `auth.users (id)` by a
-- single-column foreign key, plus Storage objects whose `owner` is that user.
--
-- On delete, rows are deleted explicitly whatever the foreign key's rule; chained tables are
-- cleared over several passes (children first). If some row cannot be deleted (e.g. a FORCE RLS
-- policy does not let the owner delete it) the whole transaction rolls back, so a user is never
-- half deleted. The files themselves are on disk: deleted object ids are returned and the server
-- removes the files.

-- Storage: `storage.objects` is under FORCE RLS. Inside this function the owner sees all objects
-- (it already owns the table; this is not a new privilege).
SET LOCAL ROLE {owner};
DROP POLICY IF EXISTS qala_privacy ON storage.objects;
CREATE POLICY qala_privacy ON storage.objects FOR ALL TO {owner}
    USING (current_setting('qala.privacy', true) = 'on')
    WITH CHECK (false);
SET LOCAL ROLE {system};

-- The owner may add foreign keys from its own tables to users (`REFERENCES auth.users (id)`).
GRANT REFERENCES (id) ON auth.users TO {owner};

GRANT CREATE ON SCHEMA qala TO {owner};
SET LOCAL ROLE {owner};
-- Columns that point to a user: a single-column foreign key to `auth.users (id)`, or a uuid column
-- whose comment is `qala:user` (`COMMENT ON COLUMN notes.owner IS 'qala:user'`).
CREATE OR REPLACE FUNCTION qala.user_columns() RETURNS TABLE (tbl text, col text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT format('%I.%I', ns.nspname, cl.relname), att.attname::text
    FROM pg_class cl
    JOIN pg_namespace ns ON ns.oid = cl.relnamespace
    JOIN pg_attribute att ON att.attrelid = cl.oid AND att.attnum > 0 AND NOT att.attisdropped
    WHERE cl.relkind IN ('r', 'p')
      AND ns.nspname NOT IN ('auth', 'qala', 'storage', 'pg_catalog', 'information_schema')
      AND (EXISTS (SELECT 1 FROM pg_constraint k
                   WHERE k.contype = 'f' AND k.conrelid = cl.oid
                     AND k.confrelid = 'auth.users'::regclass
                     AND k.conkey = ARRAY[att.attnum])
           OR (att.atttypid = 'uuid'::regtype
               AND col_description(cl.oid, att.attnum) = 'qala:user'))
    ORDER BY 1, 2
$$;
REVOKE ALL ON FUNCTION qala.user_columns() FROM PUBLIC;

CREATE OR REPLACE FUNCTION qala.user_data(p_id uuid, p_forget boolean) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    r       record;
    tables  jsonb := '{}';
    objects jsonb;
    rows    jsonb;
    deleted bigint;
    pending int;
    failed  int;
    pass    int := 0;
BEGIN
    PERFORM set_config('qala.privacy', 'on', true);
    IF p_forget THEN
        -- Child tables must go first; the order is unknown, so loop until progress stops.
        LOOP
            pass := pass + 1;
            failed := 0;
            FOR r IN SELECT * FROM qala.user_columns() LOOP
                BEGIN
                    EXECUTE format('DELETE FROM %s WHERE %I = $1', r.tbl, r.col) USING p_id;
                    GET DIAGNOSTICS deleted = ROW_COUNT;
                    tables := jsonb_set(tables, ARRAY[r.tbl || '.' || r.col],
                        to_jsonb(coalesce((tables ->> (r.tbl || '.' || r.col))::bigint, 0) + deleted));
                EXCEPTION WHEN foreign_key_violation THEN
                    failed := failed + 1;
                END;
            END LOOP;
            EXIT WHEN failed = 0;
            IF pass > 1 AND failed >= pending THEN
                RAISE EXCEPTION 'could not delete the user''s rows: foreign key cycle'
                    USING ERRCODE = 'foreign_key_violation';
            END IF;
            pending := failed;
        END LOOP;
        WITH d AS (DELETE FROM storage.objects WHERE owner = p_id RETURNING id)
        SELECT coalesce(jsonb_agg(id), '[]') INTO objects FROM d;
    ELSE
        FOR r IN SELECT * FROM qala.user_columns() LOOP
            EXECUTE format('SELECT coalesce(jsonb_agg(to_jsonb(t)), ''[]'') FROM %s t WHERE %I = $1',
                r.tbl, r.col) INTO rows USING p_id;
            tables := tables || jsonb_build_object(r.tbl || '.' || r.col, rows);
        END LOOP;
        SELECT coalesce(jsonb_agg(jsonb_build_object(
                   'bucket', bucket, 'name', name, 'size', size,
                   'content_type', content_type, 'created_at', created_at)
                   ORDER BY bucket, name), '[]')
        INTO objects FROM storage.objects WHERE owner = p_id;
    END IF;
    PERFORM set_config('qala.privacy', '', true);
    RETURN jsonb_build_object('tables', tables, 'storage', objects);
END $$;
REVOKE ALL ON FUNCTION qala.user_data(uuid, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.user_data(uuid, boolean) TO {system};
SET LOCAL ROLE {system};
REVOKE CREATE ON SCHEMA qala FROM {owner};

-- NULL if the user does not exist.
CREATE OR REPLACE FUNCTION qala.export_user(p_id uuid) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object('user', jsonb_build_object(
               'id', u.id, 'email', u.email, 'created_at', u.created_at))
           || qala.user_data(u.id, false)
    FROM auth.users u WHERE u.id = p_id
$$;

-- NULL if the user does not exist; otherwise its data and record are deleted in one transaction,
-- and the `user.deleted` event is written in the same transaction.
CREATE OR REPLACE FUNCTION qala.forget_user(p_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    d jsonb;
BEGIN
    PERFORM 1 FROM auth.users WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    d := qala.user_data(p_id, true);
    DELETE FROM auth.users WHERE id = p_id;
    RETURN d;
END $$;

CREATE OR REPLACE FUNCTION qala.export_me() RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT qala.export_user(auth.uid())
$$;
CREATE OR REPLACE FUNCTION qala.forget_me() RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT qala.forget_user(auth.uid())
$$;
REVOKE ALL ON FUNCTION qala.export_user(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.forget_user(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.export_me() FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.forget_me() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.export_user(uuid) TO {service};
GRANT EXECUTE ON FUNCTION qala.forget_user(uuid) TO {service};
GRANT EXECUTE ON FUNCTION qala.export_me() TO {user};
GRANT EXECUTE ON FUNCTION qala.forget_me() TO {user};

CREATE OR REPLACE FUNCTION qala.on_user_deleted() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO qala.events (event, data) VALUES ('user.deleted', jsonb_build_object('id', OLD.id));
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION qala.on_user_deleted() FROM PUBLIC;
DROP TRIGGER IF EXISTS qala_user_deleted ON auth.users;
CREATE TRIGGER qala_user_deleted AFTER DELETE ON auth.users
    FOR EACH ROW EXECUTE FUNCTION qala.on_user_deleted();
