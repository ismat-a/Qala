-- Kişisel veri hakları (KVKK md. 11, GDPR md. 15, 17, 20): kullanıcının verisini dışa aktarma
-- ve kullanıcıyı unutma. "Kullanıcının verisi": `auth.users (id)`'ye tek kolonlu yabancı anahtarla
-- bağlanan her tablodaki satırlar ve sahibi (`owner`) o kullanıcı olan Storage nesneleri.
--
-- Silmede yabancı anahtarın kuralı ne olursa olsun satırlar açıkça silinir; zincirleme tablolar
-- birkaç turda (çocuk önce) temizlenir. Silinemeyen bir satır varsa (ör. FORCE RLS politikası
-- sahibin silmesine izin vermiyor) işlem tümüyle geri alınır, kullanıcı yarım silinmez.
-- Dosyaların kendisi diskte: silinen nesne kimlikleri döner, sunucu dosyaları kaldırır.

-- Storage: `storage.objects` FORCE RLS altında. Sahip bu fonksiyonun içinde tüm nesneleri görür
-- (tablonun sahibi zaten odur; yeni yetki değil).
SET LOCAL ROLE {owner};
DROP POLICY IF EXISTS qala_privacy ON storage.objects;
CREATE POLICY qala_privacy ON storage.objects FOR ALL TO {owner}
    USING (current_setting('qala.privacy', true) = 'on')
    WITH CHECK (false);
SET LOCAL ROLE {system};

-- Sahip kendi tablolarından kullanıcıya yabancı anahtar verebilir (`REFERENCES auth.users (id)`).
GRANT REFERENCES (id) ON auth.users TO {owner};

GRANT CREATE ON SCHEMA qala TO {owner};
SET LOCAL ROLE {owner};
-- Kullanıcıyı gösteren kolonlar: `auth.users (id)`'ye tek kolonlu yabancı anahtar ya da yorumu
-- `qala:user` olan uuid kolon (`COMMENT ON COLUMN notes.owner IS 'qala:user'`).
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
        -- Çocuk tablolar önce silinmeli; sıra bilinmediği için ilerleme durana kadar turlar.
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
                RAISE EXCEPTION 'kullanıcının satırları silinemedi: yabancı anahtar döngüsü'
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

-- Kullanıcı yoksa NULL.
CREATE OR REPLACE FUNCTION qala.export_user(p_id uuid) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object('user', jsonb_build_object(
               'id', u.id, 'email', u.email, 'created_at', u.created_at))
           || qala.user_data(u.id, false)
    FROM auth.users u WHERE u.id = p_id
$$;

-- Kullanıcı yoksa NULL; varsa verisi ve kaydı aynı transaction'da silinir, `user.deleted` olayı
-- da aynı transaction'da yazılır.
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
