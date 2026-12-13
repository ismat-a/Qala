-- Webhook olayları için işlem içi giden kutusu (outbox). Olay, işi yapan transaction'ın içinde
-- `qala.events`'e yazılır: iş geri alınırsa olay da yoktur, iş kalıcıysa olay da kalıcıdır.
-- Sunucu olayları buradan meta veritabanındaki teslim kuyruğuna taşır (`qala.events_take`
-- ile okur, kuyruğa yazdıktan sonra `qala.events_ack` ile siler); taşıma tekrarlanırsa teslim
-- kimliği aynı kalır, alıcı ikinci kopyayı almaz.
--
-- Hazır olaylar tetikleyicilerle yazılır: `user.created` (auth.users), `storage.object.created`
-- ve `storage.object.deleted` (storage.objects). Proje sahibi kendi olayını `qala.emit` ile yazar
-- (sahibin SECURITY DEFINER fonksiyonundan ya da tetikleyicisinden); adı `app.` ile başlar,
-- böylece hazır olaylar taklit edilemez.
CREATE TABLE IF NOT EXISTS qala.events (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    event      text NOT NULL CHECK (event ~ '^[a-z][a-z0-9_.]{0,63}$'),
    data       jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS events_created ON qala.events (created_at);
REVOKE ALL ON qala.events FROM PUBLIC;

-- Webhook'u olmayan projede sahibin olayları taşınmaz; arada bir 7 günden eskiler silinir.
CREATE OR REPLACE FUNCTION qala.emit(p_event text, p_data jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_event IS NULL OR p_event !~ '^app\.[a-z0-9_.]{1,60}$' THEN
        RAISE EXCEPTION 'qala.emit: olay adı app. ile başlamalı (küçük harf, rakam, _ .)'
            USING ERRCODE = '22023';
    END IF;
    INSERT INTO qala.events (event, data) VALUES (p_event, coalesce(p_data, '{}'::jsonb));
    IF random() < 0.001 THEN
        DELETE FROM qala.events WHERE created_at < now() - interval '7 days';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION qala.emit(text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.emit(text, jsonb) TO {owner};

-- Taşıyıcı: en eski olaylar. Sunucu bunu `anon` bağlamında çağırır (anon'un serbest SQL'i
-- yoktur; Veri API'si yalnızca `public` tablolarına yapılandırılmış sorgu gönderir).
-- Çok kopyada aynı olayı iki süreç birden alabilir; teslim kimliği aynı olduğu için zararsız.
CREATE OR REPLACE FUNCTION qala.events_take(p_limit int)
RETURNS TABLE (id uuid, event text, data jsonb, created_at timestamptz)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id, e.event, e.data, e.created_at FROM qala.events e
    ORDER BY e.created_at LIMIT least(greatest(p_limit, 1), 1000);
$$;
CREATE OR REPLACE FUNCTION qala.events_ack(p_ids uuid[]) RETURNS bigint
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH d AS (DELETE FROM qala.events WHERE id = ANY (p_ids) RETURNING 1)
    SELECT count(*) FROM d;
$$;
REVOKE ALL ON FUNCTION qala.events_take(int) FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.events_ack(uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.events_take(int) TO {anon};
GRANT EXECUTE ON FUNCTION qala.events_ack(uuid[]) TO {anon};

CREATE OR REPLACE FUNCTION qala.on_user_created() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO qala.events (event, data)
    VALUES ('user.created', jsonb_build_object('id', NEW.id, 'email', NEW.email));
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION qala.on_user_created() FROM PUBLIC;
DROP TRIGGER IF EXISTS qala_user_created ON auth.users;
CREATE TRIGGER qala_user_created AFTER INSERT ON auth.users
    FOR EACH ROW EXECUTE FUNCTION qala.on_user_created();

CREATE OR REPLACE FUNCTION qala.on_storage_object() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO qala.events (event, data)
        VALUES ('storage.object.created', jsonb_build_object(
            'bucket', NEW.bucket, 'name', NEW.name, 'size', NEW.size,
            'content_type', NEW.content_type));
    ELSE
        INSERT INTO qala.events (event, data)
        VALUES ('storage.object.deleted', jsonb_build_object('bucket', OLD.bucket, 'name', OLD.name));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION qala.on_storage_object() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.on_storage_object() TO {owner};
-- storage.objects proje sahibine ait: tetikleyiciyi sahibi bağlar.
SET LOCAL ROLE {owner};
DROP TRIGGER IF EXISTS qala_storage_object ON storage.objects;
CREATE TRIGGER qala_storage_object AFTER INSERT OR DELETE ON storage.objects
    FOR EACH ROW EXECUTE FUNCTION qala.on_storage_object();
SET LOCAL ROLE {system};
