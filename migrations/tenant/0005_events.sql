-- Transactional outbox for webhook events. An event is written to `qala.events` inside the
-- transaction doing the work: if the work rolls back the event is gone, if it commits so does
-- the event. The server moves events from here to the delivery queue in the meta database (reads
-- with `qala.events_take`, deletes with `qala.events_ack` after queueing); if the move repeats,
-- the delivery id stays the same and the receiver does not get a second copy.
--
-- Built-in events are written by triggers: `user.created` (auth.users), `storage.object.created`
-- and `storage.object.deleted` (storage.objects). The project owner writes its own events with
-- `qala.emit` (from the owner's SECURITY DEFINER function or trigger); their names start with
-- `app.`, so built-in events cannot be forged.
CREATE TABLE IF NOT EXISTS qala.events (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    event      text NOT NULL CHECK (event ~ '^[a-z][a-z0-9_.]{0,63}$'),
    data       jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS events_created ON qala.events (created_at);
REVOKE ALL ON qala.events FROM PUBLIC;

-- In a project without webhooks the owner's events are not moved; now and then ones older than
-- 7 days are deleted.
CREATE OR REPLACE FUNCTION qala.emit(p_event text, p_data jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_event IS NULL OR p_event !~ '^app\.[a-z0-9_.]{1,60}$' THEN
        RAISE EXCEPTION 'qala.emit: event name must start with app. (lowercase letters, digits, _ .)'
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

-- Mover: the oldest events. The server calls this as `anon` (anon has no free-form SQL; the
-- Data API only sends structured queries to `public` tables).
-- With several replicas two processes may take the same event; harmless, as the delivery id is
-- the same.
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
-- storage.objects belongs to the project owner, so the owner attaches the trigger.
SET LOCAL ROLE {owner};
DROP TRIGGER IF EXISTS qala_storage_object ON storage.objects;
CREATE TRIGGER qala_storage_object AFTER INSERT OR DELETE ON storage.objects
    FOR EACH ROW EXECUTE FUNCTION qala.on_storage_object();
SET LOCAL ROLE {system};
