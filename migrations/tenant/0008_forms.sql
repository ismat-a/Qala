-- Public forms (sessionless write endpoints such as a contact form). Definitions and submissions
-- belong to the system role; the secret (`sk`) key (`service`) manages definitions and reads the
-- inbox, and visitors (`anon` / `user`) can only call the three functions below.
--
-- Bot protection: every submission needs a single-use challenge obtained first with
-- `form_challenge`. The challenge is a SHA-256 proof of work (ALTCHA format): the client finds the
-- `n` for which `sha256(salt || n) = challenge`. A submission that arrives in under 3 seconds,
-- duplicates one from the last day or fails the server's content checks is not deleted; it goes
-- to the spam box. A challenge is valid for 2 hours.
CREATE TABLE IF NOT EXISTS qala.forms (
    name       text PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    fields     jsonb NOT NULL CHECK (jsonb_typeof(fields) = 'array'),
    honeypot   text CHECK (honeypot ~ '^[a-z_][a-z0-9_]{0,62}$'),
    pow_max    integer NOT NULL DEFAULT 50000 CHECK (pow_max BETWEEN 1000 AND 10000000),
    enabled    boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS qala.form_challenges (
    nonce     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    form      text NOT NULL REFERENCES qala.forms (name) ON DELETE CASCADE ON UPDATE CASCADE,
    salt      text NOT NULL,
    challenge text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS form_challenges_issued ON qala.form_challenges (issued_at);
CREATE TABLE IF NOT EXISTS qala.form_submissions (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    form       text NOT NULL REFERENCES qala.forms (name) ON DELETE CASCADE ON UPDATE CASCADE,
    data       jsonb NOT NULL,
    spam       boolean NOT NULL DEFAULT false,
    reasons    text[] NOT NULL DEFAULT '{}',
    digest     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS form_submissions_form ON qala.form_submissions (form, created_at DESC);
CREATE INDEX IF NOT EXISTS form_submissions_digest ON qala.form_submissions (form, digest);
CREATE INDEX IF NOT EXISTS form_submissions_created ON qala.form_submissions (created_at);
REVOKE ALL ON qala.forms, qala.form_challenges, qala.form_submissions FROM PUBLIC;
GRANT USAGE ON SCHEMA qala TO {readers};
GRANT SELECT, INSERT, UPDATE, DELETE ON qala.forms TO {service};
GRANT SELECT, UPDATE, DELETE ON qala.form_submissions TO {service};

-- The visitor-visible definition of an enabled form; NULL if the form is missing or disabled.
CREATE OR REPLACE FUNCTION qala.form_get(p_name text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object('fields', f.fields, 'honeypot', f.honeypot, 'pow_max', f.pow_max)
    FROM qala.forms f WHERE f.name = p_name AND f.enabled
$$;

-- Stores a challenge (salt and expected digest are made on the server); NULL if the form is
-- missing or disabled.
CREATE OR REPLACE FUNCTION qala.form_challenge(p_name text, p_salt text, p_challenge text)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_nonce uuid;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM qala.forms WHERE name = p_name AND enabled) THEN
        RETURN NULL;
    END IF;
    IF random() < 0.01 THEN
        DELETE FROM qala.form_challenges WHERE issued_at < now() - interval '2 hours';
    END IF;
    INSERT INTO qala.form_challenges (form, salt, challenge) VALUES (p_name, p_salt, p_challenge)
    RETURNING nonce INTO v_nonce;
    RETURN v_nonce;
END
$$;

-- Spends the challenge (single use), verifies the solution and writes the submission. If it is
-- not spam, a `form.submitted` event is written in the same transaction (webhook notification).
-- Returns: {"status": "ok" | "bad_token" | "bad_pow", "id", "spam"}.
CREATE OR REPLACE FUNCTION qala.form_submit(
    p_name text, p_nonce uuid, p_number bigint, p_data jsonb, p_reasons text[]
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    c       record;
    r       text[] := coalesce(p_reasons, '{}');
    d       text := md5(p_data::text);
    v_id    uuid;
BEGIN
    DELETE FROM qala.form_challenges
    WHERE nonce = p_nonce AND form = p_name
    RETURNING salt, challenge, issued_at INTO c;
    IF NOT FOUND OR c.issued_at < clock_timestamp() - interval '2 hours'
       OR NOT EXISTS (SELECT 1 FROM qala.forms WHERE name = p_name AND enabled) THEN
        RETURN jsonb_build_object('status', 'bad_token');
    END IF;
    IF p_number IS NULL OR p_number < 0
       OR encode(sha256(convert_to(c.salt || p_number::text, 'UTF8')), 'hex') <> c.challenge THEN
        RETURN jsonb_build_object('status', 'bad_pow');
    END IF;
    IF c.issued_at > clock_timestamp() - interval '3 seconds' THEN
        r := r || 'too_fast'::text;
    END IF;
    IF EXISTS (SELECT 1 FROM qala.form_submissions
               WHERE form = p_name AND digest = d
                 AND created_at > clock_timestamp() - interval '1 day') THEN
        r := r || 'duplicate'::text;
    END IF;
    INSERT INTO qala.form_submissions (form, data, spam, reasons, digest)
    VALUES (p_name, p_data, cardinality(r) > 0, r, d)
    RETURNING id INTO v_id;
    IF cardinality(r) = 0 THEN
        INSERT INTO qala.events (event, data)
        VALUES ('form.submitted', jsonb_build_object('form', p_name, 'id', v_id, 'data', p_data));
    END IF;
    IF random() < 0.01 THEN
        DELETE FROM qala.form_submissions WHERE created_at < now() - interval '90 days';
    END IF;
    RETURN jsonb_build_object('status', 'ok', 'id', v_id, 'spam', cardinality(r) > 0);
END
$$;
REVOKE ALL ON FUNCTION qala.form_get(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.form_challenge(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.form_submit(text, uuid, bigint, jsonb, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.form_get(text), qala.form_challenge(text, text, text),
      qala.form_submit(text, uuid, bigint, jsonb, text[]) TO {anon}, {user};
