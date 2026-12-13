-- OAuth / OIDC identities: (provider, subject at the provider) → user. When a user is deleted,
-- its identities go too. Other roles cannot see the table; the only way in is the function below.
CREATE TABLE IF NOT EXISTS auth.identities (
    provider      text NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_-]{0,31}$'),
    subject       text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    user_id       uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    email         text CHECK (length(email) <= 254),
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject)
);
CREATE INDEX IF NOT EXISTS identities_user ON auth.identities (user_id);
ALTER TABLE auth.identities ENABLE ROW LEVEL SECURITY;

-- Sign in or sign up. If the identity is known, that user (`created` false). Otherwise, if the
-- email belongs to another account, `conflict` (no automatic linking: Qala does not verify email,
-- so the owner of that account is unknown and linking would allow takeover via a pre-registered
-- account). Otherwise a new user; the password hash is the hash of an unusable password made by
-- the caller.
CREATE OR REPLACE FUNCTION auth.oauth_login(
    p_provider text, p_subject text, p_email text, p_password_hash text)
RETURNS TABLE (user_id uuid, created boolean, conflict boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_id uuid;
BEGIN
    UPDATE auth.identities i SET last_login_at = now(), email = p_email
    WHERE i.provider = p_provider AND i.subject = p_subject
    RETURNING i.user_id INTO v_id;
    IF v_id IS NOT NULL THEN
        RETURN QUERY SELECT v_id, false, false;
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM auth.users u WHERE lower(u.email) = lower(p_email)) THEN
        RETURN QUERY SELECT NULL::uuid, false, true;
        RETURN;
    END IF;
    INSERT INTO auth.users (email, password_hash) VALUES (p_email, p_password_hash)
    RETURNING id INTO v_id;
    INSERT INTO auth.identities (provider, subject, user_id, email)
    VALUES (p_provider, p_subject, v_id, p_email);
    RETURN QUERY SELECT v_id, true, false;
END
$$;
REVOKE ALL ON FUNCTION auth.oauth_login(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.oauth_login(text, text, text, text) TO {anon};

-- The user's linked providers (for the user themselves).
CREATE OR REPLACE FUNCTION auth.my_identities()
RETURNS TABLE (provider text, email text, created_at timestamptz, last_login_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT i.provider, i.email, i.created_at, i.last_login_at FROM auth.identities i
    WHERE i.user_id = auth.uid() ORDER BY i.provider
$$;
REVOKE ALL ON FUNCTION auth.my_identities() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.my_identities() TO {user};
