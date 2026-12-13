-- Two-step confirmation and audit log for MCP write tools. A write tool first tries the change
-- without committing it (preview) and returns a single-use confirmation token; if the same caller
-- calls again with that token, the same tool and arguments within 5 minutes, the change is
-- applied. `digest` is computed on the server from tool name + arguments + caller identity; the
-- content is not stored.
CREATE TABLE IF NOT EXISTS qala.mcp_pending (
    token      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    digest     text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mcp_pending_created ON qala.mcp_pending (created_at);

-- Every applied MCP write: when, which tool, which table, who, how many rows. Kept for 1 year.
CREATE TABLE IF NOT EXISTS qala.mcp_audit (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at       timestamptz NOT NULL DEFAULT now(),
    tool     text NOT NULL,
    target   text NOT NULL,
    caller   text NOT NULL,
    rows     integer NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_audit_at ON qala.mcp_audit (at);
REVOKE ALL ON qala.mcp_pending, qala.mcp_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA qala TO {readers};
GRANT SELECT ON qala.mcp_audit TO {service};

CREATE OR REPLACE FUNCTION qala.mcp_confirm_issue(p_digest text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_token uuid;
BEGIN
    IF random() < 0.05 THEN
        DELETE FROM qala.mcp_pending WHERE created_at < now() - interval '5 minutes';
    END IF;
    INSERT INTO qala.mcp_pending (digest) VALUES (p_digest) RETURNING token INTO v_token;
    RETURN v_token;
END
$$;

-- Spends a confirmation: true if the token exists, the digest matches and it is under 5 minutes
-- old. The token is deleted even if it came with other arguments: the preview the user saw is no
-- longer valid and a new one must be obtained.
CREATE OR REPLACE FUNCTION qala.mcp_confirm_use(p_token uuid, p_digest text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_digest text;
    v_at     timestamptz;
BEGIN
    DELETE FROM qala.mcp_pending WHERE token = p_token
    RETURNING digest, created_at INTO v_digest, v_at;
    RETURN coalesce(v_digest = p_digest AND v_at > now() - interval '5 minutes', false);
END
$$;

-- Called in the same transaction as the write: if the write rolls back, so does the log entry.
CREATE OR REPLACE FUNCTION qala.mcp_audit_log(p_tool text, p_target text, p_caller text, p_rows integer)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO qala.mcp_audit (tool, target, caller, rows)
    VALUES (left(p_tool, 64), left(p_target, 128), left(p_caller, 128), p_rows);
    IF random() < 0.01 THEN
        DELETE FROM qala.mcp_audit WHERE at < now() - interval '1 year';
    END IF;
END
$$;

REVOKE ALL ON FUNCTION qala.mcp_confirm_issue(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.mcp_confirm_use(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION qala.mcp_audit_log(text, text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.mcp_confirm_issue(text), qala.mcp_confirm_use(uuid, text),
    qala.mcp_audit_log(text, text, text, integer) TO {anon}, {user}, {service};
