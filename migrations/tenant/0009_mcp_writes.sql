-- MCP yazma araçlarının iki adımlı onayı ve kaydı. Yazma aracı önce değişikliği kaydetmeden
-- dener (önizleme) ve tek kullanımlık bir onay kimliği döner; aynı kimlikle, aynı araç ve
-- argümanlarla, aynı çağıran 5 dakika içinde tekrar çağırırsa değişiklik uygulanır. `digest`
-- sunucuda araç adı + argümanlar + çağıranın kimliğinden hesaplanır; içerik saklanmaz.
CREATE TABLE IF NOT EXISTS qala.mcp_pending (
    token      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    digest     text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mcp_pending_created ON qala.mcp_pending (created_at);

-- Uygulanan her MCP yazması: ne zaman, hangi araç, hangi tablo, kim, kaç satır. 1 yıl saklanır.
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

-- Onayı harcar: kimlik var, özet aynı ve 5 dakikadan yeni ise true. Kimlik başka argümanlarla
-- gelse de silinir: kullanıcının gördüğü önizleme artık geçerli değildir, yenisi alınmalı.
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

-- Yazmayla aynı transaction'da çağrılır: yazma geri alınırsa kayıt da kalmaz.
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
