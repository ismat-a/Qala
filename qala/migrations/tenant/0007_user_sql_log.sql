-- Kullanıcı SQL'i geçmişi (`qala db push`): proje kopyası (`qala project branch`) şemayı bu
-- kayıttan yeniden kurar. Kayıt, SQL'le aynı transaction'da yazılır.
CREATE TABLE IF NOT EXISTS qala.user_sql_log (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sql        text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON qala.user_sql_log FROM PUBLIC;

CREATE OR REPLACE FUNCTION qala.log_user_sql(p_sql text) RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO qala.user_sql_log (sql) VALUES (p_sql)
$$;
REVOKE ALL ON FUNCTION qala.log_user_sql(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.log_user_sql(text) TO {owner};
