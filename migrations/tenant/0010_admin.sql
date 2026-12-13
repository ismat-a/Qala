-- Yönetim paneli için salt okunur görünümler; yalnızca gizli anahtar (`service`) çağırır.
-- `auth.users`'a doğrudan grant verilmez: parola özeti ve token sürümü dışarıda kalır.

CREATE OR REPLACE FUNCTION qala.admin_users(p_search text, p_limit integer, p_offset integer)
RETURNS TABLE (id uuid, email text, created_at timestamptz, total bigint)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.id, u.email, u.created_at, count(*) OVER ()
    FROM auth.users u
    WHERE p_search IS NULL OR strpos(lower(u.email), lower(p_search)) > 0
    ORDER BY u.created_at DESC, u.id
    LIMIT least(greatest(coalesce(p_limit, 50), 1), 200)
    OFFSET greatest(coalesce(p_offset, 0), 0)
$$;
REVOKE ALL ON FUNCTION qala.admin_users(text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.admin_users(text, integer, integer) TO {service};

CREATE OR REPLACE FUNCTION qala.admin_user_count() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT count(*) FROM auth.users
$$;
REVOKE ALL ON FUNCTION qala.admin_user_count() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.admin_user_count() TO {service};

-- `public` tabloları: tahmini satır, boyut, RLS durumu. Data API yalnızca RLS + FORCE RLS
-- tabloları açar; panel bunu gösterir.
CREATE OR REPLACE FUNCTION qala.admin_tables()
RETURNS TABLE (name text, rows_estimate bigint, size_bytes bigint, rls boolean, forced boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT c.relname::text, greatest(c.reltuples, 0)::bigint, pg_total_relation_size(c.oid),
           c.relrowsecurity, c.relforcerowsecurity
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
    ORDER BY c.relname
$$;
REVOKE ALL ON FUNCTION qala.admin_tables() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qala.admin_tables() TO {service};
