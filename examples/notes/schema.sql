-- `qala db push 1 examples/notes/schema.sql` (proje kimliği 1 varsayıldı; farklıysa p_1_ öneklerini değiştirin).
-- Her kullanıcı yalnızca kendi notlarını görür ve yalnızca kendi adına yazar.
CREATE TABLE notes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner      uuid NOT NULL DEFAULT auth.uid(),
    body       text NOT NULL CHECK (length(body) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notes FORCE ROW LEVEL SECURITY;  -- API yalnızca FORCE'lu tabloları açar
CREATE POLICY own_read  ON notes FOR SELECT TO p_1_user USING (owner = (SELECT auth.uid()));
CREATE POLICY own_write ON notes FOR INSERT TO p_1_user WITH CHECK (owner = (SELECT auth.uid()));
CREATE POLICY own_update ON notes FOR UPDATE TO p_1_user USING (owner = (SELECT auth.uid())) WITH CHECK (owner = (SELECT auth.uid()));
CREATE POLICY own_delete ON notes FOR DELETE TO p_1_user USING (owner = (SELECT auth.uid()));
GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO p_1_user;  -- anon'a grant yok: oturumsuz istek 403
