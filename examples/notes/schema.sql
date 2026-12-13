-- `qala db push 1 examples/notes/schema.sql` (assumes project id 1; if yours differs, change the p_1_ prefixes).
-- Each user sees only their own notes and writes only as themselves.
CREATE TABLE notes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner      uuid NOT NULL DEFAULT auth.uid(),
    body       text NOT NULL CHECK (length(body) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notes FORCE ROW LEVEL SECURITY;  -- the API exposes only FORCE RLS tables
CREATE POLICY own_read  ON notes FOR SELECT TO p_1_user USING (owner = (SELECT auth.uid()));
CREATE POLICY own_write ON notes FOR INSERT TO p_1_user WITH CHECK (owner = (SELECT auth.uid()));
CREATE POLICY own_update ON notes FOR UPDATE TO p_1_user USING (owner = (SELECT auth.uid())) WITH CHECK (owner = (SELECT auth.uid()));
CREATE POLICY own_delete ON notes FOR DELETE TO p_1_user USING (owner = (SELECT auth.uid()));
GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO p_1_user;  -- no grant to anon: requests without a session get 403
