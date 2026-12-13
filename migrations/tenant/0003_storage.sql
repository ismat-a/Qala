-- Storage (Phase 5, first slice): bucket and object records. The file itself lives on disk
-- (`QALA_STORAGE_DIR/<project>/<object id>`); only metadata and access rules live here.
--
-- `storage.objects` belongs to the project owner (`{owner}`): the owner writes its own RLS
-- policies with `qala db push` (same model as Data API tables). FORCE RLS: the owner is bound too.
-- Without a policy `anon` / `user` cannot reach any object; `service` (secret key) bypasses RLS.
-- The one built-in rule: objects in a public (`public`) bucket are readable by everyone.
CREATE TABLE IF NOT EXISTS storage.buckets (
    id         text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    public     boolean NOT NULL DEFAULT false,
    max_bytes  bigint CHECK (max_bytes > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);
GRANT USAGE ON SCHEMA storage TO {readers};
GRANT SELECT ON storage.buckets TO {readers};
GRANT INSERT, UPDATE, DELETE ON storage.buckets TO {owner}, {service};
GRANT REFERENCES ON storage.buckets TO {owner};

GRANT CREATE ON SCHEMA storage TO {owner};
SET LOCAL ROLE {owner};
CREATE TABLE IF NOT EXISTS storage.objects (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket       text NOT NULL REFERENCES storage.buckets (id),
    name         text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 1024),
    owner        uuid DEFAULT auth.uid(),
    size         bigint NOT NULL CHECK (size >= 0),
    content_type text NOT NULL,
    sha256       bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (bucket, name)
);
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage.objects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS public_bucket_read ON storage.objects;
CREATE POLICY public_bucket_read ON storage.objects FOR SELECT TO {anon}, {user}
    USING (EXISTS (SELECT 1 FROM storage.buckets b WHERE b.id = bucket AND b.public));
GRANT SELECT, INSERT, DELETE ON storage.objects TO {anon}, {user}, {service};
SET LOCAL ROLE {system};
REVOKE CREATE ON SCHEMA storage FROM {owner};
