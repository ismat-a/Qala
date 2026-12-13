-- Storage (Faz 5, ilk dilim): bucket ve nesne kayıtları. Dosyanın kendisi diskte
-- (`QALA_STORAGE_DIR/<proje>/<nesne id>`); burada yalnızca meta veri ve erişim kuralı.
--
-- `storage.objects` proje sahibine (`{owner}`) aittir: sahibi `qala db push` ile kendi RLS
-- politikalarını yazar (Data API tablolarıyla aynı model). FORCE RLS: sahip de kurallara tabi.
-- Politika yoksa `anon` / `user` hiçbir nesneye erişemez; `service` (gizli anahtar) RLS'yi atlar.
-- Hazır tek kural: herkese açık (`public`) bucket'taki nesneler herkesçe okunabilir.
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
