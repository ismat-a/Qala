-- Faz 1 (en küçük dilim): publishable API anahtarları ve proje JWT imza anahtarları.

-- Anahtarın kendisi saklanmaz, yalnızca SHA-256 özeti (TokenHash).
CREATE TABLE api_keys (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('pk')),
    key_hash   bytea NOT NULL UNIQUE CHECK (length(key_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);
CREATE INDEX api_keys_project ON api_keys (project_id);

-- Ed25519 özel anahtarı (PKCS#8), zarf şifreli. Projede tek etkin anahtar; rotasyonda eskisi
-- `retired_at` alır ve access token ömrü boyunca doğrulamada kalır.
CREATE TABLE signing_keys (
    project_id    bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kid           text NOT NULL CHECK (kid ~ '^[A-Za-z0-9_-]{1,64}$'),
    master_key_id smallint NOT NULL,
    wrapped_dek   bytea NOT NULL,
    private_key   bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    retired_at    timestamptz,
    PRIMARY KEY (project_id, kid)
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (project_id) WHERE retired_at IS NULL;
