-- Passkey (WebAuthn) girişi. RP kimliği ve izinli origin'ler proje başına ayarlanır
-- (`qala project passkeys`); ayarsız projede passkey uçları kapalıdır.
ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS webauthn_rp_id text,
    ADD COLUMN IF NOT EXISTS webauthn_origins text[];

-- Kullanıcının passkey'leri. Açık anahtar COSE biçiminde; gizli bir şey saklanmaz.
CREATE TABLE passkeys (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id         uuid NOT NULL,
    credential_id   bytea NOT NULL CHECK (length(credential_id) BETWEEN 16 AND 1023),
    public_key      bytea NOT NULL CHECK (length(public_key) <= 2048),
    alg             integer NOT NULL,
    sign_count      bigint NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    backup_eligible boolean NOT NULL DEFAULT false,
    backed_up       boolean NOT NULL DEFAULT false,
    name            text NOT NULL DEFAULT 'passkey' CHECK (length(name) BETWEEN 1 AND 64),
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz,
    UNIQUE (project_id, credential_id)
);
CREATE INDEX passkeys_user ON passkeys (project_id, user_id);

-- Tek kullanımlık görevler (5 dk). Kayıt görevi kullanıcıya bağlıdır; giriş görevi değildir.
CREATE TABLE webauthn_challenges (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    uuid,
    kind       text NOT NULL CHECK (kind IN ('register', 'login')),
    challenge  bytea NOT NULL CHECK (length(challenge) = 32),
    expires_at timestamptz NOT NULL
);
CREATE INDEX webauthn_challenges_expires ON webauthn_challenges (expires_at);
