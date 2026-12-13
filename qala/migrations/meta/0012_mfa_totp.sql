-- Faz 6, TOTP çok faktörlü giriş (ilk dilim). Kullanıcı başına en çok bir TOTP faktörü; sır zarf
-- şifreli (ana anahtar rotasyonunda yeniden sarılır). `confirmed_at` boşken kayıt yarımdır ve
-- girişi etkilemez. `last_step`: kabul edilen son 30 saniyelik adım; aynı kod ikinci kez geçmez.
CREATE TABLE mfa_totp (
    project_id    bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id       uuid NOT NULL,
    master_key_id smallint NOT NULL,
    wrapped_dek   bytea NOT NULL,
    secret        bytea NOT NULL,
    confirmed_at  timestamptz,
    last_step     bigint NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id)
);

-- Kurtarma kodları: yalnızca SHA-256 özeti; her biri bir kez kullanılır.
CREATE TABLE mfa_recovery_codes (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL,
    code_hash  bytea NOT NULL CHECK (length(code_hash) = 32),
    used_at    timestamptz,
    PRIMARY KEY (project_id, user_id, code_hash)
);

-- Parolası doğru, ikinci adımı bekleyen giriş. Token'ın kendisi saklanmaz. Deneme sayısı
-- sınırlıdır; süresi dolanlar düzenli silinir.
CREATE TABLE mfa_challenges (
    token_hash    bytea PRIMARY KEY CHECK (length(token_hash) = 32),
    project_id    bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id       uuid NOT NULL,
    token_version integer NOT NULL,
    attempts      integer NOT NULL DEFAULT 0,
    expires_at    timestamptz NOT NULL
);
CREATE INDEX mfa_challenges_expires ON mfa_challenges (expires_at);
