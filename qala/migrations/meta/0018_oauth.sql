-- OAuth / OIDC ile giriş: proje başına sağlayıcılar, yönlendirme durumu ve tek kullanımlık kodlar.

-- İstemci gizli anahtarı zarf şifreli (`SecretPurpose::OAuthClientSecret`); ayarın geri kalanı açık.
CREATE TABLE oauth_providers (
    project_id    bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name          text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_-]{0,31}$'),
    config        jsonb NOT NULL,
    master_key_id smallint NOT NULL,
    wrapped_dek   bytea NOT NULL,
    secret        bytea NOT NULL,
    enabled       boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, name)
);

-- Sağlayıcıya gidip dönen tarayıcının durumu: `state`'in özeti, PKCE doğrulayıcısı ve dönüş adresi.
-- 10 dakika geçerli, tek kullanımlık (dönüşte silinir).
CREATE TABLE oauth_states (
    state_hash  bytea PRIMARY KEY CHECK (length(state_hash) = 32),
    project_id  bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    provider    text NOT NULL,
    verifier    text NOT NULL CHECK (length(verifier) BETWEEN 43 AND 128),
    redirect_to text NOT NULL CHECK (length(redirect_to) <= 2048),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX oauth_states_expires ON oauth_states (expires_at);

-- Uygulamaya dönen tek kullanımlık giriş kodu (token'lar adreste taşınmaz); 2 dakika geçerli,
-- `POST /auth/token?grant_type=oauth_code` ile oturuma çevrilir.
CREATE TABLE oauth_codes (
    code_hash  bytea PRIMARY KEY CHECK (length(code_hash) = 32),
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX oauth_codes_expires ON oauth_codes (expires_at);
