-- Opak refresh token'lar: yalnızca SHA-256 özeti saklanır. Her kullanım token'ı döndürür
-- (`used_at` dolar); kullanılmış token'ın tekrar sunulması çalınma sayılır ve kullanıcının
-- tüm refresh token'ları silinir.
CREATE TABLE refresh_tokens (
    token_hash    bytea PRIMARY KEY CHECK (length(token_hash) = 32),
    project_id    bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id       uuid NOT NULL,
    token_version integer NOT NULL,
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz
);
CREATE INDEX refresh_tokens_user ON refresh_tokens (project_id, user_id);
