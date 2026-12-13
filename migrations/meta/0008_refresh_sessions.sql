-- Oturum (refresh token ailesi): her döndürme aynı family_id ile yeni satır yazar. Oturum listesi
-- ailenin kullanılmamış, süresi dolmamış satırıdır; oturum kapatma aileyi siler.
ALTER TABLE refresh_tokens
    ADD COLUMN family_id  uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN started_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE refresh_tokens ALTER COLUMN family_id DROP DEFAULT;
CREATE INDEX refresh_tokens_family ON refresh_tokens (family_id);
