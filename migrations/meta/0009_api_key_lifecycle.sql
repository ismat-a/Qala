-- API anahtarı yaşam döngüsü (Y13 / Y14): `sk` anahtarları, son kullanma, son kullanım.
ALTER TABLE api_keys DROP CONSTRAINT api_keys_kind_check;
ALTER TABLE api_keys ADD CONSTRAINT api_keys_kind_check CHECK (kind IN ('pk', 'sk'));
ALTER TABLE api_keys
    ADD COLUMN expires_at   timestamptz,
    ADD COLUMN last_used_at timestamptz;
