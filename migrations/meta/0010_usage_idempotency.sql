-- Kullanım sayaçları (Y15) ve Idempotency-Key kayıtları (Y16).

-- Gün (UTC) başına proje sayaçları. Sunucular bellekte toplar, birkaç saniyede bir ekler.
CREATE TABLE usage_daily (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    day        date   NOT NULL,
    metric     text   NOT NULL CHECK (metric IN ('rest', 'auth', 'rate_limited')),
    count      bigint NOT NULL CHECK (count >= 0),
    PRIMARY KEY (project_id, day, metric)
);

-- Yazma isteklerinin sonucu, 24 saat. `status` NULL: istek sürüyor (kira `started_at`'tan 60 sn).
-- `principal`: kullanıcı kimliği (`u:<uuid>`) veya anahtar kimliği (`k:<uuid>`); aynı anahtar
-- başka çağıranın isteğini tekrar oynatamaz. `fingerprint`: yöntem + yol + sorgu + gövde özeti.
CREATE TABLE idempotency_keys (
    project_id  bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    principal   text        NOT NULL,
    key         text        NOT NULL CHECK (length(key) BETWEEN 1 AND 255),
    fingerprint bytea       NOT NULL,
    status      smallint,
    response    text,
    started_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, principal, key)
);
CREATE INDEX idempotency_keys_started_at ON idempotency_keys (started_at);
