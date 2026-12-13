-- Giden webhook'lar (Faz 6 / Y29, ilk dilim): Standard Webhooks biçimi.
-- Sır zarf şifrelemeyle saklanır (ana anahtar rotasyonu `rewrap` ile taşır).
CREATE TABLE webhooks (
    id            uuid PRIMARY KEY,
    project_id    bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    url           text        NOT NULL CHECK (url ~ '^https?://' AND length(url) <= 2048),
    events        text[]      NOT NULL CHECK (cardinality(events) BETWEEN 1 AND 32),
    master_key_id smallint    NOT NULL,
    wrapped_dek   bytea       NOT NULL,
    secret        bytea       NOT NULL,
    -- Ardışık başarısız teslim; eşiği aşınca uç nokta askıya alınır (devre kesici).
    failures      integer     NOT NULL DEFAULT 0,
    disabled_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhooks_project ON webhooks (project_id);

-- Teslimler. `id` alıcıya `webhook-id` olarak gider; tekrar oynatmada değişmez (tekilleştirme).
-- `payload` imzalanan baytların kendisi. 14 günden eskiler süpürülür.
CREATE TABLE webhook_deliveries (
    id              text        PRIMARY KEY,
    webhook_id      uuid        NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    event           text        NOT NULL,
    payload         text        NOT NULL,
    status          text        NOT NULL DEFAULT 'pending'
                                CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_status     integer,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    delivered_at    timestamptz
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at) WHERE status = 'pending';
CREATE INDEX webhook_deliveries_webhook ON webhook_deliveries (webhook_id, created_at DESC);
CREATE INDEX webhook_deliveries_created ON webhook_deliveries (created_at);
