-- WASM eklentileri (`qala plugin add`). Modül ve manifest burada; derlenmiş hâl yalnızca sunucu belleğinde.
-- `events` hook olaylarıdır (`before_insert:<tablo>`); endpoint eklentisinde boştur.
CREATE TABLE plugins (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name        text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_-]{0,62}$'),
    kind        text NOT NULL CHECK (kind IN ('hook', 'endpoint')),
    events      text[] NOT NULL DEFAULT '{}',
    version     text NOT NULL,
    manifest    jsonb NOT NULL,
    wasm        bytea NOT NULL CHECK (length(wasm) <= 8388608),
    sha256      bytea NOT NULL CHECK (length(sha256) = 32),
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, name),
    CHECK ((kind = 'endpoint') = (cardinality(events) = 0))
);
CREATE INDEX plugins_events ON plugins USING gin (events) WHERE enabled;
