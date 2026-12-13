-- Çok düğümlü çalışma: düğüm kaydı, paylaşılan deneme sayaçları ve önbellek geçersizleştirme yayını.

-- `qala serve` süreçleri birkaç saniyede bir yazar; `qala nodes` listeler. Bir saattir sesi çıkmayan
-- kayıtlar silinir.
CREATE TABLE nodes (
    id          uuid PRIMARY KEY,
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 255),
    version     text NOT NULL CHECK (length(version) <= 64),
    started_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now()
);

-- Giriş ve ikinci adım deneme sayaçları, tüm düğümlerde ortak. Anahtar özettir (e-posta saklanmaz).
-- UNLOGGED: çökmede boşalır, bu kabul edilebilir (sayaçlar en çok 15 dk yaşar).
CREATE UNLOGGED TABLE rate_counters (
    key       bytea PRIMARY KEY CHECK (length(key) = 32),
    hits      integer NOT NULL CHECK (hits >= 0),
    reset_at  timestamptz NOT NULL
);

-- Önbellek geçersizleştirme: `qala_cluster` kanalına küçük JSON. CLI başka bir süreçte değişiklik
-- yapsa da tüm `qala serve` düğümleri hemen duyar. `last_used_at` gibi sık yazılan kolonlar tetiklemez. Yük ad / anahtar taşımaz, yalnızca türü ve projeyi.
CREATE FUNCTION qala_cluster_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    rec record := COALESCE(NEW, OLD);
    kind text := TG_ARGV[0];
    pid bigint;
BEGIN
    IF TG_TABLE_NAME = 'projects' THEN
        pid := rec.id;
    ELSE
        pid := rec.project_id;
    END IF;
    PERFORM pg_notify('qala_cluster', json_build_object('k', kind, 'p', pid)::text);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION qala_cluster_notify() FROM PUBLIC;

CREATE TRIGGER api_keys_cluster AFTER UPDATE OF revoked_at, expires_at OR DELETE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION qala_cluster_notify('keys');
CREATE TRIGGER signing_keys_cluster AFTER INSERT OR UPDATE OR DELETE ON signing_keys
    FOR EACH ROW EXECUTE FUNCTION qala_cluster_notify('signing');
CREATE TRIGGER projects_cluster AFTER UPDATE OF status, cors_origins OR DELETE ON projects
    FOR EACH ROW EXECUTE FUNCTION qala_cluster_notify('project');
