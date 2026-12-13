-- Faz 0: outbox (pending_ops) ve geri dönüşüm kutusu (Y2).
--
-- Proje kaydı ile işi aynı transaction'da yazılır: CREATE DATABASE transaction içinde
-- çalışamadığı için işi `qala-jobs` işçisi yapar; çökme olursa iş kuyrukta kalır.

ALTER TABLE projects DROP CONSTRAINT projects_status_check;
ALTER TABLE projects ADD CONSTRAINT projects_status_check CHECK (
    status IN ('provisioning', 'warming', 'active', 'soft_deleted', 'deleting', 'deleted')
);
-- soft_deleted iken: bu andan sonra uzlaştırıcı projeyi silme akışına devreder.
ALTER TABLE projects ADD COLUMN delete_after timestamptz;
ALTER TABLE projects ADD CONSTRAINT projects_delete_after_check
    CHECK ((status = 'soft_deleted') = (delete_after IS NOT NULL));

CREATE TABLE pending_ops (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         text NOT NULL CHECK (kind IN ('provision', 'deprovision')),
    project_id   bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    attempts     integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 10 CHECK (max_attempts > 0),
    -- Bir sonraki deneme bu andan önce alınmaz (geri çekilme).
    run_after    timestamptz NOT NULL DEFAULT now(),
    -- Kiralama: işçi bu ana kadar sahibidir; süre dolarsa (işçi çöktü) iş başkasına geçer.
    locked_until timestamptz,
    -- Dead-letter: deneme hakkı bitti; `qala jobs retry` ile kuyruğa döner.
    dead         boolean NOT NULL DEFAULT false,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
-- Aynı proje için aynı türden tek canlı iş: kuyruğa iki kez eklemek iş çoğaltmaz.
CREATE UNIQUE INDEX pending_ops_one_live ON pending_ops (kind, project_id) WHERE NOT dead;
CREATE INDEX pending_ops_due ON pending_ops (run_after) WHERE NOT dead;
