-- Veri API'si izin listesi (`qala.exposed_tables`).
-- Liste boşken kural değişmez: `public`'teki ENABLE + FORCE RLS tabloları açıktır. Listeye en az
-- bir tablo yazılınca yalnızca listedekiler (yine RLS şartıyla) açılır. Proje sahibi listeyi
-- `qala db push` ile yönetir: INSERT INTO qala.exposed_tables (table_name) VALUES ('notes');
CREATE TABLE IF NOT EXISTS qala.exposed_tables (
    table_name name PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);
GRANT USAGE ON SCHEMA qala TO {readers};
GRANT SELECT ON qala.exposed_tables TO {readers};
GRANT INSERT, DELETE ON qala.exposed_tables TO {owner};
