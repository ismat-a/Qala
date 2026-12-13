-- Gizli (`sk`) anahtarın rolü `service`: RLS'yi atlar (BYPASSRLS) ve `public`'teki tablolarda tam
-- DML yetkisi alır; proje sahibinin her tablo için ayrıca GRANT yazması gerekmez.
-- Veri API'si yine yalnızca açık tabloları (RLS etkin, izin listesindeyse listede) gösterir.
-- Varsayılan yetki tabloyu açan rol için yazılır: kullanıcı SQL'i `{owner}` olarak çalışır.
SET LOCAL ROLE {owner};
GRANT USAGE ON SCHEMA public TO {service};
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {service};
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {service};
ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {service};
ALTER DEFAULT PRIVILEGES FOR ROLE {owner} IN SCHEMA public
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {service};
SET LOCAL ROLE {system};
