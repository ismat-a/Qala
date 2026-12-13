-- Proje başına CORS izin listesi; NULL: sunucunun genel ayarı (QALA_CORS_ORIGINS) geçerli.
ALTER TABLE projects ADD COLUMN cors_origins text[];
