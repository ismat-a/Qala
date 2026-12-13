-- MCP yazma araçları proje başına açıkça açılır (varsayılan kapalı): `qala project mcp-writes`.
ALTER TABLE projects ADD COLUMN IF NOT EXISTS mcp_writes boolean NOT NULL DEFAULT false;
