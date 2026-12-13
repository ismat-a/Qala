//! WASM plugin records (`qala_meta.plugins`). The manifest and module are stored here; compiling
//! and running them lives in `qala-plugins`. Module bytes are read only when they are not in the
//! server's cache.

use qala_types::ProjectId;
use serde_json::Value;

use crate::error::DbError;
use crate::meta::MetaDb;

/// Maximum plugins per project.
pub const MAX_PLUGINS: i64 = 32;

/// A plugin to install.
#[derive(Debug, Clone)]
pub struct NewPlugin<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub events: &'a [String],
    pub version: &'a str,
    pub manifest: &'a Value,
    pub wasm: &'a [u8],
    pub sha256: &'a [u8; 32],
}

/// What is needed to run it (without the module bytes).
#[derive(Debug, Clone)]
pub struct PluginRef {
    pub name: String,
    pub manifest: Value,
    pub sha256: Vec<u8>,
}

/// List view.
#[derive(Debug, Clone)]
pub struct PluginView {
    pub name: String,
    pub kind: String,
    pub version: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub size: i32,
    pub sha256: Vec<u8>,
    pub updated_at: String,
}

/// (name, kind, version, events, enabled, size, digest, updated at).
type ViewRow = (
    String,
    String,
    String,
    Vec<String>,
    bool,
    i32,
    Vec<u8>,
    String,
);

impl MetaDb {
    /// Adds a plugin or replaces the one with the same name. `InvalidQuery` past the limit.
    pub async fn put_plugin(&self, project: ProjectId, p: &NewPlugin<'_>) -> Result<(), DbError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('qala.plugins', $1))")
            .bind(project.get())
            .execute(&mut *tx)
            .await?;
        let (count, exists): (i64, bool) = sqlx::query_as(
            "SELECT count(*), coalesce(bool_or(name = $2), false) FROM plugins WHERE project_id = $1",
        )
        .bind(project.get())
        .bind(p.name)
        .fetch_one(&mut *tx)
        .await?;
        if !exists && count >= MAX_PLUGINS {
            return Err(DbError::InvalidQuery(
                "at most 32 plugins per project".into(),
            ));
        }
        sqlx::query(
            "INSERT INTO plugins (project_id, name, kind, events, version, manifest, wasm, sha256)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (project_id, name) DO UPDATE SET
               kind = EXCLUDED.kind, events = EXCLUDED.events, version = EXCLUDED.version,
               manifest = EXCLUDED.manifest, wasm = EXCLUDED.wasm, sha256 = EXCLUDED.sha256,
               updated_at = now()",
        )
        .bind(project.get())
        .bind(p.name)
        .bind(p.kind)
        .bind(p.events)
        .bind(p.version)
        .bind(p.manifest)
        .bind(p.wasm)
        .bind(&p.sha256[..])
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_plugins(&self, project: ProjectId) -> Result<Vec<PluginView>, DbError> {
        let rows: Vec<ViewRow> = sqlx::query_as(
            "SELECT name, kind, version, events, enabled, length(wasm), sha256,
                        to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                 FROM plugins WHERE project_id = $1 ORDER BY name",
        )
        .bind(project.get())
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| PluginView {
                name: r.0,
                kind: r.1,
                version: r.2,
                events: r.3,
                enabled: r.4,
                size: r.5,
                sha256: r.6,
                updated_at: r.7,
            })
            .collect())
    }

    /// Deletes it; `false` if missing.
    pub async fn delete_plugin(&self, project: ProjectId, name: &str) -> Result<bool, DbError> {
        let r = sqlx::query("DELETE FROM plugins WHERE project_id = $1 AND name = $2")
            .bind(project.get())
            .bind(name)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() > 0)
    }

    /// Enables / disables it; `false` if missing.
    pub async fn set_plugin_enabled(
        &self,
        project: ProjectId,
        name: &str,
        enabled: bool,
    ) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE plugins SET enabled = $3, updated_at = now() WHERE project_id = $1 AND name = $2",
        )
        .bind(project.get())
        .bind(name)
        .bind(enabled)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    /// An enabled endpoint plugin.
    pub async fn endpoint_plugin(
        &self,
        project: ProjectId,
        name: &str,
    ) -> Result<Option<PluginRef>, DbError> {
        let row: Option<(String, Value, Vec<u8>)> = sqlx::query_as(
            "SELECT name, manifest, sha256 FROM plugins
             WHERE project_id = $1 AND name = $2 AND kind = 'endpoint' AND enabled",
        )
        .bind(project.get())
        .bind(name)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|(name, manifest, sha256)| PluginRef {
            name,
            manifest,
            sha256,
        }))
    }

    /// Enabled hooks bound to an event, in name order.
    pub async fn hook_plugins(
        &self,
        project: ProjectId,
        event: &str,
    ) -> Result<Vec<PluginRef>, DbError> {
        let rows: Vec<(String, Value, Vec<u8>)> = sqlx::query_as(
            "SELECT name, manifest, sha256 FROM plugins
             WHERE project_id = $1 AND enabled AND events @> ARRAY[$2]::text[] ORDER BY name",
        )
        .bind(project.get())
        .bind(event)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, manifest, sha256)| PluginRef {
                name,
                manifest,
                sha256,
            })
            .collect())
    }

    /// Module bytes (when not in the cache).
    pub async fn plugin_wasm(
        &self,
        project: ProjectId,
        name: &str,
    ) -> Result<Option<Vec<u8>>, DbError> {
        Ok(
            sqlx::query_scalar("SELECT wasm FROM plugins WHERE project_id = $1 AND name = $2")
                .bind(project.get())
                .bind(name)
                .fetch_optional(self.pool())
                .await?,
        )
    }
}
