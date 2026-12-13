//! Logical project backup (`qala backup`): the schema (user SQL history), users, Storage records
//! and files, forms and `public` tables are written to a directory from a single snapshot.
//! Restore always goes into a new project (`--as-project`): roles, keys and signing keys are
//! regenerated in the new project; old sessions and API keys do not carry over.
//!
//! Directory layout:
//!
//! ```text
//! manifest.json        format, version, source project, snapshot time, schema, tables
//! data/0001.bin ...    one `COPY ... (FORMAT binary)` stream per table
//! files/<object-id>    Storage files (if a storage directory was given)
//! ```
//!
//! In a verified backup (`verify`) each table's digest (md5 of the rows' text form) is written to
//! the manifest; restore computes the same digest in the new project, and if it does not match
//! no rows are kept.

use std::path::Path;
use std::time::Instant;

use futures_util::TryStreamExt;
use qala_storage::Blobs;
use qala_types::{AdminRoles, ProjectId, ProjectRoles};
use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::branch::{
    advance_sequences, begin_public_load, clear_logs, columns, end_public_load, ident,
    public_tables_in_order,
};
use crate::error::TenantError;
use crate::provision::Provisioner;

pub const FORMAT: &str = "qala-backup";
pub const VERSION: u32 = 1;

/// The role that reads / writes the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum As {
    System,
    Service,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableEntry {
    /// Quoted full name (`public."notes"`).
    pub table: String,
    /// Quoted column list.
    pub columns: Vec<String>,
    pub role: As,
    pub file: String,
    pub rows: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub version: u32,
    pub project: i64,
    /// Snapshot time (server clock, ISO 8601).
    pub snapshot_at: String,
    pub schema: Vec<String>,
    /// Extensions to install before the schema (`vector`). Absent in older backups.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Versioned migration records (`qala db migrate`). Absent in older backups.
    #[serde(default)]
    pub migrations: Vec<crate::AppliedMigration>,
    pub tables: Vec<TableEntry>,
    /// Recorded Storage objects, and those whose file could be backed up.
    pub objects: u64,
    pub files: u64,
}

/// Backup / restore summary.
#[derive(Debug, Clone)]
pub struct Report {
    pub manifest: Manifest,
    pub bytes: u64,
    pub elapsed: std::time::Duration,
    /// Storage files copied.
    pub files: u64,
    /// On backup: objects whose file was not found in storage.
    pub missing_files: Vec<Uuid>,
}

/// System tables: (name, columns, role). Skipped if missing because the project has not been
/// migrated yet.
const SYSTEM_TABLES: &[(&str, &[&str], As)] = &[
    (
        "auth.users",
        &[
            "id",
            "email",
            "password_hash",
            "token_version",
            "created_at",
        ],
        As::System,
    ),
    (
        "storage.buckets",
        &["id", "public", "max_bytes", "created_at"],
        As::System,
    ),
    (
        "storage.objects",
        &[
            "id",
            "bucket",
            "name",
            "owner",
            "size",
            "content_type",
            "sha256",
            "created_at",
        ],
        As::Service,
    ),
    (
        "qala.forms",
        &[
            "name",
            "fields",
            "honeypot",
            "pow_max",
            "enabled",
            "created_at",
        ],
        As::System,
    ),
    (
        "qala.form_submissions",
        &[
            "id",
            "form",
            "data",
            "spam",
            "reasons",
            "digest",
            "created_at",
        ],
        As::System,
    ),
];

fn io(e: std::io::Error) -> TenantError {
    TenantError::Sqlx(sqlx::Error::Io(e))
}

fn bad(m: impl Into<String>) -> TenantError {
    TenantError::Backup(m.into())
}

async fn set_role(c: &mut PgConnection, role: &str) -> Result<(), TenantError> {
    sqlx::raw_sql(AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .execute(&mut *c)
        .await?;
    Ok(())
}

async fn digest(c: &mut PgConnection, table: &str, cols: &[String]) -> Result<String, TenantError> {
    Ok(sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT md5(coalesce(string_agg(t::text, E'\\n' ORDER BY t::text), ''))
         FROM (SELECT {} FROM {table}) t",
        cols.join(", ")
    )))
    .fetch_one(&mut *c)
    .await?)
}

impl Provisioner {
    /// Membership for the admin role so it can switch to `service` (`SET` privilege, no inherit).
    pub(crate) async fn grant_service(&self, ids: &[ProjectId]) -> Result<(), TenantError> {
        let mut admin = PgConnection::connect_with(&self.admin).await?;
        let roles: Vec<String> = ids
            .iter()
            .map(|id| ProjectRoles::for_project(*id).service().to_string())
            .collect();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "GRANT {} TO CURRENT_USER WITH INHERIT FALSE, SET TRUE",
            roles.join(", ")
        )))
        .execute(&mut admin)
        .await?;
        admin.close().await?;
        Ok(())
    }

    /// Backs up the project to `dir` (an empty or missing directory). `storage`: where the
    /// project's Storage files are (disk or S3); if not given, only object records are taken.
    pub async fn backup(
        &self,
        src: ProjectId,
        dir: &Path,
        storage: Option<&Blobs>,
        verify: bool,
    ) -> Result<Report, TenantError> {
        let started = Instant::now();
        self.require_active(src).await?;
        if dir.exists() && std::fs::read_dir(dir).map_err(io)?.next().is_some() {
            return Err(bad(format!("{} is not empty", dir.display())));
        }
        tokio::fs::create_dir_all(dir.join("data"))
            .await
            .map_err(io)?;
        let schema = self.user_sql_history(src).await?;
        let migrations = self.applied_migrations(src).await?;
        let extensions = self.extensions(src).await?;
        self.grant_service(&[src]).await?;
        let (sp, sa) = (ProjectRoles::for_project(src), AdminRoles::for_project(src));
        let mut s = self.project_conn(src).await?;
        sqlx::raw_sql("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut s)
            .await?;
        let snapshot_at: String = sqlx::query_scalar(
            "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
        )
        .fetch_one(&mut s)
        .await?;

        let mut units: Vec<(String, Vec<String>, As)> = Vec::new();
        for (t, cols, role) in SYSTEM_TABLES {
            let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
                .bind(t)
                .fetch_one(&mut s)
                .await?;
            if exists {
                units.push((
                    (*t).to_owned(),
                    cols.iter().map(|c| ident(c)).collect(),
                    *role,
                ));
            }
        }
        set_role(&mut s, sp.service().as_str()).await?;
        for table in public_tables_in_order(&mut s).await? {
            let cols = columns(&mut s, &table)
                .await?
                .into_iter()
                .map(|c| ident(&c.name))
                .collect();
            units.push((format!("public.{}", ident(&table)), cols, As::Service));
        }

        let mut tables = Vec::new();
        let mut bytes = 0u64;
        for (i, (table, cols, role)) in units.into_iter().enumerate() {
            let r = match role {
                As::System => sa.system().to_string(),
                As::Service => sp.service().to_string(),
            };
            set_role(&mut s, &r).await?;
            let file = format!("data/{:04}.bin", i + 1);
            let mut out = tokio::fs::File::create(dir.join(&file)).await.map_err(io)?;
            let mut rows = 0u64;
            {
                let mut stream = s
                    .copy_out_raw(&format!(
                        "COPY (SELECT {} FROM {table}) TO STDOUT (FORMAT binary)",
                        cols.join(", ")
                    ))
                    .await?;
                while let Some(chunk) = stream.try_next().await? {
                    bytes += chunk.len() as u64;
                    out.write_all(&chunk).await.map_err(io)?;
                }
            }
            out.sync_all().await.map_err(io)?;
            let n: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(&mut s)
                .await?;
            rows += u64::try_from(n).unwrap_or(0);
            let md5 = if verify {
                Some(digest(&mut s, &table, &cols).await?)
            } else {
                None
            };
            tables.push(TableEntry {
                table,
                columns: cols,
                role,
                file,
                rows,
                md5,
            });
        }

        // Storage files: records come from the snapshot, files from storage.
        let mut objects: Vec<Uuid> = Vec::new();
        if tables.iter().any(|t| t.table == "storage.objects") {
            set_role(&mut s, sp.service().as_str()).await?;
            objects = sqlx::query_scalar("SELECT id FROM storage.objects ORDER BY id")
                .fetch_all(&mut s)
                .await?;
        }
        sqlx::raw_sql("ROLLBACK").execute(&mut s).await?;
        s.close().await?;

        let mut missing = Vec::new();
        let mut files = 0u64;
        if let Some(blobs) = storage {
            tokio::fs::create_dir_all(dir.join("files"))
                .await
                .map_err(io)?;
            for id in &objects {
                let dest = dir.join("files").join(id.to_string());
                match blobs
                    .download_to(&qala_storage::object_key(src.get(), id), &dest)
                    .await?
                {
                    Some(n) => {
                        bytes += n;
                        files += 1;
                    }
                    None => {
                        let _ = tokio::fs::remove_file(&dest).await;
                        missing.push(*id);
                    }
                }
            }
        }

        let manifest = Manifest {
            format: FORMAT.into(),
            version: VERSION,
            project: src.get(),
            snapshot_at,
            schema,
            extensions,
            migrations,
            tables,
            objects: objects.len() as u64,
            files,
        };
        let json = serde_json::to_vec_pretty(&manifest).map_err(|e| bad(e.to_string()))?;
        // The manifest is written last: a directory with a manifest is a complete backup.
        let tmp = dir.join("manifest.json.tmp");
        tokio::fs::write(&tmp, json).await.map_err(io)?;
        tokio::fs::rename(&tmp, dir.join("manifest.json"))
            .await
            .map_err(io)?;
        Ok(Report {
            manifest,
            bytes,
            elapsed: started.elapsed(),
            files,
            missing_files: missing,
        })
    }

    /// Loads the backup into the empty, freshly created project `dst`. Data goes in a single
    /// transaction: on a digest mismatch or an error no rows are kept (the schema stays; delete
    /// the project and try again).
    pub async fn restore(
        &self,
        dir: &Path,
        dst: ProjectId,
        storage: Option<&Blobs>,
    ) -> Result<Report, TenantError> {
        let started = Instant::now();
        let manifest = read_manifest(dir).await?;
        self.require_active(dst).await?;
        if !self.user_sql_history(dst).await?.is_empty() {
            return Err(TenantError::BranchTargetNotEmpty(dst));
        }
        self.install_extensions(dst, &manifest.extensions).await?;
        let src = ProjectId::new(manifest.project).ok_or_else(|| bad("manifest: project id"))?;
        for sql in &manifest.schema {
            self.run_user_sql(dst, &crate::branch::retarget_roles(sql, src, dst))
                .await?;
        }
        self.copy_migration_records(dst, &manifest.migrations)
            .await?;
        self.grant_service(&[dst]).await?;
        let (dp, da) = (ProjectRoles::for_project(dst), AdminRoles::for_project(dst));
        let mut d = self.project_conn(dst).await?;
        sqlx::raw_sql("BEGIN").execute(&mut d).await?;
        let r = load(&mut d, dir, &manifest, &dp, &da).await;
        let r = match r {
            Ok(bytes) => {
                sqlx::raw_sql("COMMIT").execute(&mut d).await?;
                Ok(bytes)
            }
            Err(e) => {
                sqlx::raw_sql("ROLLBACK").execute(&mut d).await?;
                Err(e)
            }
        };
        d.close().await?;
        let mut bytes = r?;

        let mut files = 0u64;
        if let Some(blobs) = storage {
            let dir_files = dir.join("files");
            if dir_files.is_dir() {
                let mut rd = tokio::fs::read_dir(&dir_files).await.map_err(io)?;
                while let Some(e) = rd.next_entry().await.map_err(io)? {
                    let Some(id) = e.file_name().to_str().and_then(|n| n.parse::<Uuid>().ok())
                    else {
                        continue;
                    };
                    bytes += blobs
                        .put_file_copy(&qala_storage::object_key(dst.get(), id), &e.path())
                        .await?;
                    files += 1;
                }
            }
        }
        Ok(Report {
            manifest,
            bytes,
            elapsed: started.elapsed(),
            files,
            missing_files: Vec::new(),
        })
    }
}

pub async fn read_manifest(dir: &Path) -> Result<Manifest, TenantError> {
    let raw = tokio::fs::read(dir.join("manifest.json"))
        .await
        .map_err(|e| {
            bad(format!(
                "{}: could not read manifest.json: {e}",
                dir.display()
            ))
        })?;
    let m: Manifest = serde_json::from_slice(&raw).map_err(|e| bad(format!("manifest: {e}")))?;
    if m.format != FORMAT || m.version != VERSION {
        return Err(bad(format!(
            "unsupported backup format: {} v{}",
            m.format, m.version
        )));
    }
    for t in &m.tables {
        // File names come from the manifest: only `data/NNNN.bin`.
        let ok = t.file.len() == 13
            && t.file.starts_with("data/")
            && t.file.ends_with(".bin")
            && t.file[5..9].bytes().all(|b| b.is_ascii_digit());
        if !ok {
            return Err(bad(format!("invalid file name in manifest: {}", t.file)));
        }
    }
    Ok(m)
}

async fn load(
    d: &mut PgConnection,
    dir: &Path,
    m: &Manifest,
    dp: &ProjectRoles,
    da: &AdminRoles,
) -> Result<u64, TenantError> {
    let mut bytes = 0u64;
    let triggers = begin_public_load(d, da).await?;
    for t in &m.tables {
        let role = match t.role {
            As::System => da.system().to_string(),
            As::Service => dp.service().to_string(),
        };
        set_role(d, &role).await?;
        // Table and column names come from the manifest; they must resolve to a table and
        // columns that really exist on the target (so they never run as arbitrary SQL).
        let exists: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
            .bind(&t.table)
            .fetch_one(&mut *d)
            .await?;
        let Some(table) = exists else {
            return Err(bad(format!("table missing on target: {}", t.table)));
        };
        let known: Vec<String> = sqlx::query_scalar::<_, String>(
            "SELECT attname::text FROM pg_attribute
             WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped",
        )
        .bind(&table)
        .fetch_all(&mut *d)
        .await?
        .iter()
        .map(|a| ident(a))
        .collect();
        if let Some(c) = t.columns.iter().find(|c| !known.contains(c)) {
            return Err(bad(format!("{}: column missing on target: {c}", t.table)));
        }
        let mut input = d
            .copy_in_raw(&format!(
                "COPY {table} ({}) FROM STDIN (FORMAT binary)",
                t.columns.join(", ")
            ))
            .await?;
        let mut f = tokio::fs::File::open(dir.join(&t.file)).await.map_err(io)?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = f.read(&mut buf).await.map_err(io)?;
            if n == 0 {
                break;
            }
            bytes += n as u64;
            if let Err(e) = input.send(buf[..n].to_vec()).await {
                return Err(bad(format!("{}: could not read data: {e}", t.table)));
            }
        }
        let rows = input
            .finish()
            .await
            .map_err(|e| bad(format!("{}: could not read data: {e}", t.table)))?;
        if rows != t.rows {
            return Err(bad(format!(
                "{}: expected {} rows, loaded {rows}",
                t.table, t.rows
            )));
        }
        if let Some(want) = &t.md5 {
            let got = digest(d, &table, &t.columns).await?;
            if &got != want {
                return Err(bad(format!("{}: digest mismatch", t.table)));
            }
        }
        if t.table.starts_with("public.") {
            advance_sequences(d, &table).await?;
        }
    }
    end_public_load(d, da, &triggers).await?;
    clear_logs(d, da).await?;
    Ok(bytes)
}
