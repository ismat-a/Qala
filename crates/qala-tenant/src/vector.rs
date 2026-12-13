//! pgvector: enables the `vector` extension in a project. The extension is not trusted;
//! installing it requires a superuser. If the admin role is not a superuser, the command returns
//! an error that names the SQL to run. The extension is installed into the `public` schema: the
//! user defines `vector(n)` columns and `hnsw` / `ivfflat` indexes with `db push`, and the type
//! and operators resolve unqualified in the request context.

use qala_types::ProjectId;
use sqlx::Connection;

use crate::error::TenantError;
use crate::provision::{Provisioner, db_name};

/// Extensions that can be enabled in a project (carried in the backup manifest and in copies).
pub const EXTENSIONS: &[&str] = &["vector"];

impl Provisioner {
    /// Installs the `vector` extension (does nothing if it is already installed).
    pub async fn enable_vector(&self, id: ProjectId) -> Result<(), TenantError> {
        self.require_active(id).await?;
        let mut c = self.project_conn(id).await?;
        let r = sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public")
            .execute(&mut c)
            .await;
        c.close().await?;
        match r {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => {
                Err(TenantError::Extension(format!(
                    "installing the vector extension requires a superuser; run this once: \
                     psql -d {} -c 'CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public'",
                    db_name(id)
                )))
            }
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("0A000") => {
                Err(TenantError::Extension(
                    "pgvector is not installed on the server (e.g. postgresql-19-pgvector)".into(),
                ))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Portable extensions installed in the project.
    pub async fn extensions(&self, id: ProjectId) -> Result<Vec<String>, TenantError> {
        let mut c = self.project_conn(id).await?;
        let list: Vec<String> = sqlx::query_scalar(
            "SELECT extname::text FROM pg_extension WHERE extname = ANY($1) ORDER BY 1",
        )
        .bind(EXTENSIONS)
        .fetch_all(&mut c)
        .await?;
        c.close().await?;
        Ok(list)
    }

    /// On copy / restore, installs the source's extensions on the target before replaying the
    /// schema.
    pub(crate) async fn install_extensions(
        &self,
        dst: ProjectId,
        list: &[String],
    ) -> Result<(), TenantError> {
        for e in list {
            match e.as_str() {
                "vector" => self.enable_vector(dst).await?,
                other => {
                    return Err(TenantError::Extension(format!(
                        "unknown extension: {other}"
                    )));
                }
            }
        }
        Ok(())
    }
}
