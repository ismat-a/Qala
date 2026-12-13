//! pgvector: projede `vector` eklentisini açar. Eklenti güvenilir (trusted) değildir; kurulumu
//! superuser ister. Yönetim rolü superuser değilse komut, çalıştırılacak SQL'i söyleyen bir hatayla
//! döner. Eklenti `public` şemasına kurulur: kullanıcı `db push` ile `vector(n)` kolonu ve `hnsw` /
//! `ivfflat` indeksi tanımlar, istek bağlamında tip ve işleçler nitelemesiz çözülür.

use qala_types::ProjectId;
use sqlx::Connection;

use crate::error::TenantError;
use crate::provision::{Provisioner, db_name};

/// Projede açılabilen eklentiler (yedek manifestinde ve kopyada taşınır).
pub const EXTENSIONS: &[&str] = &["vector"];

impl Provisioner {
    /// `vector` eklentisini kurar (zaten kuruluysa bir şey yapmaz).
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
                    "vector eklentisini kurmak superuser ister; bir kez şunu çalıştırın: \
                     psql -d {} -c 'CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public'",
                    db_name(id)
                )))
            }
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("0A000") => {
                Err(TenantError::Extension(
                    "sunucuda pgvector yüklü değil (ör. postgresql-19-pgvector paketi)".into(),
                ))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Projede kurulu, taşınabilir eklentiler.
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

    /// Kopya / geri yüklemede şemayı oynatmadan önce kaynağın eklentilerini hedefe kurar.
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
                        "bilinmeyen eklenti: {other}"
                    )));
                }
            }
        }
        Ok(())
    }
}
