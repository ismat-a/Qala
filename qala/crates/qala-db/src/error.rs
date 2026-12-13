//! Veritabanı hataları ve API hatasına çeviri.

use qala_types::{ApiError, ProjectId};

use crate::envelope::CryptoError;
use crate::meta::ProjectStatus;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// Global bütçeden izin süresinde alınamadı.
    #[error("bağlantı bütçesi dolu")]
    Busy,
    /// İstek bağlamı başka projeye ait (ör. A projesinin token'ı B'nin havuzunda).
    #[error("proje uyuşmazlığı: bağlam {ctx}, havuz {pool}")]
    ProjectMismatch { ctx: ProjectId, pool: ProjectId },
    /// Proje yok, siliniyor veya silinmiş.
    #[error("proje bulunamadı: {0}")]
    ProjectNotFound(ProjectId),
    /// Proje geri dönüşüm kutusunda (`soft_deleted`).
    #[error("proje silinmiş (geri alınabilir): {0}")]
    ProjectGone(ProjectId),
    /// Proje henüz hazır değil (`provisioning`, `warming`).
    #[error("proje hazır değil: {project} ({status})")]
    ProjectNotReady {
        project: ProjectId,
        status: ProjectStatus,
    },
    /// Veri API'sinde açık olmayan veya olmayan tablo (ikisi ayırt edilmez).
    #[error("tablo bulunamadı")]
    TableNotFound,
    /// İstemcinin sorgusu geçersiz (bilinmeyen kolon, desteklenmeyen filtre). Mesaj istemciye gider.
    #[error("geçersiz sorgu: {0}")]
    InvalidQuery(std::borrow::Cow<'static, str>),
    /// Meta verisi beklenen biçimde değil (ör. aktif projenin sırrı yok).
    #[error("meta tutarsız: {0}")]
    Inconsistent(&'static str),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Busy | DbError::ProjectNotReady { .. } => ApiError::Unavailable {
                retry_after_secs: 1,
            },
            // Ayrıntı yalnızca log'a: istemci hangi projeyle eşleştiğini öğrenmez.
            DbError::ProjectMismatch { .. } => ApiError::Unauthorized,
            DbError::ProjectNotFound(_) | DbError::TableNotFound => ApiError::NotFound,
            DbError::ProjectGone(_) => ApiError::Gone,
            DbError::InvalidQuery(msg) => ApiError::InvalidInput(msg),
            DbError::Sqlx(sqlx::Error::PoolTimedOut) => ApiError::Unavailable {
                retry_after_secs: 1,
            },
            DbError::Sqlx(sqlx::Error::Database(db)) => match db.code() {
                Some(code) => match ApiError::from_sqlstate(&code) {
                    ApiError::Internal(_) => ApiError::internal(db),
                    mapped => mapped,
                },
                None => ApiError::internal(db),
            },
            other @ (DbError::Inconsistent(_)
            | DbError::Crypto(_)
            | DbError::Migrate(_)
            | DbError::Sqlx(_)) => ApiError::internal(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_errors_map_without_detail() {
        let p = ProjectId::new(7).unwrap();
        assert_eq!(ApiError::from(DbError::ProjectNotFound(p)).status(), 404);
        let not_ready = DbError::ProjectNotReady {
            project: p,
            status: ProjectStatus::Warming,
        };
        assert_eq!(ApiError::from(not_ready).retry_after_secs(), Some(1));
        let crypto = ApiError::from(DbError::Crypto(CryptoError::Open));
        assert_eq!(crypto.status(), 500);
        assert_eq!(ApiError::from(DbError::ProjectGone(p)).status(), 410);
        assert!(!crypto.public_message().contains("çözülemedi"));
    }
}
