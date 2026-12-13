use qala_db::{CryptoError, DbError, ProjectStatus};
use qala_types::ProjectId;

#[derive(Debug, thiserror::Error)]
pub enum TenantError {
    #[error("proje meta'da yok: {0}")]
    NotFound(ProjectId),
    #[error("proje {project} bu işlem için uygun durumda değil: {status}")]
    WrongState {
        project: ProjectId,
        status: ProjectStatus,
    },
    #[error("migration süre sınırını aştı; oturumu sonlandırıldı, değişiklikler geri alındı")]
    MigrationTimeout,
    #[error("hedef proje {0} boş değil (şema geçmişi var); kopya yeni bir projeye yapılır")]
    BranchTargetNotEmpty(ProjectId),
    #[error("yedek: {0}")]
    Backup(String),
    #[error("eklenti: {0}")]
    Extension(String),
    #[error("rastgele sayı üretilemedi")]
    Rng,
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}
