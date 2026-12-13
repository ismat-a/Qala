use qala_db::{CryptoError, DbError, ProjectStatus};
use qala_types::ProjectId;

#[derive(Debug, thiserror::Error)]
pub enum TenantError {
    #[error("project not found in meta: {0}")]
    NotFound(ProjectId),
    #[error("project {project} is not in a valid state for this operation: {status}")]
    WrongState {
        project: ProjectId,
        status: ProjectStatus,
    },
    #[error("migration exceeded the time limit; session terminated, changes rolled back")]
    MigrationTimeout,
    #[error("target project {0} is not empty (it has schema history); copy into a new project")]
    BranchTargetNotEmpty(ProjectId),
    #[error("user migration: {0}")]
    UserMigration(String),
    #[error("{file}: {source}")]
    UserMigrationFailed {
        file: String,
        #[source]
        source: Box<TenantError>,
    },
    #[error("backup: {0}")]
    Backup(String),
    #[error("extension: {0}")]
    Extension(String),
    #[error("failed to generate random bytes")]
    Rng,
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Storage(#[from] qala_storage::Error),
    #[error(transparent)]
    Archive(#[from] qala_archive::Error),
}
