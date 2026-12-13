//! Database errors and their mapping to API errors.

use qala_types::{ApiError, ProjectId};

use crate::envelope::CryptoError;
use crate::meta::ProjectStatus;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// No permit could be taken from the global budget in time.
    #[error("connection budget exhausted")]
    Busy,
    /// The request context belongs to another project (e.g. project A's token in B's pool).
    #[error("project mismatch: context {ctx}, pool {pool}")]
    ProjectMismatch { ctx: ProjectId, pool: ProjectId },
    /// The project does not exist, is being deleted or has been deleted.
    #[error("project not found: {0}")]
    ProjectNotFound(ProjectId),
    /// The project is in the recycle bin (`soft_deleted`).
    #[error("project deleted (restorable): {0}")]
    ProjectGone(ProjectId),
    /// The project is not ready yet (`provisioning`, `warming`).
    #[error("project not ready: {project} ({status})")]
    ProjectNotReady {
        project: ProjectId,
        status: ProjectStatus,
    },
    /// A table that is not exposed by the Data API or does not exist (the two look the same).
    #[error("table not found")]
    TableNotFound,
    /// The client's query is invalid (unknown column, unsupported filter). The message goes to
    /// the client.
    #[error("invalid query: {0}")]
    InvalidQuery(std::borrow::Cow<'static, str>),
    /// Meta data is not in the expected shape (e.g. an active project has no secret).
    #[error("meta inconsistent: {0}")]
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
            // Details go to the log only: the client does not learn which project it matched.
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
        assert!(!crypto.public_message().contains("decrypted"));
    }
}
