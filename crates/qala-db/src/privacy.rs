//! Personal data requests (`qala_meta`): the export rate limit and erasing a forgotten user's
//! traces from the meta database.

use qala_types::ProjectId;
use uuid::Uuid;

use crate::error::DbError;
use crate::meta::MetaDb;

/// Export interval per user (seconds).
pub const EXPORT_INTERVAL_SECS: i64 = 24 * 60 * 60;

impl MetaDb {
    /// Consumes the export slot; if one was used in the last 24 hours, the seconds until the next.
    pub async fn take_export_slot(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<Option<u64>, DbError> {
        let taken: Option<bool> = sqlx::query_scalar(
            "INSERT INTO privacy_requests (project_id, user_id, kind) VALUES ($1, $2, 'export')
             ON CONFLICT (project_id, user_id, kind) DO UPDATE SET at = now()
               WHERE privacy_requests.at <= now() - make_interval(secs => $3)
             RETURNING true",
        )
        .bind(project.get())
        .bind(user)
        .bind(EXPORT_INTERVAL_SECS as f64)
        .fetch_optional(self.pool())
        .await?;
        if taken.is_some() {
            return Ok(None);
        }
        let wait: f64 = sqlx::query_scalar(
            "SELECT greatest(1, EXTRACT(EPOCH FROM at + make_interval(secs => $3) - now()))::float8
             FROM privacy_requests WHERE project_id = $1 AND user_id = $2 AND kind = 'export'",
        )
        .bind(project.get())
        .bind(user)
        .bind(EXPORT_INTERVAL_SECS as f64)
        .fetch_one(self.pool())
        .await?;
        Ok(Some(wait.ceil() as u64))
    }

    /// Gives the slot back (if the export ended with an infrastructure error).
    pub async fn refund_export_slot(&self, project: ProjectId, user: Uuid) -> Result<(), DbError> {
        sqlx::query(
            "DELETE FROM privacy_requests
             WHERE project_id = $1 AND user_id = $2 AND kind = 'export'",
        )
        .bind(project.get())
        .bind(user)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Deletes the forgotten user's sessions, second factors and codes; only a `forget` record
    /// with the user id and time remains.
    pub async fn forget_user(&self, project: ProjectId, user: Uuid) -> Result<(), DbError> {
        let mut tx = self.pool().begin().await?;
        for sql in [
            "DELETE FROM email_actions WHERE project_id = $1 AND user_id = $2",
            "DELETE FROM refresh_tokens WHERE project_id = $1 AND user_id = $2",
            "DELETE FROM mfa_challenges WHERE project_id = $1 AND user_id = $2",
            "DELETE FROM mfa_recovery_codes WHERE project_id = $1 AND user_id = $2",
            "DELETE FROM mfa_totp WHERE project_id = $1 AND user_id = $2",
            "DELETE FROM passkeys WHERE project_id = $1 AND user_id = $2",
            "DELETE FROM webauthn_challenges WHERE project_id = $1 AND user_id = $2",
            "DELETE FROM privacy_requests WHERE project_id = $1 AND user_id = $2",
            "INSERT INTO privacy_requests (project_id, user_id, kind) VALUES ($1, $2, 'forget')",
        ] {
            sqlx::query(sql)
                .bind(project.get())
                .bind(user)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Whether the user was forgotten (proof from the record).
    pub async fn was_forgotten(&self, project: ProjectId, user: Uuid) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM privacy_requests
                            WHERE project_id = $1 AND user_id = $2 AND kind = 'forget')",
        )
        .bind(project.get())
        .bind(user)
        .fetch_one(self.pool())
        .await?)
    }
}
