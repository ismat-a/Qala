//! Kişisel veri istekleri (`qala_meta`): dışa aktarma sınırı ve unutulan kullanıcının
//! meta veritabanındaki izlerinin silinmesi.

use qala_types::ProjectId;
use uuid::Uuid;

use crate::error::DbError;
use crate::meta::MetaDb;

/// Kullanıcı başına dışa aktarma aralığı (saniye).
pub const EXPORT_INTERVAL_SECS: i64 = 24 * 60 * 60;

impl MetaDb {
    /// Dışa aktarma hakkını düşer: son 24 saatte yapılmışsa bir sonrakine kalan saniye.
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

    /// Hakkı geri verir (dışa aktarma altyapı hatasıyla bittiyse).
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

    /// Unutulan kullanıcının oturumları, ikinci adım faktörü ve kodları silinir; geriye yalnızca
    /// kimliği ve zamanıyla bir `forget` kaydı kalır.
    pub async fn forget_user(&self, project: ProjectId, user: Uuid) -> Result<(), DbError> {
        let mut tx = self.pool().begin().await?;
        for sql in [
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

    /// Unutulmuş mu (kayıt kanıtı).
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
