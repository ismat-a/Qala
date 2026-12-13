//! TOTP faktörleri, kurtarma kodları ve ikinci adım bekleyen girişler (`qala_meta`).
//!
//! Kodun doğruluğunu `qala-auth` denetler; burada yalnızca kalıcı durum ve yarış güvenliği
//! vardır: aynı adım ikinci kez kabul edilmez ([`MetaDb::accept_totp_step`]), kurtarma kodu ve
//! bekleyen giriş birer kez tüketilir.

use qala_types::ProjectId;
use qala_types::secret::TokenHash;
use uuid::Uuid;

use crate::envelope::SealedSecret;
use crate::error::DbError;
use crate::meta::MetaDb;

/// Kullanıcının TOTP faktörü.
#[derive(Debug, Clone)]
pub struct TotpFactor {
    pub secret: SealedSecret,
    pub confirmed: bool,
    pub last_step: i64,
}

/// İkinci adımı bekleyen giriş.
#[derive(Debug, Clone, Copy)]
pub struct MfaChallenge {
    pub user: Uuid,
    pub token_version: i32,
}

type FactorRow = (i16, Vec<u8>, Vec<u8>, bool, i64);

impl MetaDb {
    pub async fn totp_factor(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<Option<TotpFactor>, DbError> {
        let row: Option<FactorRow> = sqlx::query_as(
            "SELECT master_key_id, wrapped_dek, secret, confirmed_at IS NOT NULL, last_step
             FROM mfa_totp WHERE project_id = $1 AND user_id = $2",
        )
        .bind(project.get())
        .bind(user)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(
            |(master_key_id, wrapped_dek, ciphertext, confirmed, last_step)| TotpFactor {
                secret: SealedSecret {
                    master_key_id,
                    wrapped_dek,
                    ciphertext,
                },
                confirmed,
                last_step,
            },
        ))
    }

    /// Onaylanmamış faktörü yazar (yarım kalmış önceki kaydın yerine). Onaylı faktör varsa
    /// dokunmaz ve `false` döner.
    pub async fn put_pending_totp(
        &self,
        project: ProjectId,
        user: Uuid,
        secret: &SealedSecret,
    ) -> Result<bool, DbError> {
        let n = sqlx::query(
            "INSERT INTO mfa_totp (project_id, user_id, master_key_id, wrapped_dek, secret)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (project_id, user_id) DO UPDATE
                SET master_key_id = EXCLUDED.master_key_id,
                    wrapped_dek = EXCLUDED.wrapped_dek,
                    secret = EXCLUDED.secret,
                    last_step = 0,
                    created_at = now()
              WHERE mfa_totp.confirmed_at IS NULL",
        )
        .bind(project.get())
        .bind(user)
        .bind(secret.master_key_id)
        .bind(&secret.wrapped_dek)
        .bind(&secret.ciphertext)
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// Adımı kabul eder: yalnızca son kabul edilenden büyükse (aynı kod ya da daha eski kod
    /// tekrar geçmez). `pending`: faktörün beklenen durumu (onaysız mı).
    pub async fn accept_totp_step(
        &self,
        project: ProjectId,
        user: Uuid,
        step: i64,
        pending: bool,
    ) -> Result<bool, DbError> {
        let n = sqlx::query(
            "UPDATE mfa_totp SET last_step = $3
             WHERE project_id = $1 AND user_id = $2 AND last_step < $3
               AND (confirmed_at IS NULL) = $4",
        )
        .bind(project.get())
        .bind(user)
        .bind(step)
        .bind(pending)
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// Bekleyen faktörü onaylar ve kurtarma kodlarını (özetleri) yenileriyle değiştirir.
    /// Faktör yoksa ya da zaten onaylıysa `false`.
    pub async fn confirm_totp(
        &self,
        project: ProjectId,
        user: Uuid,
        recovery: &[TokenHash],
    ) -> Result<bool, DbError> {
        let mut tx = self.pool().begin().await?;
        let n = sqlx::query(
            "UPDATE mfa_totp SET confirmed_at = now()
             WHERE project_id = $1 AND user_id = $2 AND confirmed_at IS NULL",
        )
        .bind(project.get())
        .bind(user)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n != 1 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE project_id = $1 AND user_id = $2")
            .bind(project.get())
            .bind(user)
            .execute(&mut *tx)
            .await?;
        let hashes: Vec<&[u8]> = recovery.iter().map(|h| h.as_bytes().as_slice()).collect();
        sqlx::query(
            "INSERT INTO mfa_recovery_codes (project_id, user_id, code_hash)
             SELECT $1, $2, h FROM unnest($3::bytea[]) AS h",
        )
        .bind(project.get())
        .bind(user)
        .bind(&hashes)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Kullanılmamış kurtarma kodunu tüketir.
    pub async fn use_recovery_code(
        &self,
        project: ProjectId,
        user: Uuid,
        code: &TokenHash,
    ) -> Result<bool, DbError> {
        let n = sqlx::query(
            "UPDATE mfa_recovery_codes SET used_at = now()
             WHERE project_id = $1 AND user_id = $2 AND code_hash = $3 AND used_at IS NULL",
        )
        .bind(project.get())
        .bind(user)
        .bind(code.as_bytes().as_slice())
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    pub async fn recovery_codes_left(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM mfa_recovery_codes
             WHERE project_id = $1 AND user_id = $2 AND used_at IS NULL",
        )
        .bind(project.get())
        .bind(user)
        .fetch_one(self.pool())
        .await?)
    }

    /// Faktörü ve kurtarma kodlarını siler (kullanıcının kendisi ya da `qala auth mfa-reset`).
    pub async fn delete_totp(&self, project: ProjectId, user: Uuid) -> Result<bool, DbError> {
        let mut tx = self.pool().begin().await?;
        let n = sqlx::query("DELETE FROM mfa_totp WHERE project_id = $1 AND user_id = $2")
            .bind(project.get())
            .bind(user)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE project_id = $1 AND user_id = $2")
            .bind(project.get())
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM mfa_challenges WHERE project_id = $1 AND user_id = $2")
            .bind(project.get())
            .bind(user)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(n == 1)
    }

    pub async fn create_mfa_challenge(
        &self,
        project: ProjectId,
        user: Uuid,
        token_version: i32,
        token: &TokenHash,
        ttl_secs: i64,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO mfa_challenges (token_hash, project_id, user_id, token_version, expires_at)
             VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))",
        )
        .bind(token.as_bytes().as_slice())
        .bind(project.get())
        .bind(user)
        .bind(token_version)
        .bind(ttl_secs as f64)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Bekleyen girişi bir deneme düşerek okur. Süresi dolmuş, başka projenin ya da hakkı
    /// bitmiş giriş `None` döner.
    pub async fn attempt_mfa_challenge(
        &self,
        project: ProjectId,
        token: &TokenHash,
        max_attempts: i32,
    ) -> Result<Option<MfaChallenge>, DbError> {
        let row: Option<(Uuid, i32)> = sqlx::query_as(
            "UPDATE mfa_challenges SET attempts = attempts + 1
             WHERE token_hash = $1 AND project_id = $2 AND expires_at > now() AND attempts < $3
             RETURNING user_id, token_version",
        )
        .bind(token.as_bytes().as_slice())
        .bind(project.get())
        .bind(max_attempts)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|(user, token_version)| MfaChallenge {
            user,
            token_version,
        }))
    }

    /// Başarılı ikinci adımdan sonra girişi tüketir; başka istek önce tükettiyse `false`.
    pub async fn finish_mfa_challenge(&self, token: &TokenHash) -> Result<bool, DbError> {
        let n = sqlx::query("DELETE FROM mfa_challenges WHERE token_hash = $1")
            .bind(token.as_bytes().as_slice())
            .execute(self.pool())
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    pub async fn delete_expired_mfa_challenges(&self, limit: i64) -> Result<u64, DbError> {
        Ok(sqlx::query(
            "DELETE FROM mfa_challenges WHERE token_hash IN (
                 SELECT token_hash FROM mfa_challenges WHERE expires_at < now() LIMIT $1)",
        )
        .bind(limit)
        .execute(self.pool())
        .await?
        .rows_affected())
    }
}
