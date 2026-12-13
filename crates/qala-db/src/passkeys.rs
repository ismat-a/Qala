//! Passkey records, single-use WebAuthn challenges and the project RP setting (`qala_meta`).
//! Signature verification lives in `qala-webauthn`; only persistent state is kept here.

use qala_types::ProjectId;
use uuid::Uuid;

use crate::error::DbError;
use crate::meta::MetaDb;

/// Lifetime of a challenge.
pub const CHALLENGE_TTL_SECS: i64 = 300;
/// Maximum passkeys per user.
pub const MAX_PASSKEYS: i64 = 20;

#[derive(Debug, Clone)]
pub struct StoredPasskey {
    pub id: Uuid,
    pub user: Uuid,
    pub credential_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub alg: i32,
    pub sign_count: i64,
}

#[derive(Debug, Clone)]
pub struct PasskeyView {
    pub id: Uuid,
    pub name: String,
    pub backed_up: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewPasskey<'a> {
    pub credential_id: &'a [u8],
    pub public_key: &'a [u8],
    pub alg: i32,
    pub sign_count: i64,
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub name: &'a str,
}

type Row = (Uuid, Uuid, Vec<u8>, Vec<u8>, i32, i64);

fn stored(r: Row) -> StoredPasskey {
    StoredPasskey {
        id: r.0,
        user: r.1,
        credential_id: r.2,
        public_key: r.3,
        alg: r.4,
        sign_count: r.5,
    }
}

impl MetaDb {
    /// The project's short name; `None` if missing.
    pub async fn project_slug(&self, id: ProjectId) -> Result<Option<String>, DbError> {
        Ok(
            sqlx::query_scalar("SELECT slug FROM projects WHERE id = $1")
                .bind(id.get())
                .fetch_optional(self.pool())
                .await?,
        )
    }

    /// (RP id, origins); `None` if not configured.
    pub async fn project_webauthn(
        &self,
        id: ProjectId,
    ) -> Result<Option<(String, Vec<String>)>, DbError> {
        let row: Option<(Option<String>, Option<Vec<String>>)> =
            sqlx::query_as("SELECT webauthn_rp_id, webauthn_origins FROM projects WHERE id = $1")
                .bind(id.get())
                .fetch_optional(self.pool())
                .await?;
        Ok(match row {
            Some((Some(rp), Some(o))) if !o.is_empty() => Some((rp, o)),
            _ => None,
        })
    }

    /// Writes the RP setting (`None`: passkeys off). `false` if the project does not exist.
    pub async fn set_project_webauthn(
        &self,
        id: ProjectId,
        cfg: Option<(&str, &[String])>,
    ) -> Result<bool, DbError> {
        let (rp, origins) = cfg.map_or((None, None), |(r, o)| (Some(r), Some(o)));
        let r = sqlx::query(
            "UPDATE projects SET webauthn_rp_id = $2, webauthn_origins = $3, updated_at = now()
             WHERE id = $1",
        )
        .bind(id.get())
        .bind(rp)
        .bind(origins)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn create_webauthn_challenge(
        &self,
        project: ProjectId,
        user: Option<Uuid>,
        kind: &str,
        challenge: &[u8],
    ) -> Result<Uuid, DbError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at < now()")
            .execute(&mut *tx)
            .await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO webauthn_challenges (project_id, user_id, kind, challenge, expires_at)
             VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))
             RETURNING id",
        )
        .bind(project.get())
        .bind(user)
        .bind(kind)
        .bind(challenge)
        .bind(CHALLENGE_TTL_SECS as f64)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Consumes the challenge (once): returns its bytes if unexpired and for the same project /
    /// kind / user.
    pub async fn take_webauthn_challenge(
        &self,
        project: ProjectId,
        id: Uuid,
        kind: &str,
        user: Option<Uuid>,
    ) -> Result<Option<Vec<u8>>, DbError> {
        let row: Option<(Vec<u8>, Option<Uuid>, bool)> = sqlx::query_as(
            "DELETE FROM webauthn_challenges
             WHERE id = $1 AND project_id = $2 AND kind = $3
             RETURNING challenge, user_id, expires_at > now()",
        )
        .bind(id)
        .bind(project.get())
        .bind(kind)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|(c, u, fresh)| (fresh && u == user).then_some(c)))
    }

    pub async fn user_passkey_ids(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<Vec<Vec<u8>>, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT credential_id FROM passkeys WHERE project_id = $1 AND user_id = $2",
        )
        .bind(project.get())
        .bind(user)
        .fetch_all(self.pool())
        .await?)
    }

    /// A new passkey; `None` if the credential is already registered or the limit is reached.
    pub async fn add_passkey(
        &self,
        project: ProjectId,
        user: Uuid,
        p: &NewPasskey<'_>,
    ) -> Result<Option<Uuid>, DbError> {
        let mut tx = self.pool().begin().await?;
        // Serializes concurrent registrations for the same user (limit race).
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(format!("passkey:{}:{user}", project.get()))
            .execute(&mut *tx)
            .await?;
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM passkeys WHERE project_id = $1 AND user_id = $2",
        )
        .bind(project.get())
        .bind(user)
        .fetch_one(&mut *tx)
        .await?;
        if n >= MAX_PASSKEYS {
            return Ok(None);
        }
        let id: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO passkeys (project_id, user_id, credential_id, public_key, alg, sign_count,
                                   backup_eligible, backed_up, name)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (project_id, credential_id) DO NOTHING
             RETURNING id",
        )
        .bind(project.get())
        .bind(user)
        .bind(p.credential_id)
        .bind(p.public_key)
        .bind(p.alg)
        .bind(p.sign_count)
        .bind(p.backup_eligible)
        .bind(p.backed_up)
        .bind(p.name)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn passkey_by_credential(
        &self,
        project: ProjectId,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskey>, DbError> {
        let row: Option<Row> = sqlx::query_as(
            "SELECT id, user_id, credential_id, public_key, alg, sign_count
             FROM passkeys WHERE project_id = $1 AND credential_id = $2",
        )
        .bind(project.get())
        .bind(credential_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(stored))
    }

    /// Counter after sign-in; only moves forward (a stale value is not written on concurrent
    /// sign-ins). `false` if the counter is stale.
    pub async fn touch_passkey(
        &self,
        id: Uuid,
        old_count: i64,
        new_count: i64,
        backed_up: bool,
    ) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE passkeys SET sign_count = $3, backed_up = $4, last_used_at = now()
             WHERE id = $1 AND sign_count = $2",
        )
        .bind(id)
        .bind(old_count)
        .bind(new_count)
        .bind(backed_up)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn list_passkeys(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<Vec<PasskeyView>, DbError> {
        let rows: Vec<(Uuid, String, bool, String, Option<String>)> = sqlx::query_as(
            "SELECT id, name, backed_up,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                    to_char(last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
             FROM passkeys WHERE project_id = $1 AND user_id = $2 ORDER BY created_at",
        )
        .bind(project.get())
        .bind(user)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(id, name, backed_up, created_at, last_used_at)| PasskeyView {
                    id,
                    name,
                    backed_up,
                    created_at,
                    last_used_at,
                },
            )
            .collect())
    }

    pub async fn delete_passkey(
        &self,
        project: ProjectId,
        user: Uuid,
        id: Uuid,
    ) -> Result<bool, DbError> {
        let r =
            sqlx::query("DELETE FROM passkeys WHERE project_id = $1 AND user_id = $2 AND id = $3")
                .bind(project.get())
                .bind(user)
                .bind(id)
                .execute(self.pool())
                .await?;
        Ok(r.rows_affected() == 1)
    }
}
