//! OAuth provider settings, redirect state and single-use sign-in codes (meta 0018).

use qala_types::ProjectId;
use serde_json::Value;
use uuid::Uuid;

use crate::envelope::SealedSecret;
use crate::{DbError, MetaDb};

/// Lifetime of the redirect state.
pub const STATE_TTL_SECS: i64 = 600;
/// Lifetime of the code returned to the app.
pub const CODE_TTL_SECS: i64 = 120;

/// A stored provider (client secret sealed).
#[derive(Debug)]
pub struct ProviderRow {
    pub name: String,
    pub config: Value,
    pub secret: SealedSecret,
    pub enabled: bool,
}

/// State consumed on the callback.
#[derive(Debug)]
pub struct OAuthState {
    pub verifier: String,
    pub redirect_to: String,
}

type ProviderTuple = (String, Value, i16, Vec<u8>, Vec<u8>, bool);

impl MetaDb {
    pub async fn put_oauth_provider(
        &self,
        project: ProjectId,
        name: &str,
        config: &Value,
        secret: &SealedSecret,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO oauth_providers (project_id, name, config, master_key_id, wrapped_dek, secret)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (project_id, name) DO UPDATE
               SET config = EXCLUDED.config, master_key_id = EXCLUDED.master_key_id,
                   wrapped_dek = EXCLUDED.wrapped_dek, secret = EXCLUDED.secret,
                   updated_at = now()",
        )
        .bind(project.get())
        .bind(name)
        .bind(config)
        .bind(secret.master_key_id)
        .bind(&secret.wrapped_dek)
        .bind(&secret.ciphertext)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn oauth_provider(
        &self,
        project: ProjectId,
        name: &str,
    ) -> Result<Option<ProviderRow>, DbError> {
        Ok(self
            .oauth_rows(project, Some(name))
            .await?
            .into_iter()
            .next())
    }

    pub async fn oauth_providers(&self, project: ProjectId) -> Result<Vec<ProviderRow>, DbError> {
        self.oauth_rows(project, None).await
    }

    async fn oauth_rows(
        &self,
        project: ProjectId,
        name: Option<&str>,
    ) -> Result<Vec<ProviderRow>, DbError> {
        let rows: Vec<ProviderTuple> = sqlx::query_as(
            "SELECT name, config, master_key_id, wrapped_dek, secret, enabled FROM oauth_providers
             WHERE project_id = $1 AND ($2::text IS NULL OR name = $2) ORDER BY name",
        )
        .bind(project.get())
        .bind(name)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, config, kid, dek, ct, enabled)| ProviderRow {
                name,
                config,
                secret: SealedSecret {
                    master_key_id: kid,
                    wrapped_dek: dek,
                    ciphertext: ct,
                },
                enabled,
            })
            .collect())
    }

    pub async fn set_oauth_provider_enabled(
        &self,
        project: ProjectId,
        name: &str,
        enabled: bool,
    ) -> Result<bool, DbError> {
        let r = sqlx::query(
            "UPDATE oauth_providers SET enabled = $3, updated_at = now()
             WHERE project_id = $1 AND name = $2",
        )
        .bind(project.get())
        .bind(name)
        .bind(enabled)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    pub async fn delete_oauth_provider(
        &self,
        project: ProjectId,
        name: &str,
    ) -> Result<bool, DbError> {
        let r = sqlx::query("DELETE FROM oauth_providers WHERE project_id = $1 AND name = $2")
            .bind(project.get())
            .bind(name)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() > 0)
    }

    pub async fn put_oauth_state(
        &self,
        project: ProjectId,
        provider: &str,
        state_hash: &[u8; 32],
        verifier: &str,
        redirect_to: &str,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO oauth_states (state_hash, project_id, provider, verifier, redirect_to, expires_at)
             VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
        )
        .bind(&state_hash[..])
        .bind(project.get())
        .bind(provider)
        .bind(verifier)
        .bind(redirect_to)
        .bind(STATE_TTL_SECS as f64)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Deletes and returns the state; `None` if missing, expired or owned by another project or
    /// provider.
    pub async fn take_oauth_state(
        &self,
        project: ProjectId,
        provider: &str,
        state_hash: &[u8; 32],
    ) -> Result<Option<OAuthState>, DbError> {
        let row: Option<(String, String)> = sqlx::query_as(
            "DELETE FROM oauth_states
             WHERE state_hash = $1 AND project_id = $2 AND provider = $3 AND expires_at > now()
             RETURNING verifier, redirect_to",
        )
        .bind(&state_hash[..])
        .bind(project.get())
        .bind(provider)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|(verifier, redirect_to)| OAuthState {
            verifier,
            redirect_to,
        }))
    }

    pub async fn put_oauth_code(
        &self,
        project: ProjectId,
        code_hash: &[u8; 32],
        user: Uuid,
    ) -> Result<(), DbError> {
        sqlx::query(
            "INSERT INTO oauth_codes (code_hash, project_id, user_id, expires_at)
             VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
        )
        .bind(&code_hash[..])
        .bind(project.get())
        .bind(user)
        .bind(CODE_TTL_SECS as f64)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Consumes the code (single use); returns the user id.
    pub async fn take_oauth_code(
        &self,
        project: ProjectId,
        code_hash: &[u8; 32],
    ) -> Result<Option<Uuid>, DbError> {
        Ok(sqlx::query_scalar(
            "DELETE FROM oauth_codes
             WHERE code_hash = $1 AND project_id = $2 AND expires_at > now()
             RETURNING user_id",
        )
        .bind(&code_hash[..])
        .bind(project.get())
        .fetch_optional(self.pool())
        .await?)
    }

    /// Expired states and codes (janitor).
    pub async fn delete_expired_oauth(&self) -> Result<u64, DbError> {
        let a = sqlx::query("DELETE FROM oauth_states WHERE expires_at < now()")
            .execute(self.pool())
            .await?;
        let b = sqlx::query("DELETE FROM oauth_codes WHERE expires_at < now()")
            .execute(self.pool())
            .await?;
        Ok(a.rows_affected() + b.rows_affected())
    }
}
