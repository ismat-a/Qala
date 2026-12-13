//! Personal data rights (KVKK art. 11, GDPR art. 15, 17, 20): users export their own data or have
//! themselves deleted; with the secret (`sk`) key, the server does the same for a user.
//!
//! "The user's data" is found in the project database through `qala.user_data`: rows in tables
//! that reference `auth.users (id)` by foreign key, and Storage objects owned by the user.
//! Deletion is a single transaction (data, user record and the `user.deleted` event together);
//! sessions and the second factor in the meta database are deleted right after. The caller (the
//! server) removes the files on disk: the returned [`Forgotten::objects`].
// shortcut: no user-scoped encrypted columns (crypto-shredding) yet; deletion is a real `DELETE`.
// Old rows remain in backups for the backup retention period (docs/privacy.md).

use serde_json::Value;

use super::*;

/// What remains of a deleted user.
#[derive(Debug, Serialize)]
pub struct Forgotten {
    /// `schema.table.column` → number of deleted rows.
    pub tables: Value,
    /// Ids of deleted Storage objects (their files are removed from disk).
    pub objects: Vec<Uuid>,
}

impl Auth {
    /// The signed-in user's data, as JSON. Once per day per user.
    pub async fn export_me(&self, ctx: &Ctx<Authed>) -> Result<Value, AuthError> {
        let project = ctx.project();
        let user = *ctx.user().as_uuid();
        if let Some(wait) = self.meta.take_export_slot(project, user).await? {
            return Err(AuthError::TooManyAttempts {
                retry_after_secs: u32::try_from(wait).unwrap_or(u32::MAX),
            });
        }
        let r = async {
            let pool = self.registry.get(project).await?;
            let mut tx = pool.begin(ctx).await?;
            let data: Option<Value> = sqlx::query_scalar("SELECT qala.export_me()")
                .fetch_one(tx.conn())
                .await?;
            tx.commit().await?;
            data.ok_or(AuthError::InvalidToken)
        }
        .await;
        let data = match r {
            Ok(d) => d,
            Err(e) => {
                self.meta.refund_export_slot(project, user).await?;
                return Err(e);
            }
        };
        self.with_meta_data(project, user, data).await
    }

    /// Export by the server (secret key) for a user; no limit.
    pub async fn export_user(&self, ctx: &Ctx<Service>, user: Uuid) -> Result<Value, AuthError> {
        let pool = self.registry.get(ctx.project()).await?;
        let mut tx = pool.begin(ctx).await?;
        let data: Option<Value> = sqlx::query_scalar("SELECT qala.export_user($1)")
            .bind(user)
            .fetch_one(tx.conn())
            .await?;
        tx.commit().await?;
        let data = data.ok_or(AuthError::UserNotFound)?;
        self.with_meta_data(ctx.project(), user, data).await
    }

    /// What is kept in the meta database: sessions and second-factor status.
    async fn with_meta_data(
        &self,
        project: ProjectId,
        user: Uuid,
        mut data: Value,
    ) -> Result<Value, AuthError> {
        let tv = self
            .current_token_version(project, user)
            .await?
            .unwrap_or(0);
        let tv = i32::try_from(tv).map_err(|_| AuthError::Internal("token_version overflowed"))?;
        let sessions: Vec<SessionView> = self
            .meta
            .list_sessions(project, user, tv)
            .await?
            .into_iter()
            .map(|s| SessionView {
                id: s.id,
                started_at: s.started_at,
                last_refreshed_at: s.last_refreshed_at,
                expires_at: s.expires_at,
            })
            .collect();
        let mfa = self.meta.totp_factor(project, user).await?;
        if let Value::Object(map) = &mut data {
            map.insert(
                "sessions".into(),
                serde_json::to_value(sessions)
                    .map_err(|_| AuthError::Internal("failed to serialize sessions"))?,
            );
            map.insert(
                "mfa".into(),
                serde_json::json!({ "totp": mfa.is_some_and(|f| f.confirmed) }),
            );
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            map.insert("exported_at".into(), Value::from(now));
        }
        Ok(data)
    }

    /// The user deletes themselves. Requires the password and (if enabled) a TOTP / recovery
    /// code, so a stolen access token cannot delete the account.
    pub async fn forget_me(
        &self,
        ctx: &Ctx<Authed>,
        password: &str,
        code: Option<&str>,
    ) -> Result<Forgotten, AuthError> {
        let project = ctx.project();
        let user = self.user(ctx).await?;
        let id = *user.id.as_uuid();
        self.reauthenticate(project, &user.email, password).await?;
        if let Some(factor) = self
            .meta
            .totp_factor(project, id)
            .await?
            .filter(|f| f.confirmed)
        {
            let code = code.ok_or(AuthError::InvalidMfaCode)?;
            self.second_factor(project, id, &factor, code).await?;
        }
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(ctx).await?;
        let data: Option<Value> = sqlx::query_scalar("SELECT qala.forget_me()")
            .fetch_one(tx.conn())
            .await?;
        tx.commit().await?;
        let data = data.ok_or(AuthError::InvalidToken)?;
        self.after_forget(project, id, data).await
    }

    /// Deletion of a user by the server (secret key).
    pub async fn forget_user(
        &self,
        ctx: &Ctx<Service>,
        user: Uuid,
    ) -> Result<Forgotten, AuthError> {
        let project = ctx.project();
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(ctx).await?;
        let data: Option<Value> = sqlx::query_scalar("SELECT qala.forget_user($1)")
            .bind(user)
            .fetch_one(tx.conn())
            .await?;
        tx.commit().await?;
        let data = data.ok_or(AuthError::UserNotFound)?;
        self.after_forget(project, user, data).await
    }

    async fn after_forget(
        &self,
        project: ProjectId,
        user: Uuid,
        data: Value,
    ) -> Result<Forgotten, AuthError> {
        // The record is gone: the cached version goes too, and old access tokens are rejected on
        // the next verification.
        self.token_versions.remove(&(project, user));
        self.announce_token_version(project, user).await;
        self.meta.forget_user(project, user).await?;
        self.relay_events_now(project).await;
        let objects = data["storage"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Forgotten {
            tables: data["tables"].clone(),
            objects,
        })
    }

    /// The password is re-verified before a sensitive operation; same counter as sign-in.
    async fn reauthenticate(
        &self,
        project: ProjectId,
        email: &str,
        password: &str,
    ) -> Result<(), AuthError> {
        let password = Password::for_login(password).map_err(|_| AuthError::InvalidCredentials)?;
        self.limit_attempt(Limit::Login, project, email).await?;
        let r = async {
            let pool = self.registry.get(project).await?;
            let mut tx = pool.begin(&Ctx::anon(project)).await?;
            let stored: Option<String> =
                sqlx::query_scalar("SELECT password_hash FROM auth.login_lookup($1)")
                    .bind(email)
                    .fetch_optional(tx.conn())
                    .await?;
            tx.commit().await?;
            if self.hasher.verify(password, stored).await? {
                Ok(())
            } else {
                Err(AuthError::InvalidCredentials)
            }
        }
        .await;
        let settle = match &r {
            Ok(_) => Settle::Success,
            Err(AuthError::InvalidCredentials) => Settle::Counted,
            Err(_) => Settle::Refund,
        };
        self.limit_settle(Limit::Login, project, email, settle)
            .await;
        r
    }
}
