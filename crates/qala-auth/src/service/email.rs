//! Email actions never issue sessions. Password recovery still requires any enrolled second factor.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};

fn digest(value: &str) -> TokenHash {
    TokenHash::of(&SecretString::from(value.to_owned()))
}

fn code() -> Result<SecretString, AuthError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| AuthError::Internal("email code generation failed"))?;
    Ok(SecretString::from(URL_SAFE_NO_PAD.encode(bytes)))
}

impl Auth {
    pub async fn email_verified(&self, ctx: &Ctx<Authed>) -> Result<bool, AuthError> {
        let user = self.user(ctx).await?;
        Ok(self
            .meta
            .email_verified(ctx.project(), *user.id.as_uuid(), &digest(&user.email))
            .await?)
    }

    pub async fn request_verification(
        &self,
        ctx: &Ctx<Authed>,
    ) -> Result<Option<(String, SecretString)>, AuthError> {
        let user = self.user(ctx).await?;
        let token = code()?;
        let tv = i32::try_from(ctx.claims().tv()).map_err(|_| AuthError::InvalidToken)?;
        let issued = self
            .meta
            .issue_email_code(
                ctx.project(),
                *user.id.as_uuid(),
                &digest(&user.email),
                tv,
                &TokenHash::of(&token),
                false,
            )
            .await?;
        Ok(issued.then_some((user.email, token)))
    }

    pub async fn verify_email(&self, ctx: &Ctx<Authed>, token: &str) -> Result<(), AuthError> {
        let user = self.user(ctx).await?;
        let tv = i32::try_from(ctx.claims().tv()).map_err(|_| AuthError::InvalidToken)?;
        if !self
            .meta
            .redeem_email_code(
                ctx.project(),
                *user.id.as_uuid(),
                &digest(&user.email),
                tv,
                &digest(token),
                false,
            )
            .await?
        {
            return Err(AuthError::InvalidToken);
        }
        Ok(())
    }

    async fn email_account(
        &self,
        project: ProjectId,
        email: &str,
    ) -> Result<Option<(Uuid, String, i32)>, AuthError> {
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(&Ctx::anon(project)).await?;
        let result =
            sqlx::query_as("SELECT user_id,password_hash,token_version FROM auth.login_lookup($1)")
                .bind(parse_email(email)?)
                .fetch_optional(tx.conn())
                .await?;
        tx.commit().await?;
        Ok(result)
    }

    pub async fn request_password_reset(
        &self,
        project: ProjectId,
        email: &str,
    ) -> Result<Option<SecretString>, AuthError> {
        let Some((id, _, tv)) = self.email_account(project, email).await? else {
            return Ok(None);
        };
        let token = code()?;
        let issued = self
            .meta
            .issue_email_code(
                project,
                id,
                &digest(email),
                tv,
                &TokenHash::of(&token),
                true,
            )
            .await?;
        Ok(issued.then_some(token))
    }

    pub async fn reset_password(
        &self,
        project: ProjectId,
        email: &str,
        token: &str,
        password: &str,
        mfa: Option<&str>,
    ) -> Result<(), AuthError> {
        let policy = self.meta.password_policy(project).await?;
        let password = Password::for_project(password, email, policy.min_chars)?;
        let (id, old, tv) = self
            .email_account(project, email)
            .await?
            .ok_or(AuthError::InvalidToken)?;
        let hash = digest(token);
        let address = digest(email);
        if !self
            .meta
            .reset_code_valid(project, id, &address, tv, &hash)
            .await?
        {
            return Err(AuthError::InvalidToken);
        }
        if let Some(factor) = self
            .meta
            .totp_factor(project, id)
            .await?
            .filter(|f| f.confirmed)
        {
            self.second_factor(project, id, &factor, mfa.ok_or(AuthError::InvalidMfaCode)?)
                .await?;
        }
        let new = self.hasher.hash(password).await?;
        if !self
            .meta
            .redeem_email_code(project, id, &address, tv, &hash, true)
            .await?
        {
            return Err(AuthError::InvalidToken);
        }
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(&Ctx::anon(project)).await?;
        let version: Option<i32> = sqlx::query_scalar(
            "SELECT auth.change_password($1,$2,$3)
            WHERE auth.current_token_version($1)=$4",
        )
        .bind(id)
        .bind(old)
        .bind(new)
        .bind(tv)
        .fetch_optional(tx.conn())
        .await?
        .flatten();
        let version = version.ok_or(AuthError::InvalidToken)?;
        let committed = tx.commit().await;
        self.token_versions.remove(&(project, id));
        self.announce_token_version(project, id).await;
        committed?;
        self.remember_token_version(
            project,
            id,
            u32::try_from(version).map_err(|_| AuthError::InvalidToken)?,
        );
        self.meta
            .revoke_refresh_tokens(project, id, version)
            .await?;
        Ok(())
    }
}
