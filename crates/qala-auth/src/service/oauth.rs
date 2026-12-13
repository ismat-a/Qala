//! The account side of OAuth / OIDC sign-in: finds or creates the user for the identity the
//! provider reports, generates the one-time code returned to the app and turns that code into a
//! session. Talking to the provider (`qala-oauth`) and the redirects happen in the server.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom, SystemRandom};

use super::*;

/// The result of [`Auth::oauth_complete`].
#[derive(Debug)]
pub enum OAuthLogin {
    /// One-time code returned to the app with `?qala_code=`.
    Code(String),
    /// An account with this email exists that is not linked to this identity; it is not linked
    /// automatically.
    EmailTaken,
}

fn code_hash(code: &str) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, code.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn random_secret() -> Result<String, AuthError> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| AuthError::Internal("failed to generate random value"))?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

impl Auth {
    /// Sign-in or sign-up with a provider identity that has a verified email.
    pub async fn oauth_complete(
        &self,
        project: ProjectId,
        provider: &str,
        subject: &str,
        email: &str,
    ) -> Result<OAuthLogin, AuthError> {
        let email = parse_email(email)?;
        // The new account's password sign-in is unusable: the hash of a random password nobody
        // knows.
        let unusable = random_secret()?;
        let hash = self
            .hasher
            .hash(Password::parse_with(&unusable, &[email])?)
            .await?;
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(&Ctx::anon(project)).await?;
        let (user, created, conflict): (Option<Uuid>, bool, bool) = sqlx::query_as(
            "SELECT user_id, created, conflict FROM auth.oauth_login($1, $2, $3, $4)",
        )
        .bind(provider)
        .bind(subject)
        .bind(email)
        .bind(hash)
        .fetch_one(tx.conn())
        .await?;
        tx.commit().await?;
        if conflict {
            return Ok(OAuthLogin::EmailTaken);
        }
        let user = user.ok_or(AuthError::Internal("oauth_login returned no user"))?;
        if created {
            self.relay_events_now(project).await;
        }
        let code = random_secret()?;
        self.meta
            .put_oauth_code(project, &code_hash(&code), user)
            .await?;
        Ok(OAuthLogin::Code(code))
    }

    /// Turns the one-time code into a session (asks for the second factor if TOTP is enabled,
    /// like password sign-in).
    pub async fn oauth_code_login(
        &self,
        project: ProjectId,
        code: &str,
    ) -> Result<LoginResult, AuthError> {
        if code.is_empty() || code.len() > 128 {
            return Err(AuthError::InvalidToken);
        }
        let user = self
            .meta
            .take_oauth_code(project, &code_hash(code))
            .await?
            .ok_or(AuthError::InvalidToken)?;
        let tv = self
            .token_version_call(project, user, "auth.current_token_version")
            .await?
            .ok_or(AuthError::InvalidToken)?;
        self.after_password(project, user, tv).await
    }
}
