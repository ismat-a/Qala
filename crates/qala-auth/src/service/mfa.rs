//! TOTP second factor. Users set up the factor themselves (`totp_enroll` → `totp_confirm`); for a
//! user with a confirmed factor, password sign-in returns a short-lived second-factor token
//! instead of a session, and the session is obtained with `mfa_verify`. Recovery codes can stand
//! in for the TOTP code in the second step and when disabling the factor.
// shortcut: the access token has no `aal` / `amr` claim; sessions started before the factor was
// enabled continue. The claim is added when step-up authentication arrives.

use super::*;
use crate::totp::{self, TotpSecret};

/// Lifetime of the second-factor token.
pub const MFA_CHALLENGE_TTL_SECS: i64 = 300;
/// Maximum attempts with one second-factor token.
pub const MFA_CHALLENGE_ATTEMPTS: i32 = 5;
const ISSUER: &str = "Qala";

/// The password is correct; the second factor is pending.
#[derive(Debug, Serialize)]
pub struct MfaRequired {
    pub mfa_required: bool,
    pub mfa_token: String,
    pub expires_in: i64,
}

/// The result of a password sign-in.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LoginResult {
    Session(Session),
    MfaRequired(MfaRequired),
}

/// An unfinished TOTP enrollment: the secret is shown to the user once.
#[derive(Debug, Serialize)]
pub struct TotpEnrollment {
    /// Base32; for typing into the app by hand.
    pub secret: String,
    /// The `otpauth://` URI; shown as a QR code.
    pub uri: String,
}

#[derive(Debug, Serialize)]
pub struct MfaStatus {
    /// `none`, `pending` or `active`.
    pub totp: &'static str,
    pub recovery_codes_left: i64,
}

impl Auth {
    pub async fn mfa_status(&self, ctx: &Ctx<Authed>) -> Result<MfaStatus, AuthError> {
        let user = self.user(ctx).await?;
        let id = *user.id.as_uuid();
        let factor = self.meta.totp_factor(ctx.project(), id).await?;
        let totp = match factor {
            None => "none",
            Some(f) if f.confirmed => "active",
            Some(_) => "pending",
        };
        let left = if totp == "active" {
            self.meta.recovery_codes_left(ctx.project(), id).await?
        } else {
            0
        };
        Ok(MfaStatus {
            totp,
            recovery_codes_left: left,
        })
    }

    /// Generates a new secret; it does not affect sign-in until confirmed. Replaces any earlier
    /// unfinished enrollment.
    pub async fn totp_enroll(&self, ctx: &Ctx<Authed>) -> Result<TotpEnrollment, AuthError> {
        let project = ctx.project();
        let user = self.user(ctx).await?;
        let secret = TotpSecret::generate()?;
        let sealed = envelope::seal_project_secret(
            &self.master,
            project,
            SecretPurpose::TotpSecret,
            secret.as_bytes(),
        )?;
        if !self
            .meta
            .put_pending_totp(project, *user.id.as_uuid(), &sealed)
            .await?
        {
            return Err(AuthError::MfaAlreadyEnabled);
        }
        Ok(TotpEnrollment {
            secret: secret.base32(),
            uri: secret.uri(ISSUER, &user.email),
        })
    }

    /// Confirms the enrollment with the first code from the app; returns the recovery codes
    /// (once).
    pub async fn totp_confirm(
        &self,
        ctx: &Ctx<Authed>,
        code: &str,
    ) -> Result<Vec<String>, AuthError> {
        let project = ctx.project();
        let user = self.user(ctx).await?;
        let id = *user.id.as_uuid();
        let factor = self
            .meta
            .totp_factor(project, id)
            .await?
            .filter(|f| !f.confirmed)
            .ok_or(AuthError::MfaNotPending)?;
        self.second_factor(project, id, &factor, code).await?;
        let codes = totp::recovery_codes()?;
        let hashes = codes
            .iter()
            .map(totp::hash_recovery)
            .collect::<Result<Vec<_>, _>>()?;
        if !self.meta.confirm_totp(project, id, &hashes).await? {
            return Err(AuthError::MfaNotPending);
        }
        Ok(codes.iter().map(|c| c.expose_secret().to_owned()).collect())
    }

    /// Disables the factor; requires a valid TOTP or recovery code.
    pub async fn totp_disable(&self, ctx: &Ctx<Authed>, code: &str) -> Result<(), AuthError> {
        let project = ctx.project();
        let user = self.user(ctx).await?;
        let id = *user.id.as_uuid();
        let factor = self
            .meta
            .totp_factor(project, id)
            .await?
            .filter(|f| f.confirmed)
            .ok_or(AuthError::MfaNotEnabled)?;
        self.second_factor(project, id, &factor, code).await?;
        self.meta.delete_totp(project, id).await?;
        Ok(())
    }

    /// For a user whose password was verified: a second-factor token if the factor is confirmed,
    /// otherwise a session.
    pub(super) async fn after_password(
        &self,
        project: ProjectId,
        user: Uuid,
        tv: u32,
    ) -> Result<LoginResult, AuthError> {
        let active = self
            .meta
            .totp_factor(project, user)
            .await?
            .is_some_and(|f| f.confirmed);
        if !active {
            return Ok(LoginResult::Session(
                self.session(project, UserId::from_uuid(user), tv, None)
                    .await?,
            ));
        }
        let token = totp::challenge_token()?;
        let tv = i32::try_from(tv).map_err(|_| AuthError::Internal("token_version overflowed"))?;
        self.meta
            .create_mfa_challenge(
                project,
                user,
                tv,
                &TokenHash::of(&token),
                MFA_CHALLENGE_TTL_SECS,
            )
            .await?;
        Ok(LoginResult::MfaRequired(MfaRequired {
            mfa_required: true,
            mfa_token: token.expose_secret().to_owned(),
            expires_in: MFA_CHALLENGE_TTL_SECS,
        }))
    }

    /// Second step: token + TOTP or recovery code → session. The token is used up after five
    /// attempts, five minutes or the first success; it fails if a sign-out / password change
    /// happened in between.
    pub async fn mfa_verify(
        &self,
        project: ProjectId,
        token: &str,
        code: &str,
    ) -> Result<Session, AuthError> {
        let hash = TokenHash::of(&SecretString::from(token.to_owned()));
        let ch = self
            .meta
            .attempt_mfa_challenge(project, &hash, MFA_CHALLENGE_ATTEMPTS)
            .await?
            .ok_or(AuthError::InvalidToken)?;
        let factor = self
            .meta
            .totp_factor(project, ch.user)
            .await?
            .filter(|f| f.confirmed)
            .ok_or(AuthError::InvalidToken)?;
        self.second_factor(project, ch.user, &factor, code)
            .await
            .map_err(|e| match e {
                AuthError::InvalidMfaCode => AuthError::InvalidCredentials,
                other => other,
            })?;
        if !self.meta.finish_mfa_challenge(&hash).await? {
            return Err(AuthError::InvalidToken);
        }
        let tv = u32::try_from(ch.token_version)
            .map_err(|_| AuthError::Internal("token_version is negative"))?;
        let current = self
            .token_version_call(project, ch.user, "auth.current_token_version")
            .await?;
        if current != Some(tv) {
            return Err(AuthError::InvalidToken);
        }
        self.session(project, UserId::from_uuid(ch.user), tv, None)
            .await
    }

    /// Limited attempts per user; with a confirmed factor a recovery code is accepted too.
    pub(super) async fn second_factor(
        &self,
        project: ProjectId,
        user: Uuid,
        factor: &TotpFactor,
        code: &str,
    ) -> Result<(), AuthError> {
        let key = user.to_string();
        self.limit_attempt(Limit::Mfa, project, &key).await?;
        let r = self.check_second_factor(project, user, factor, code).await;
        let settle = match &r {
            Ok(_) => Settle::Success,
            Err(AuthError::InvalidMfaCode) => Settle::Counted,
            Err(_) => Settle::Refund,
        };
        self.limit_settle(Limit::Mfa, project, &key, settle).await;
        r
    }

    async fn check_second_factor(
        &self,
        project: ProjectId,
        user: Uuid,
        factor: &TotpFactor,
        code: &str,
    ) -> Result<(), AuthError> {
        let bytes = envelope::open_project_secret(
            &self.master,
            project,
            SecretPurpose::TotpSecret,
            &factor.secret,
        )?;
        let secret = TotpSecret::from_bytes(bytes);
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(i64::MAX);
        if let Some(step) = secret.verify(code, now) {
            // A step that was already accepted (the same code replayed) fails.
            return if self
                .meta
                .accept_totp_step(project, user, step, !factor.confirmed)
                .await?
            {
                Ok(())
            } else {
                Err(AuthError::InvalidMfaCode)
            };
        }
        if factor.confirmed
            && let Some(h) = totp::recovery_hash(code)
            && self.meta.use_recovery_code(project, user, &h).await?
        {
            return Ok(());
        }
        Err(AuthError::InvalidMfaCode)
    }
}
