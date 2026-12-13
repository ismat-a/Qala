//! TOTP ikinci adımı. Kullanıcı faktörü kendisi kurar (`totp_enroll` → `totp_confirm`); onaylı
//! faktörü olan kullanıcının parola girişi oturum yerine kısa ömürlü bir ikinci adım token'ı
//! döner, oturum `mfa_verify` ile alınır. Kurtarma kodları ikinci adımda ve faktörü kapatırken
//! TOTP kodunun yerine geçer.
// shortcut: access token'da `aal` / `amr` iddiası yok; faktör açılmadan önce başlamış oturumlar
// sürer. Adım adım doğrulama (step-up) gelince iddia eklenir.

use super::*;
use crate::totp::{self, TotpSecret};

/// İkinci adım token'ının ömrü.
pub const MFA_CHALLENGE_TTL_SECS: i64 = 300;
/// Bir ikinci adım token'ıyla en çok deneme.
pub const MFA_CHALLENGE_ATTEMPTS: i32 = 5;
const ISSUER: &str = "Qala";

/// Parola doğru, ikinci adım bekleniyor.
#[derive(Debug, Serialize)]
pub struct MfaRequired {
    pub mfa_required: bool,
    pub mfa_token: String,
    pub expires_in: i64,
}

/// Parola girişinin sonucu.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LoginResult {
    Session(Session),
    MfaRequired(MfaRequired),
}

/// Yarım TOTP kaydı: sır kullanıcıya bir kez gösterilir.
#[derive(Debug, Serialize)]
pub struct TotpEnrollment {
    /// Base32; uygulamaya elle girmek için.
    pub secret: String,
    /// `otpauth://` adresi; QR kod olarak gösterilir.
    pub uri: String,
}

#[derive(Debug, Serialize)]
pub struct MfaStatus {
    /// `none`, `pending` ya da `active`.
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

    /// Yeni sır üretir; onaylanana kadar girişi etkilemez. Önceki yarım kaydın yerine geçer.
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

    /// Uygulamanın ürettiği ilk kodla kaydı onaylar; kurtarma kodlarını (bir kez) döner.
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

    /// Faktörü kapatır; geçerli bir TOTP ya da kurtarma kodu ister.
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

    /// Parolası doğrulanmış kullanıcı için: faktör onaylıysa ikinci adım token'ı, değilse oturum.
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
        let tv = i32::try_from(tv).map_err(|_| AuthError::Internal("token_version taştı"))?;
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

    /// İkinci adım: token + TOTP ya da kurtarma kodu → oturum. Token beş denemede, beş dakikada
    /// ya da ilk başarıda tükenir; arada çıkış / parola değişikliği olduysa geçmez.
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
            .map_err(|_| AuthError::Internal("token_version negatif"))?;
        let current = self
            .token_version_call(project, ch.user, "auth.current_token_version")
            .await?;
        if current != Some(tv) {
            return Err(AuthError::InvalidToken);
        }
        self.session(project, UserId::from_uuid(ch.user), tv, None)
            .await
    }

    /// Kullanıcı başına sınırlı deneme; onaylı faktörde kurtarma kodu da geçer.
    pub(super) async fn second_factor(
        &self,
        project: ProjectId,
        user: Uuid,
        factor: &TotpFactor,
        code: &str,
    ) -> Result<(), AuthError> {
        let key = user.to_string();
        if let Err(retry_after_secs) = self.mfa_limiter.attempt(project, &key) {
            return Err(AuthError::TooManyAttempts { retry_after_secs });
        }
        let r = self.check_second_factor(project, user, factor, code).await;
        match &r {
            Ok(()) => self.mfa_limiter.succeed(project, &key),
            Err(AuthError::InvalidMfaCode) => {}
            Err(_) => self.mfa_limiter.refund(project, &key),
        }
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
            // Daha önce kabul edilmiş adım (aynı kodun tekrarı) geçmez.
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
