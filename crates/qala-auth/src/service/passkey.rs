//! Passkey (WebAuthn) registration and sign-in. The endpoints are disabled unless the project has
//! set its RP id and allowed origins. Registration is done by a signed-in user; sign-in uses a
//! discoverable credential, without asking for an email. User verification (UV) is required, so a
//! passkey is two-factor on its own: a user with TOTP enabled also signs in with a passkey without
//! being asked for a second factor.
// shortcut: no attestation is requested ("none"); attestation verification and an AAGUID list
// are added if enterprise device restrictions are needed.

use qala_db::passkeys::{NewPasskey, PasskeyView, StoredPasskey};
use qala_webauthn as wa;
use serde_json::Value as Json;

use super::*;

/// Options for the browser, and the challenge id to send back for verification.
#[derive(Debug, Serialize)]
pub struct PasskeyOptions {
    pub challenge_id: Uuid,
    pub options: Json,
}

fn rejected(e: wa::Error) -> AuthError {
    match e {
        wa::Error::Malformed(m) | wa::Error::Rejected(m) => AuthError::PasskeyRejected(m),
    }
}

impl Auth {
    async fn relying_party(&self, project: ProjectId) -> Result<wa::RelyingParty, AuthError> {
        let (id, origins) = self
            .meta
            .project_webauthn(project)
            .await?
            .ok_or(AuthError::PasskeysDisabled)?;
        wa::RelyingParty::new(&id, &id, origins)
            .map_err(|_| AuthError::Internal("invalid project WebAuthn settings"))
    }

    pub async fn passkey_register_options(
        &self,
        ctx: &Ctx<Authed>,
    ) -> Result<PasskeyOptions, AuthError> {
        let project = ctx.project();
        let rp = self.relying_party(project).await?;
        let user = self.user(ctx).await?;
        let uid = *user.id.as_uuid();
        let exclude = self.meta.user_passkey_ids(project, uid).await?;
        let challenge = wa::new_challenge();
        let challenge_id = self
            .meta
            .create_webauthn_challenge(project, Some(uid), "register", &challenge)
            .await?;
        Ok(PasskeyOptions {
            challenge_id,
            options: wa::creation_options(&rp, &challenge, uid.as_bytes(), &user.email, &exclude),
        })
    }

    pub async fn passkey_register_verify(
        &self,
        ctx: &Ctx<Authed>,
        challenge_id: Uuid,
        response: &Json,
        name: Option<&str>,
    ) -> Result<Uuid, AuthError> {
        let project = ctx.project();
        let rp = self.relying_party(project).await?;
        let user = self.user(ctx).await?;
        let uid = *user.id.as_uuid();
        let challenge = self
            .meta
            .take_webauthn_challenge(project, challenge_id, "register", Some(uid))
            .await?
            .ok_or(AuthError::InvalidToken)?;
        let cred = wa::verify_registration(&rp, &challenge, response).map_err(rejected)?;
        let name = name
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .unwrap_or("passkey");
        if name.chars().count() > 64 || name.chars().any(char::is_control) {
            return Err(AuthError::PasskeyRejected(
                "name must be at most 64 characters",
            ));
        }
        let alg = i32::try_from(cred.alg).map_err(|_| AuthError::PasskeyRejected("algorithm"))?;
        self.meta
            .add_passkey(
                project,
                uid,
                &NewPasskey {
                    credential_id: &cred.id,
                    public_key: &cred.public_key,
                    alg,
                    sign_count: i64::from(cred.sign_count),
                    backup_eligible: cred.backup_eligible,
                    backed_up: cred.backed_up,
                    name,
                },
            )
            .await?
            .ok_or(AuthError::PasskeyExists)
    }

    pub async fn passkeys(&self, ctx: &Ctx<Authed>) -> Result<Vec<PasskeyView>, AuthError> {
        let user = self.user(ctx).await?;
        Ok(self
            .meta
            .list_passkeys(ctx.project(), *user.id.as_uuid())
            .await?)
    }

    pub async fn delete_passkey(&self, ctx: &Ctx<Authed>, id: Uuid) -> Result<(), AuthError> {
        let user = self.user(ctx).await?;
        if self
            .meta
            .delete_passkey(ctx.project(), *user.id.as_uuid(), id)
            .await?
        {
            Ok(())
        } else {
            Err(AuthError::PasskeyNotFound)
        }
    }

    /// Sign-in options; the credential list is empty (the browser offers a discoverable
    /// credential).
    pub async fn passkey_login_options(
        &self,
        project: ProjectId,
    ) -> Result<PasskeyOptions, AuthError> {
        let rp = self.relying_party(project).await?;
        let challenge = wa::new_challenge();
        let challenge_id = self
            .meta
            .create_webauthn_challenge(project, None, "login", &challenge)
            .await?;
        Ok(PasskeyOptions {
            challenge_id,
            options: wa::request_options(&rp, &challenge, &[]),
        })
    }

    /// Signed response → session. The challenge is single-use; every error is 401 (which step
    /// failed is not disclosed).
    pub async fn passkey_login(
        &self,
        project: ProjectId,
        challenge_id: Uuid,
        response: &Json,
    ) -> Result<Session, AuthError> {
        let rp = self.relying_party(project).await?;
        let challenge = self
            .meta
            .take_webauthn_challenge(project, challenge_id, "login", None)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        let (cred_id, handle) =
            wa::assertion_ids(response).map_err(|_| AuthError::InvalidCredentials)?;
        let stored: StoredPasskey = self
            .meta
            .passkey_by_credential(project, &cred_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        if let Some(h) = handle
            && h.as_slice() != stored.user.as_bytes()
        {
            return Err(AuthError::InvalidCredentials);
        }
        let cred = wa::Credential {
            id: stored.credential_id.clone(),
            public_key: stored.public_key.clone(),
            alg: i64::from(stored.alg),
            sign_count: u32::try_from(stored.sign_count).unwrap_or(u32::MAX),
            backup_eligible: false,
            backed_up: false,
        };
        let a = wa::verify_assertion(&rp, &challenge, &cred, response)
            .map_err(|_| AuthError::InvalidCredentials)?;
        if !self
            .meta
            .touch_passkey(
                stored.id,
                stored.sign_count,
                i64::from(a.sign_count),
                a.backed_up,
            )
            .await?
        {
            return Err(AuthError::InvalidCredentials);
        }
        let tv = self
            .token_version_call(project, stored.user, "auth.current_token_version")
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        self.session(project, UserId::from_uuid(stored.user), tv, None)
            .await
    }
}
