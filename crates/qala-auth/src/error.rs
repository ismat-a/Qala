use qala_db::{CryptoError, DbError};
use qala_types::ApiError;

use crate::password::PasswordError;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid email")]
    InvalidEmail,
    #[error("password sign-up is disabled")]
    SignupDisabled,
    #[error(transparent)]
    WeakPassword(#[from] PasswordError),
    /// Unknown user or wrong password: the two are not distinguished.
    #[error("wrong email or password")]
    InvalidCredentials,
    #[error("invalid token")]
    InvalidToken,
    #[error("invalid API key")]
    InvalidApiKey,
    #[error("email already in use")]
    EmailTaken,
    /// Too many failed sign-ins for the same email.
    #[error("too many failed sign-ins")]
    TooManyAttempts { retry_after_secs: u32 },
    /// TOTP / recovery code is wrong or was already used.
    #[error("invalid verification code")]
    InvalidMfaCode,
    #[error("TOTP is already enabled")]
    MfaAlreadyEnabled,
    #[error("no TOTP enrollment awaiting confirmation")]
    MfaNotPending,
    #[error("TOTP is not enabled")]
    MfaNotEnabled,
    #[error("user not found")]
    UserNotFound,
    #[error("passkeys are not enabled for this project")]
    PasskeysDisabled,
    /// The WebAuthn response is malformed or failed verification.
    #[error("passkey rejected: {0}")]
    PasskeyRejected(&'static str),
    /// The credential is already registered or the per-user limit is reached.
    #[error("could not add passkey")]
    PasskeyExists,
    #[error("passkey not found")]
    PasskeyNotFound,
    /// The Argon2 queue is full.
    #[error("password hasher is busy")]
    Busy,
    #[error("internal error: {0}")]
    Internal(&'static str),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<sqlx::Error> for AuthError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(DbError::Sqlx(e))
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::SignupDisabled => ApiError::Forbidden,
            AuthError::InvalidEmail => ApiError::Unprocessable("invalid email address".into()),
            AuthError::WeakPassword(p) => ApiError::Unprocessable(p.to_string().into()),
            AuthError::InvalidCredentials | AuthError::InvalidToken | AuthError::InvalidApiKey => {
                ApiError::Unauthorized
            }
            AuthError::EmailTaken | AuthError::MfaAlreadyEnabled => ApiError::Conflict,
            AuthError::InvalidMfaCode => {
                ApiError::Unprocessable("invalid verification code".into())
            }
            AuthError::MfaNotPending => {
                ApiError::Unprocessable("no TOTP enrollment awaiting confirmation".into())
            }
            AuthError::MfaNotEnabled => ApiError::Unprocessable("TOTP is not enabled".into()),
            AuthError::UserNotFound | AuthError::PasskeyNotFound => ApiError::NotFound,
            AuthError::PasskeysDisabled => {
                ApiError::Unprocessable("passkeys are not enabled for this project".into())
            }
            AuthError::PasskeyRejected(m) => {
                ApiError::Unprocessable(format!("passkey rejected: {m}").into())
            }
            AuthError::PasskeyExists => ApiError::Conflict,
            AuthError::TooManyAttempts { retry_after_secs } => {
                ApiError::RateLimited { retry_after_secs }
            }
            AuthError::Busy => ApiError::Unavailable {
                retry_after_secs: 1,
            },
            AuthError::Db(db) => db.into(),
            other @ (AuthError::Internal(_) | AuthError::Crypto(_)) => ApiError::internal(other),
        }
    }
}
