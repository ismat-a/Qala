use qala_db::{CryptoError, DbError};
use qala_types::ApiError;

use crate::password::PasswordError;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("geçersiz e-posta")]
    InvalidEmail,
    #[error(transparent)]
    WeakPassword(#[from] PasswordError),
    /// Kullanıcı yok veya parola yanlış: ikisi ayırt edilmez.
    #[error("e-posta veya parola yanlış")]
    InvalidCredentials,
    #[error("geçersiz token")]
    InvalidToken,
    #[error("geçersiz API anahtarı")]
    InvalidApiKey,
    #[error("e-posta kullanılıyor")]
    EmailTaken,
    /// Aynı e-posta için çok fazla başarısız giriş.
    #[error("çok fazla başarısız giriş")]
    TooManyAttempts { retry_after_secs: u32 },
    /// TOTP / kurtarma kodu yanlış ya da daha önce kullanılmış.
    #[error("doğrulama kodu geçersiz")]
    InvalidMfaCode,
    #[error("TOTP zaten açık")]
    MfaAlreadyEnabled,
    #[error("onay bekleyen TOTP kaydı yok")]
    MfaNotPending,
    #[error("TOTP açık değil")]
    MfaNotEnabled,
    #[error("kullanıcı yok")]
    UserNotFound,
    #[error("passkey bu projede açık değil")]
    PasskeysDisabled,
    /// WebAuthn yanıtı bozuk ya da doğrulanmadı.
    #[error("passkey reddedildi: {0}")]
    PasskeyRejected(&'static str),
    /// Kimlik bilgisi zaten kayıtlı ya da kullanıcı sınırı dolu.
    #[error("passkey eklenemedi")]
    PasskeyExists,
    #[error("passkey yok")]
    PasskeyNotFound,
    /// Argon2 kuyruğu dolu.
    #[error("parola işleyicisi meşgul")]
    Busy,
    #[error("iç hata: {0}")]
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
            AuthError::InvalidEmail => ApiError::Unprocessable("geçersiz e-posta adresi".into()),
            AuthError::WeakPassword(p) => ApiError::Unprocessable(p.to_string().into()),
            AuthError::InvalidCredentials | AuthError::InvalidToken | AuthError::InvalidApiKey => {
                ApiError::Unauthorized
            }
            AuthError::EmailTaken | AuthError::MfaAlreadyEnabled => ApiError::Conflict,
            AuthError::InvalidMfaCode => ApiError::Unprocessable("doğrulama kodu geçersiz".into()),
            AuthError::MfaNotPending => {
                ApiError::Unprocessable("onay bekleyen TOTP kaydı yok".into())
            }
            AuthError::MfaNotEnabled => ApiError::Unprocessable("TOTP açık değil".into()),
            AuthError::UserNotFound | AuthError::PasskeyNotFound => ApiError::NotFound,
            AuthError::PasskeysDisabled => {
                ApiError::Unprocessable("passkey bu projede açık değil".into())
            }
            AuthError::PasskeyRejected(m) => {
                ApiError::Unprocessable(format!("passkey reddedildi: {m}").into())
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
