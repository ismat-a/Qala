//! Refresh token: `qala_rt_<base64url(32 bayt)>`, opak. Saklanan tek şey SHA-256 özetidir;
//! proje, istek yolundan ve `apikey`'den bellidir, token'a gömülmez.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qala_types::secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::AuthError;

/// Refresh token ömrü.
pub const REFRESH_TTL_SECS: i64 = 30 * 24 * 3600;

pub fn generate() -> Result<SecretString, AuthError> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| AuthError::Internal("rastgele token üretilemedi"))?;
    Ok(SecretString::from(format!(
        "qala_rt_{}",
        URL_SAFE_NO_PAD.encode(b)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qala_types::secret::ExposeSecret;

    #[test]
    fn unique_and_prefixed() {
        let (a, b) = (generate().unwrap(), generate().unwrap());
        assert!(a.expose_secret().starts_with("qala_rt_"));
        assert_ne!(a.expose_secret(), b.expose_secret());
    }
}
