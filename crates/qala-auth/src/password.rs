//! Password policy (NIST SP 800-63B-4) and Argon2id.

use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use qala_types::secret::{ExposeSecret, SecretString};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::Semaphore;
use unicode_normalization::UnicodeNormalization;

use crate::blocklist;
use crate::error::AuthError;

pub const MIN_CHARS: usize = 15;
pub const MAX_CHARS: usize = 128;
/// Byte limit before NFC: bounds the work that goes to Argon2 and normalization.
const MAX_BYTES: usize = 1024;
/// 503 if an Argon2 permit cannot be acquired within this time.
const QUEUE_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("password must be at least {MIN_CHARS} characters")]
    TooShort,
    #[error("project passwords must be at least {0} characters")]
    ProjectMinimum(i32),
    #[error("password can be at most {MAX_CHARS} characters")]
    TooLong,
    #[error("password cannot contain control characters (line break, tab, null)")]
    ControlChar,
    #[error("this password is too common or predictable, choose another one")]
    Blocklisted,
}

/// A password normalized to NFC. Only this type is hashed.
#[derive(Debug)]
pub struct Password(SecretString);

impl Password {
    /// New password: the full policy, without context words.
    pub fn parse(raw: &str) -> Result<Self, PasswordError> {
        Self::parse_with(raw, &[])
    }

    /// New password: length, control characters and the blocklist; `context` holds
    /// account-specific words (the email address; its local part and domain are tried too).
    pub fn parse_with(raw: &str, context: &[&str]) -> Result<Self, PasswordError> {
        let pw = Self::for_login(raw)?;
        let s = pw.0.expose_secret();
        if s.chars().any(char::is_control) {
            return Err(PasswordError::ControlChar);
        }
        match s.chars().count() {
            n if n < MIN_CHARS => return Err(PasswordError::TooShort),
            n if n > MAX_CHARS => return Err(PasswordError::TooLong),
            _ => {}
        }
        if blocklist::is_blocked(s, context) {
            return Err(PasswordError::Blocklisted);
        }
        Ok(pw)
    }

    /// Project minimum applies after NFC normalization and cannot relax the base policy.
    pub(crate) fn for_project(raw: &str, email: &str, minimum: i32) -> Result<Self, PasswordError> {
        let pw = Self::parse_with(raw, &[email])?;
        if pw.0.expose_secret().chars().count() < usize::try_from(minimum).unwrap_or(MAX_CHARS) {
            return Err(PasswordError::ProjectMinimum(minimum));
        }
        Ok(pw)
    }

    /// At sign-in only size and NFC: if the policy is tightened later, old passwords still work.
    pub fn for_login(raw: &str) -> Result<Self, PasswordError> {
        if raw.len() > MAX_BYTES {
            return Err(PasswordError::TooLong);
        }
        Ok(Self(SecretString::from(raw.nfc().collect::<String>())))
    }
}

/// Argon2id (m=19 MiB, t=2, p=1). Concurrent hashes are limited by a semaphore: each takes
/// ~19 MiB.
#[derive(Debug, Clone)]
pub struct Hasher {
    sem: Arc<Semaphore>,
    /// Dummy digest verified for unknown users so the same time is spent.
    dummy: Arc<str>,
}

fn argon() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("fixed Argon2 parameters are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash_blocking(pw: &str) -> Result<String, AuthError> {
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| AuthError::Internal("failed to generate random salt"))?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| AuthError::Internal("salt"))?;
    Ok(argon()
        .hash_password(pw.as_bytes(), &salt)
        .map_err(|_| AuthError::Internal("argon2"))?
        .to_string())
}

impl Hasher {
    pub fn new(max_concurrent: usize) -> Result<Self, AuthError> {
        Ok(Self {
            sem: Arc::new(Semaphore::new(max_concurrent.max(1))),
            dummy: hash_blocking("qala-dummy-password-for-timing")?.into(),
        })
    }

    pub async fn hash(&self, pw: Password) -> Result<String, AuthError> {
        self.run(move || hash_blocking(pw.0.expose_secret()))
            .await?
    }

    /// If `stored` is `None`, the dummy digest is verified and `false` is returned.
    pub async fn verify(&self, pw: Password, stored: Option<String>) -> Result<bool, AuthError> {
        let found = stored.is_some();
        let phc = stored.unwrap_or_else(|| self.dummy.to_string());
        let ok = self
            .run(move || {
                PasswordHash::new(&phc).is_ok_and(|h| {
                    argon()
                        .verify_password(pw.0.expose_secret().as_bytes(), &h)
                        .is_ok()
                })
            })
            .await?;
        Ok(found && ok)
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, AuthError> {
        let permit = tokio::time::timeout(QUEUE_WAIT, self.sem.clone().acquire_owned())
            .await
            .map_err(|_| AuthError::Busy)?
            .map_err(|_| AuthError::Busy)?;
        // The permit lives with the task: even if the request is cancelled, it counts against
        // the limit until the hash finishes.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|_| AuthError::Internal("argon2 task panicked"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy() {
        assert_eq!(
            Password::parse("short").unwrap_err(),
            PasswordError::TooShort
        );
        assert!(Password::parse("cat sitting under a tree").is_ok());
        assert_eq!(
            Password::parse("long password with a\nline break").unwrap_err(),
            PasswordError::ControlChar
        );
        assert_eq!(
            Password::parse(&"a".repeat(129)).unwrap_err(),
            PasswordError::TooLong
        );
        assert_eq!(
            Password::parse("passwordpassword").unwrap_err(),
            PasswordError::Blocklisted
        );
        assert_eq!(
            Password::parse_with("alice.bob@example.com", &["alice.bob@example.com"]).unwrap_err(),
            PasswordError::Blocklisted
        );
        assert_eq!(
            Password::for_login(&"a".repeat(1025)).unwrap_err(),
            PasswordError::TooLong
        );
        // 14 code points, but more than 15 bytes / chars when decomposed: counted after NFC
        let decomposed = "e\u{301}".repeat(14);
        assert_eq!(
            Password::parse(&decomposed).unwrap_err(),
            PasswordError::TooShort
        );
    }

    #[tokio::test]
    async fn hash_and_verify() {
        let h = Hasher::new(2).unwrap();
        let phc = h
            .hash(Password::parse("orange kettle hums softly").unwrap())
            .await
            .unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        let ok = |s: &str| Password::for_login(s).unwrap();
        assert!(
            h.verify(ok("orange kettle hums softly"), Some(phc.clone()))
                .await
                .unwrap()
        );
        assert!(
            !h.verify(ok("orange kettle hums loudly"), Some(phc))
                .await
                .unwrap()
        );
        assert!(
            !h.verify(ok("qala-dummy-password-for-timing"), None)
                .await
                .unwrap()
        );
        // NFC: a password set with a decomposed "é" verifies with a precomposed "é"
        let phc = h
            .hash(Password::parse("cafe\u{301} de flore and croissant").unwrap())
            .await
            .unwrap();
        assert!(
            h.verify(ok("café de flore and croissant"), Some(phc))
                .await
                .unwrap()
        );
    }
}
