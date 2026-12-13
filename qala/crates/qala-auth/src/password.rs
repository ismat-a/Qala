//! Parola politikası (NIST SP 800-63B-4) ve Argon2id.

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
/// NFC'den önce bayt sınırı: Argon2'ye ve normalizasyona giden işi sınırlar.
const MAX_BYTES: usize = 1024;
/// Argon2 izni bu sürede alınamazsa 503.
const QUEUE_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("parola en az {MIN_CHARS} karakter olmalı")]
    TooShort,
    #[error("parola en fazla {MAX_CHARS} karakter olabilir")]
    TooLong,
    #[error("parola kontrol karakteri (satır sonu, sekme, null) içeremez")]
    ControlChar,
    #[error("bu parola çok yaygın veya tahmin edilebilir, başka bir tane seçin")]
    Blocklisted,
}

/// NFC'ye normalleştirilmiş parola. Yalnızca bu tip hash'lenir.
#[derive(Debug)]
pub struct Password(SecretString);

impl Password {
    /// Yeni parola: politikanın tamamı, bağlam kelimesi olmadan.
    pub fn parse(raw: &str) -> Result<Self, PasswordError> {
        Self::parse_with(raw, &[])
    }

    /// Yeni parola: uzunluk, kontrol karakteri ve kara liste; `context` hesaba özel kelimeler
    /// (e-posta adresi; yerel kısmı ve alan adı da denenir).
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

    /// Girişte yalnızca boyut ve NFC: politika sonradan sıkılaşırsa eski parolalar yine girer.
    pub fn for_login(raw: &str) -> Result<Self, PasswordError> {
        if raw.len() > MAX_BYTES {
            return Err(PasswordError::TooLong);
        }
        Ok(Self(SecretString::from(raw.nfc().collect::<String>())))
    }
}

/// Argon2id (m=19 MiB, t=2, p=1). Eşzamanlı hesap sayısı semaforla sınırlı: her biri ~19 MiB.
#[derive(Debug, Clone)]
pub struct Hasher {
    sem: Arc<Semaphore>,
    /// Olmayan kullanıcıda da aynı süre harcansın diye doğrulanan sahte özet.
    dummy: Arc<str>,
}

fn argon() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("sabit Argon2 parametreleri geçerli");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash_blocking(pw: &str) -> Result<String, AuthError> {
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| AuthError::Internal("rastgele tuz üretilemedi"))?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| AuthError::Internal("tuz"))?;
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

    /// `stored` yoksa sahte özet doğrulanır ve `false` döner.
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
        // İzin görevle birlikte yaşar: istek iptal edilse de hash bitene kadar sınırdan düşmez.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|_| AuthError::Internal("argon2 görevi düştü"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy() {
        assert_eq!(
            Password::parse("kısa").unwrap_err(),
            PasswordError::TooShort
        );
        assert!(Password::parse("ağaç altında oturan kedi").is_ok());
        assert_eq!(
            Password::parse("satır\nsonu olan uzun parola").unwrap_err(),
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
            Password::parse_with("ali.veli@ornek.com", &["ali.veli@ornek.com"]).unwrap_err(),
            PasswordError::Blocklisted
        );
        assert_eq!(
            Password::for_login(&"a".repeat(1025)).unwrap_err(),
            PasswordError::TooLong
        );
        // 14 kod noktası, ama ayrışık biçimde 15'ten fazla bayt / char: NFC sonrası sayılır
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
            .hash(Password::parse("doğru at pil zımba").unwrap())
            .await
            .unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        let ok = |s: &str| Password::for_login(s).unwrap();
        assert!(
            h.verify(ok("doğru at pil zımba"), Some(phc.clone()))
                .await
                .unwrap()
        );
        assert!(
            !h.verify(ok("yanlış at pil zımba"), Some(phc))
                .await
                .unwrap()
        );
        assert!(
            !h.verify(ok("qala-dummy-password-for-timing"), None)
                .await
                .unwrap()
        );
        // NFC: ayrışık "é" ile kurulan parola birleşik "é" ile doğrulanır
        let phc = h
            .hash(Password::parse("cafe\u{301} de flore ve kruvasan").unwrap())
            .await
            .unwrap();
        assert!(
            h.verify(ok("café de flore ve kruvasan"), Some(phc))
                .await
                .unwrap()
        );
    }
}
