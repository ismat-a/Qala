//! Gizli değerler. Ham token yalnızca `SecretString` içinde taşınır (`Debug` → `[REDACTED]`,
//! `Serialize` yok, düşerken sıfırlanır); veritabanına yalnızca [`TokenHash`] yazılır.

use std::fmt;

pub use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

/// Token'ın SHA-256 özeti. Ham token'ı saklayan kod bu tipe ihtiyaç duyduğu için derlenmez.
///
/// Token'lar yüksek entropili rastgele değerlerdir; tuzsuz SHA-256 yeterlidir
/// (parolalar için Argon2id kullanılır, bu tip değil).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    pub fn of(token: &SecretString) -> Self {
        Self(Sha256::digest(token.expose_secret().as_bytes()).into())
    }

    /// Veritabanından okunan özet için.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Özet gizli değildir ama logda kısaltılır.
impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenHash(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_sha256() {
        let h = TokenHash::of(&SecretString::from("abc"));
        // SHA-256("abc") = ba7816bf...
        assert_eq!(&h.as_bytes()[..4], &[0xba, 0x78, 0x16, 0xbf]);
        assert_eq!(format!("{h:?}"), "TokenHash(ba7816bf…)");
    }

    #[test]
    fn secret_debug_is_redacted() {
        let s = SecretString::from("qala_sk_çok-gizli");
        assert!(!format!("{s:?}").contains("gizli"));
    }
}
