//! Secret values. A raw token is only carried inside `SecretString` (`Debug` → `[REDACTED]`,
//! no `Serialize`, zeroed on drop); only a [`TokenHash`] is written to the database.

use std::fmt;

pub use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

/// SHA-256 digest of a token. Code that would store the raw token does not compile, because it
/// needs this type.
///
/// Tokens are high-entropy random values, so unsalted SHA-256 is enough
/// (passwords use Argon2id, not this type).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    pub fn of(token: &SecretString) -> Self {
        Self(Sha256::digest(token.expose_secret().as_bytes()).into())
    }

    /// For a digest read from the database.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The digest is not secret, but it is shortened in logs.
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
        let s = SecretString::from("qala_sk_very-private");
        assert!(!format!("{s:?}").contains("private"));
    }
}
