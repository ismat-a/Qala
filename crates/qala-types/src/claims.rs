//! Doğrulanmış JWT claim'leri. `role` claim'i hiçbir tipte yoktur: rol, anahtar
//! türünden ve oturumdan türetilir.

use std::fmt;

use crate::ids::{ProjectId, UserId};

/// Unix zamanı (saniye).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(i64);

impl UnixTime {
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs)
    }

    pub const fn as_secs(self) -> i64 {
        self.0
    }
}

/// JWT imza anahtarı kimliği (`kid`): 1–64 karakter, `[A-Za-z0-9_-]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyId(Box<str>);

impl KeyId {
    pub fn parse(kid: &str) -> Option<Self> {
        let ok = (1..=64).contains(&kid.len())
            && kid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        ok.then(|| Self(kid.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// İmzası, `iss`/`aud`'u (isteğin projesi) ve süresi doğrulanmış token.
/// `Ctx<Authed>` yalnızca bundan kurulur; proje eşleşmesi tek yerde denetlenir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    project: ProjectId,
    sub: UserId,
    tv: u32,
    kid: KeyId,
    exp: UnixTime,
}

impl VerifiedClaims {
    /// **Yalnızca `qala-auth` JWT doğrulayıcısı çağırır** (`qala-it` testi denetler),
    /// imza, `iss`, `aud == project`, `kid` ve `exp` kontrollerinden sonra.
    pub fn from_verified_jwt(
        project: ProjectId,
        sub: UserId,
        tv: u32,
        kid: KeyId,
        exp: UnixTime,
    ) -> Self {
        Self {
            project,
            sub,
            tv,
            kid,
            exp,
        }
    }

    pub fn project(&self) -> ProjectId {
        self.project
    }
    pub fn sub(&self) -> UserId {
        self.sub
    }
    /// Token sürümü: şifre değişimi, ban ve "tüm oturumlardan çık" artırır.
    pub fn tv(&self) -> u32 {
        self.tv
    }
    pub fn kid(&self) -> &KeyId {
        &self.kid
    }
    pub fn exp(&self) -> UnixTime {
        self.exp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_id_validation() {
        assert!(KeyId::parse("2026-11_a").is_some());
        assert!(KeyId::parse("").is_none());
        assert!(KeyId::parse(&"k".repeat(65)).is_none());
        assert!(KeyId::parse("../etc").is_none());
        assert!(KeyId::parse("a b").is_none());
    }
}
