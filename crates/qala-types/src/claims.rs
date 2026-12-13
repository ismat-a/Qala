//! Verified JWT claims. No type has a `role` claim: the role is derived from the key
//! type and the session.

use std::fmt;

use crate::ids::{ProjectId, UserId};

/// Unix time (seconds).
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

/// JWT signing key id (`kid`): 1 to 64 characters, `[A-Za-z0-9_-]`.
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

/// A token whose signature, `iss`/`aud` (the request's project) and expiry have been verified.
/// `Ctx<Authed>` is built only from this, so the project match is checked in one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    project: ProjectId,
    sub: UserId,
    tv: u32,
    kid: KeyId,
    exp: UnixTime,
}

impl VerifiedClaims {
    /// **Called only by the `qala-auth` JWT verifier** (checked by a `qala-it` test),
    /// after the signature, `iss`, `aud == project`, `kid` and `exp` checks.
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
    /// Token version: bumped by a password change, a ban and "sign out of all sessions".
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
