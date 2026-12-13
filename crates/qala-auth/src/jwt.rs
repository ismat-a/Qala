//! Access token: EdDSA (Ed25519) only, `kid` required, `aud` = project.
//!
//! Only one algorithm is accepted, so `alg: none` / algorithm confusion attacks are
//! structurally impossible. The crypto lives in `ring`; this module only has the JWS
//! compact format.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qala_types::{KeyId, ProjectId, UnixTime, UserId, VerifiedClaims};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AuthError;

/// Access token lifetime (seconds).
pub const ACCESS_TTL_SECS: i64 = 15 * 60;
const MAX_TOKEN_LEN: usize = 4096;

#[derive(Serialize, Deserialize)]
struct Header<'a> {
    alg: &'a str,
    typ: &'a str,
    kid: &'a str,
}

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: Uuid,
    iat: i64,
    exp: i64,
    tv: u32,
}

// shortcut: iss does not contain the server address; once external JWKS verification lands
// (end of Phase 1) it becomes `https://<host>/p/<id>`.
fn issuer(project: ProjectId) -> String {
    format!("qala/p/{}", project.get())
}

/// The project's signing key.
#[derive(Debug)]
pub struct SigningKey {
    kid: KeyId,
    pair: Ed25519KeyPair,
}

impl SigningKey {
    /// New key: `(kid, PKCS#8)`. The PKCS#8 is envelope-encrypted and written to meta.
    pub fn generate() -> Result<(KeyId, Vec<u8>), AuthError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| AuthError::Internal("failed to generate Ed25519 key"))?;
        let mut kid = [0u8; 9];
        rng.fill(&mut kid)
            .map_err(|_| AuthError::Internal("failed to generate random kid"))?;
        let kid = KeyId::parse(&URL_SAFE_NO_PAD.encode(kid)).ok_or(AuthError::Internal("kid"))?;
        Ok((kid, pkcs8.as_ref().to_vec()))
    }

    pub fn from_pkcs8(kid: KeyId, pkcs8: &[u8]) -> Result<Self, AuthError> {
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| AuthError::Internal("failed to read signing key"))?;
        Ok(Self { kid, pair })
    }

    pub fn kid(&self) -> &KeyId {
        &self.kid
    }

    /// Public key in JWK (RFC 8037) form: external services verify tokens with it.
    pub fn public_jwk(&self) -> serde_json::Value {
        serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref()),
            "kid": self.kid.as_str(),
            "alg": "EdDSA",
            "use": "sig",
        })
    }

    pub fn issue(&self, project: ProjectId, user: UserId, tv: u32, now: UnixTime) -> String {
        let header = Header {
            alg: "EdDSA",
            typ: "JWT",
            kid: self.kid.as_str(),
        };
        let claims = Claims {
            iss: issuer(project),
            aud: project.to_string(),
            sub: *user.as_uuid(),
            iat: now.as_secs(),
            exp: now.as_secs() + ACCESS_TTL_SECS,
            tv,
        };
        let input = format!("{}.{}", b64_json(&header), b64_json(&claims));
        let sig = URL_SAFE_NO_PAD.encode(self.pair.sign(input.as_bytes()));
        format!("{input}.{sig}")
    }

    /// Checks the signature, `alg`, `kid`, `iss`, `aud == project` and `exp`.
    pub fn verify(
        &self,
        token: &str,
        project: ProjectId,
        now: UnixTime,
    ) -> Result<VerifiedClaims, AuthError> {
        let bad = || AuthError::InvalidToken;
        if token.len() > MAX_TOKEN_LEN {
            return Err(bad());
        }
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        let header_bytes = URL_SAFE_NO_PAD.decode(h).map_err(|_| bad())?;
        let header: Header = serde_json::from_slice(&header_bytes).map_err(|_| bad())?;
        if header.alg != "EdDSA" || header.kid != self.kid.as_str() {
            return Err(bad());
        }
        let sig = URL_SAFE_NO_PAD.decode(s).map_err(|_| bad())?;
        let input_len = h.len() + 1 + p.len();
        UnparsedPublicKey::new(&ED25519, self.pair.public_key().as_ref())
            .verify(&token.as_bytes()[..input_len], &sig)
            .map_err(|_| bad())?;
        let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).map_err(|_| bad())?)
            .map_err(|_| bad())?;
        if claims.iss != issuer(project)
            || claims.aud != project.to_string()
            || claims.exp <= now.as_secs()
        {
            return Err(bad());
        }
        Ok(VerifiedClaims::from_verified_jwt(
            project,
            UserId::from_uuid(claims.sub),
            claims.tv,
            self.kid.clone(),
            UnixTime::from_secs(claims.exp),
        ))
    }
}

fn b64_json(v: &impl Serialize) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).expect("fixed struct serializes to JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        let (kid, pkcs8) = SigningKey::generate().unwrap();
        SigningKey::from_pkcs8(kid, &pkcs8).unwrap()
    }

    fn pid(n: i64) -> ProjectId {
        ProjectId::new(n).unwrap()
    }

    const NOW: UnixTime = UnixTime::from_secs(1_800_000_000);

    #[test]
    fn roundtrip() {
        let k = key();
        let user = UserId::from_uuid(Uuid::from_u128(7));
        let t = k.issue(pid(1), user, 3, NOW);
        let c = k.verify(&t, pid(1), NOW).unwrap();
        assert_eq!((c.project(), c.sub(), c.tv()), (pid(1), user, 3));
        assert_eq!(c.exp().as_secs(), NOW.as_secs() + ACCESS_TTL_SECS);
    }

    #[test]
    fn rejects_other_project_expiry_tampering_and_other_algs() {
        let k = key();
        let t = k.issue(pid(1), UserId::from_uuid(Uuid::nil()), 0, NOW);
        assert!(k.verify(&t, pid(2), NOW).is_err());
        let later = UnixTime::from_secs(NOW.as_secs() + ACCESS_TTL_SECS);
        assert!(k.verify(&t, pid(1), later).is_err());
        // signature from another key
        assert!(key().verify(&t, pid(1), NOW).is_err());

        let (h, rest) = t.split_once('.').unwrap();
        let (p, s) = rest.split_once('.').unwrap();
        // the signature fails if the payload changes
        let mut claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap();
        claims["sub"] = Uuid::from_u128(9).to_string().into();
        let forged = format!("{h}.{}.{s}", b64_json(&claims));
        assert!(k.verify(&forged, pid(1), NOW).is_err());
        // alg: none, unsigned
        let none = b64_json(&serde_json::json!({"alg": "none", "kid": k.kid().as_str()}));
        assert!(k.verify(&format!("{none}.{p}."), pid(1), NOW).is_err());
        assert!(k.verify(&format!("{h}.{p}"), pid(1), NOW).is_err());
        assert!(k.verify(&format!("{t}.x"), pid(1), NOW).is_err());
    }

    #[test]
    fn public_jwk_verifies_issued_tokens() {
        let k = key();
        let jwk = k.public_jwk();
        assert_eq!(jwk["kty"], "OKP");
        assert_eq!(jwk["crv"], "Ed25519");
        assert_eq!(jwk["kid"], k.kid().as_str());
        let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
        assert_eq!(x.len(), 32);
        let project = ProjectId::new(7).unwrap();
        let t = k.issue(
            project,
            UserId::from_uuid(Uuid::nil()),
            0,
            UnixTime::from_secs(1),
        );
        let (input, sig) = t.rsplit_once('.').unwrap();
        UnparsedPublicKey::new(&ED25519, &x)
            .verify(input.as_bytes(), &URL_SAFE_NO_PAD.decode(sig).unwrap())
            .unwrap();
    }
}
