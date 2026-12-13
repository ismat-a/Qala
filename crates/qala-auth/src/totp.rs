//! TOTP (RFC 6238; HMAC-SHA1, 6 digits, 30 s): the common setting of authenticator apps (Google
//! Authenticator, 1Password, Aegis …). To tolerate clock drift, the previous and the next step
//! are accepted too; `qala_meta` prevents accepting the same step twice.
//!
//! Recovery codes and the second-factor token are also generated here.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qala_types::secret::{ExposeSecret, SecretString, TokenHash};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::AuthError;

/// Secret length (the 160 bits recommended by RFC 4226).
pub const SECRET_LEN: usize = 20;
pub const PERIOD_SECS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Number of steps accepted in each direction.
pub const SKEW_STEPS: i64 = 1;
/// Number of recovery codes issued on confirmation.
pub const RECOVERY_CODES: usize = 10;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// TOTP secret; zeroed on drop.
pub struct TotpSecret(Vec<u8>);

impl TotpSecret {
    pub fn generate() -> Result<Self, AuthError> {
        let mut b = vec![0u8; SECRET_LEN];
        random(&mut b)?;
        Ok(Self(b))
    }

    pub fn from_bytes(b: Vec<u8>) -> Self {
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// From Base32 text (spaces and lowercase are accepted).
    pub fn from_base32(s: &str) -> Option<Self> {
        let mut out = Vec::with_capacity(s.len() * 5 / 8);
        let (mut buf, mut bits) = (0u32, 0u32);
        for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
            let v = BASE32.iter().position(|&x| x == c.to_ascii_uppercase())?;
            buf = (buf << 5) | u32::try_from(v).ok()?;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((buf >> bits) & 0xff).ok()?);
            }
        }
        (!out.is_empty()).then_some(Self(out))
    }

    /// The code at `unix_secs` (what the app would show).
    pub fn code(&self, unix_secs: i64) -> String {
        format!("{:06}", self.code_at(unix_secs.div_euclid(PERIOD_SECS)))
    }

    /// The form to type into the app by hand (Base32, unpadded).
    pub fn base32(&self) -> String {
        base32(&self.0)
    }

    /// The `otpauth://` URI (QR code content).
    pub fn uri(&self, issuer: &str, account: &str) -> String {
        let label = format!("{}:{}", pct(issuer), pct(account));
        format!(
            "otpauth://totp/{label}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={PERIOD_SECS}",
            self.base32(),
            pct(issuer)
        )
    }

    fn code_at(&self, step: i64) -> u32 {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.0);
        let tag = hmac::sign(&key, &step.to_be_bytes());
        let h = tag.as_ref();
        let off = usize::from(h[h.len() - 1] & 0x0f);
        let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
        bin % 10u32.pow(DIGITS)
    }

    /// The matching step if the code is valid at `unix_secs`. A malformed code gives `None`.
    pub fn verify(&self, code: &str, unix_secs: i64) -> Option<i64> {
        let code = code.trim();
        if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let want: u32 = code.parse().ok()?;
        let now = unix_secs.div_euclid(PERIOD_SECS);
        let mut found = None;
        // The whole window is computed every time, so timing does not depend on the matching step.
        for step in (now - SKEW_STEPS..=now + SKEW_STEPS).rev() {
            if step >= 0 && self.code_at(step) == want {
                found = Some(step);
            }
        }
        found
    }
}

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecret(..)")
    }
}

impl Drop for TotpSecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Second-factor token: `qala_mfa_<base64url(32 bytes)>`; only its digest is stored.
pub fn challenge_token() -> Result<SecretString, AuthError> {
    let mut b = [0u8; 32];
    random(&mut b)?;
    Ok(SecretString::from(format!(
        "qala_mfa_{}",
        URL_SAFE_NO_PAD.encode(b)
    )))
}

/// Recovery codes in the form `xxxxx-xxxxx` (50 bits).
pub fn recovery_codes() -> Result<Vec<SecretString>, AuthError> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut b = [0u8; 10];
            random(&mut b)?;
            let s: String = b
                .iter()
                .map(|x| char::from(BASE32[usize::from(x & 31)]).to_ascii_lowercase())
                .collect();
            Ok(SecretString::from(format!("{}-{}", &s[..5], &s[5..])))
        })
        .collect()
}

/// The stored digest of a recovery code; case, spaces and dashes do not matter.
/// `None` if it does not look like a recovery code.
pub fn recovery_hash(code: &str) -> Option<TokenHash> {
    let norm: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let ok = norm.len() == 10
        && norm
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
    ok.then(|| TokenHash::of(&SecretString::from(norm)))
}

/// Digest of a recovery code (a generated code is always well-formed).
pub fn hash_recovery(code: &SecretString) -> Result<TokenHash, AuthError> {
    recovery_hash(code.expose_secret()).ok_or(AuthError::Internal("recovery code format"))
}

fn random(b: &mut [u8]) -> Result<(), AuthError> {
    SystemRandom::new()
        .fill(b)
        .map_err(|_| AuthError::Internal("failed to generate random value"))
}

fn base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Percent-encoding for the `otpauth` label (RFC 3986 unreserved characters are kept).
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'@') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc() -> TotpSecret {
        TotpSecret::from_bytes(b"12345678901234567890".to_vec())
    }

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 Appendix B, SHA1; the last 6 digits of the 8-digit values.
        for (t, code) in [
            (59, 287_082),
            (1_111_111_109, 81_804),
            (1_111_111_111, 50_471),
            (1_234_567_890, 5_924),
            (2_000_000_000, 279_037),
        ] {
            assert_eq!(rfc().code_at(t / PERIOD_SECS), code, "t={t}");
        }
    }

    #[test]
    fn verify_window() {
        let s = rfc();
        let t = 1_234_567_890;
        let code = format!("{:06}", s.code_at(t / PERIOD_SECS));
        assert_eq!(s.verify(&code, t), Some(t / PERIOD_SECS));
        assert_eq!(s.verify(&code, t + PERIOD_SECS), Some(t / PERIOD_SECS));
        assert_eq!(s.verify(&code, t - PERIOD_SECS), Some(t / PERIOD_SECS));
        assert_eq!(s.verify(&code, t + 3 * PERIOD_SECS), None);
        assert_eq!(s.verify(" 005924 ", t), Some(t / PERIOD_SECS));
        for bad in ["", "5924", "0059245", "00592a", "-05924"] {
            assert_eq!(s.verify(bad, t), None, "{bad:?}");
        }
    }

    #[test]
    fn base32_and_uri() {
        assert_eq!(
            base32(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        let back = TotpSecret::from_base32("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(back.as_bytes(), b"12345678901234567890");
        assert_eq!(back.code(59), "287082");
        assert!(TotpSecret::from_base32("GEZ1").is_none());
        let uri = rfc().uri("Qala p1", "alice@example.com");
        assert!(uri.starts_with("otpauth://totp/Qala%20p1:alice@example.com?secret=GEZDG"));
        assert!(uri.contains("&issuer=Qala%20p1&"));
    }

    #[test]
    fn recovery_codes_shape() {
        let codes = recovery_codes().unwrap();
        assert_eq!(codes.len(), RECOVERY_CODES);
        for c in &codes {
            let s = c.expose_secret();
            assert_eq!(s.len(), 11);
            assert_eq!(&s[5..6], "-");
            let h = hash_recovery(c).unwrap();
            assert_eq!(recovery_hash(&s.to_uppercase().replace('-', " ")), Some(h));
        }
        assert!(recovery_hash("short").is_none());
        assert!(recovery_hash("abcde-fghi1").is_none());
        assert!(
            challenge_token()
                .unwrap()
                .expose_secret()
                .starts_with("qala_mfa_")
        );
    }
}
