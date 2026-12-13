//! API keys. Only the SHA-256 digest is stored; the raw value is seen once, at generation.
//!
//! - **Publishable (`pk`):** may live in the browser; identifies the project and grants the
//!   `anon` role.
//! - **Secret (`sk`):** server-side only; grants the `service` role (BYPASSRLS).
//!
//! Format (Y13):
//! `qala_<pk|sk>_v1_<project>_<base62(24 bytes), 33 chars>_<crc32, base62 6 chars>`.
//! The project id is parsed without touching the database; thanks to the CRC32, scanners
//! (`qala secrets scan`, GitHub secret scanning) discard random strings and verify real keys
//! offline. Legacy `qala_pk_<project>_<base64url>` keys remain valid.

use std::time::Duration;

use qala_db::{ApiKeyInfo, MetaDb};
use qala_types::secret::{ExposeSecret, SecretString, TokenHash};
use qala_types::{ApiKeyId, ProjectId};
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::AuthError;

const LEGACY_PK: &str = "qala_pk_";
const RANDOM_BYTES: usize = 24;
/// base62(24 bytes): 62^33 > 2^192.
const RANDOM_CHARS: usize = 33;
/// base62(u32): 62^6 > 2^32.
const CRC_CHARS: usize = 6;
/// Longest extra lifetime of the old key during rotation.
pub const MAX_ROTATION_OVERLAP: Duration = Duration::from_secs(24 * 3600);

/// Key type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyKind {
    Publishable,
    Secret,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Publishable => "pk",
            Self::Secret => "sk",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pk" => Some(Self::Publishable),
            "sk" => Some(Self::Secret),
            _ => None,
        }
    }
}

/// The part of a well-formed key that is parsed offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed {
    pub kind: KeyKind,
    pub project: ProjectId,
}

/// Generates a new key and writes its digest to meta; the raw value is returned only here, once.
/// `ttl`: if given, the key becomes invalid after this duration.
pub async fn create(
    meta: &MetaDb,
    project: ProjectId,
    kind: KeyKind,
    ttl: Option<Duration>,
) -> Result<(ApiKeyId, SecretString), AuthError> {
    let key = generate(project, kind)?;
    let id = meta
        .insert_api_key(project, kind.as_str(), &TokenHash::of(&key), ttl)
        .await?;
    Ok((id, key))
}

/// Revokes the key; `false` if it is unknown or already revoked. Running servers drop the
/// cached entry after at most `API_KEY_TTL`.
pub async fn revoke(meta: &MetaDb, key: &SecretString) -> Result<bool, AuthError> {
    Ok(meta.revoke_api_key(&TokenHash::of(key)).await?)
}

/// Generates a new key for the same project and type; the old key stays valid for `overlap`
/// (at most 24 hours) and then expires on its own. `None` if the old key is unknown, revoked or
/// expired.
pub async fn rotate(
    meta: &MetaDb,
    old: &SecretString,
    overlap: Duration,
) -> Result<Option<(ApiKeyId, SecretString)>, AuthError> {
    let Some(p) = parse(old.expose_secret()) else {
        return Ok(None);
    };
    let new = generate(p.project, p.kind)?;
    let overlap = overlap.min(MAX_ROTATION_OVERLAP);
    Ok(meta
        .rotate_api_key(&TokenHash::of(old), &TokenHash::of(&new), overlap)
        .await?
        .map(|id| (id, new)))
}

/// The project's keys (including revoked ones).
pub async fn list(meta: &MetaDb, project: ProjectId) -> Result<Vec<ApiKeyInfo>, AuthError> {
    Ok(meta.list_api_keys(project).await?)
}

pub fn generate(project: ProjectId, kind: KeyKind) -> Result<SecretString, AuthError> {
    let mut b = [0u8; RANDOM_BYTES];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| AuthError::Internal("failed to generate random key"))?;
    let body = format!(
        "qala_{}_v1_{}_{}",
        kind.as_str(),
        project.get(),
        base62(&b, RANDOM_CHARS)
    );
    let crc = base62(&crc32(body.as_bytes()).to_be_bytes(), CRC_CHARS);
    b.fill(0);
    Ok(SecretString::from(format!("{body}_{crc}")))
}

/// The key's type and project; `None` if the format or checksum is wrong.
pub fn parse(key: &str) -> Option<Parsed> {
    if let Some(rest) = key.strip_prefix("qala_") {
        let (kind, rest) = rest.split_once('_')?;
        if let Some(rest) = rest.strip_prefix("v1_") {
            let kind = KeyKind::parse(kind)?;
            let (id, rest) = rest.split_once('_')?;
            let (random, crc) = rest.split_once('_')?;
            if random.len() != RANDOM_CHARS
                || crc.len() != CRC_CHARS
                || !random.bytes().all(|b| b.is_ascii_alphanumeric())
                || !digits(id)
            {
                return None;
            }
            let body = &key[..key.len() - CRC_CHARS - 1];
            if base62(&crc32(body.as_bytes()).to_be_bytes(), CRC_CHARS) != crc {
                return None;
            }
            let project = ProjectId::new(id.parse().ok()?)?;
            return Some(Parsed { kind, project });
        }
    }
    // Legacy format: `qala_pk_<project>_<base64url(24 bytes)>`
    let (id, secret) = key.strip_prefix(LEGACY_PK)?.split_once('_')?;
    if secret.len() != 32 || !digits(id) {
        return None;
    }
    let project = ProjectId::new(id.parse().ok()?)?;
    Some(Parsed {
        kind: KeyKind::Publishable,
        project,
    })
}

/// The project written in the key; `None` if the format is wrong. Rejects the wrong project
/// without touching the database.
pub fn project_of(key: &str) -> Option<ProjectId> {
    parse(key).map(|p| p.project)
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// base62 of a big number, left-padded with `0` to `width` characters.
fn base62(bytes: &[u8], width: usize) -> String {
    let mut n = bytes.to_vec();
    let mut out = Vec::with_capacity(width);
    while n.iter().any(|&b| b != 0) {
        let mut rem = 0u32;
        for b in &mut n {
            let cur = (rem << 8) | u32::from(*b);
            *b = (cur / 62) as u8;
            rem = cur % 62;
        }
        out.push(ALPHABET[rem as usize]);
    }
    while out.len() < width {
        out.push(b'0');
    }
    out.reverse();
    String::from_utf8(out).expect("alphabet is ASCII")
}

/// CRC-32 (IEEE 802.3, same as zlib / PNG).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// v1 keys found in the text (those with a valid checksum): `(byte offset, type, project)`.
pub fn find_keys(text: &str) -> Vec<(usize, Parsed)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find("qala_") {
        let start = from + i;
        let end = text[start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(text.len(), |e| start + e);
        if let Some(p) = parse(&text[start..end]).filter(|_| text[start..end].contains("_v1_")) {
            out.push((start, p));
        }
        from = start + 5;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn base62_is_fixed_width_and_ordered() {
        assert_eq!(base62(&[0], 3), "000");
        assert_eq!(base62(&[61], 1), "z");
        assert_eq!(base62(&[0, 62], 2), "10");
        assert_eq!(base62(&[0xff; 4], CRC_CHARS).len(), CRC_CHARS);
        assert_eq!(base62(&[0xff; 24], RANDOM_CHARS).len(), RANDOM_CHARS);
    }

    #[test]
    fn format_roundtrip() {
        let p = ProjectId::new(42).unwrap();
        for kind in [KeyKind::Publishable, KeyKind::Secret] {
            let k = generate(p, kind).unwrap();
            let s = k.expose_secret();
            assert!(
                s.starts_with(&format!("qala_{}_v1_42_", kind.as_str())),
                "{s}"
            );
            assert_eq!(parse(s), Some(Parsed { kind, project: p }));
            // changing a single character breaks the checksum
            let mut bad = s.to_owned().into_bytes();
            let i = bad.len() - 10;
            bad[i] = if bad[i] == b'a' { b'b' } else { b'a' };
            assert_eq!(parse(std::str::from_utf8(&bad).unwrap()), None);
        }
        // legacy pk format
        assert_eq!(
            project_of("qala_pk_42_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            Some(p)
        );
        for bad in [
            "qala_pk_42_short",
            "qala_sk_42_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "qala_pk_0_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "qala_pk_+4_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "qala_xk_v1_42_000000000000000000000000000000000_000000",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn scanner_finds_real_keys_only() {
        let p = ProjectId::new(7).unwrap();
        let sk = generate(p, KeyKind::Secret).unwrap();
        let text = format!(
            "const KEY = \"{}\";\nqala_sk_v1_7_{}_AAAAAA\n",
            sk.expose_secret(),
            "x".repeat(RANDOM_CHARS)
        );
        let found = find_keys(&text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.kind, KeyKind::Secret);
        assert_eq!(found[0].0, 13);
    }

    #[test]
    fn random_corpus_has_no_false_positives() {
        // 1 MB of random "key-shaped" strings: the CRC rejects them
        // (expected false positives ~2^-32 * attempts).
        let rng = SystemRandom::new();
        let mut buf = [0u8; RANDOM_BYTES + 4];
        let mut hits = 0;
        for _ in 0..(1 << 20) / 64 {
            rng.fill(&mut buf).unwrap();
            let s = format!(
                "qala_sk_v1_9_{}_{}",
                base62(&buf[..RANDOM_BYTES], RANDOM_CHARS),
                base62(&buf[RANDOM_BYTES..], CRC_CHARS)
            );
            hits += usize::from(parse(&s).is_some());
        }
        assert_eq!(hits, 0);
    }
}
