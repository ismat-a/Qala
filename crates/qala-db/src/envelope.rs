//! Envelope encryption (AES-256-GCM): a per-project data key (DEK) is wrapped with the master
//! key, and project secrets are encrypted with the DEK. Master key rotation only rewraps the DEK
//! ([`MasterKeys::rewrap`]); the secret itself (the ciphertext) does not change.
//!
//! Master keys are kept in a key ring ([`MasterKeys`]): new secrets are wrapped only with the
//! active (highest version) key, and older versions stay loaded only for decryption.
//!
//! Every encrypted value has the form `nonce (12) || ciphertext || tag (16)`. The AAD binds the
//! value to the project id, its purpose and (for the DEK) the master key version: a project's
//! row copied into another project does not decrypt.
//!
//! `ring` is used: it is already in the tree through rustls, so no separate crypto crate is
//! added.

use std::fmt;

use qala_types::ProjectId;
use qala_types::secret::{ExposeSecret, SecretString};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

pub const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// Wrong key, tampered data or wrong AAD. Details are deliberately left out.
    #[error("encrypted value could not be decrypted")]
    Open,
    #[error("encryption failed")]
    Seal,
    /// The row's master key version is not in the ring; `active` is the active version.
    #[error("master key version {stored} is not loaded (active: {active})")]
    UnknownMasterKey { stored: i16, active: i16 },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyRingError {
    #[error("no master key")]
    Empty,
    #[error("master key version must be positive: {0}")]
    InvalidId(i16),
    #[error("master key version {0} loaded twice")]
    DuplicateId(i16),
    /// The same key loaded under two versions: rotation would change nothing.
    #[error("master key versions {0} and {1} are the same")]
    SameKey(i16, i16),
}

/// Master key. Loaded only from an environment variable / file (bootstrap setting).
pub struct MasterKey {
    id: i16,
    key: LessSafeKey,
    /// SHA-256 digest of the key, to catch the same key loaded under two versions.
    fingerprint: [u8; 32],
    /// Root for keys derived for other uses ([`MasterKey::mac_key`]); never the key itself.
    derive_root: [u8; 32],
}

impl MasterKey {
    /// `id`: version number that grows on rotation, written to `project_secrets.master_key_id`.
    pub fn from_bytes(id: i16, bytes: &[u8; KEY_LEN]) -> Self {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(digest.as_ref());
        let root = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, bytes),
            b"qala master key derivation v1",
        );
        let mut derive_root = [0u8; 32];
        derive_root.copy_from_slice(root.as_ref());
        Self {
            id,
            key: aes_key(bytes),
            fingerprint,
            derive_root,
        }
    }

    pub fn id(&self) -> i16 {
        self.id
    }

    /// An HMAC-SHA256 key for one use (`label`, e.g. `storage-url\n<project>`), derived from
    /// this master key. Different labels give independent keys; rotating the master key
    /// changes them all.
    pub fn mac_key(&self, label: &[u8]) -> ring::hmac::Key {
        let k = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.derive_root),
            label,
        );
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, k.as_ref())
    }
}

/// Master key ring: the active key has the highest version and wraps new secrets; the others are
/// only for decrypting old rows and moving them to the active key with [`MasterKeys::rewrap`].
///
/// Rotation: add the new version to the ring, restart the servers, run `qala master-key rotate`,
/// and remove the old version from the ring once no row uses it.
#[derive(Debug)]
pub struct MasterKeys {
    /// Descending by version; the first is active.
    keys: Vec<MasterKey>,
}

impl MasterKeys {
    pub fn new(keys: Vec<MasterKey>) -> Result<Self, KeyRingError> {
        let mut keys = keys;
        if keys.is_empty() {
            return Err(KeyRingError::Empty);
        }
        if let Some(k) = keys.iter().find(|k| k.id <= 0) {
            return Err(KeyRingError::InvalidId(k.id));
        }
        keys.sort_by_key(|k| std::cmp::Reverse(k.id));
        for (i, a) in keys.iter().enumerate() {
            for b in &keys[i + 1..] {
                if a.id == b.id {
                    return Err(KeyRingError::DuplicateId(a.id));
                }
                if a.fingerprint == b.fingerprint {
                    return Err(KeyRingError::SameKey(b.id, a.id));
                }
            }
        }
        Ok(Self { keys })
    }

    /// A single-key ring (the usual case when not rotating).
    pub fn single(key: MasterKey) -> Self {
        Self { keys: vec![key] }
    }

    /// The key that wraps new secrets.
    pub fn active(&self) -> &MasterKey {
        &self.keys[0]
    }

    pub fn get(&self, id: i16) -> Option<&MasterKey> {
        self.keys.iter().find(|k| k.id == id)
    }

    /// Loaded versions, in descending order.
    pub fn ids(&self) -> impl Iterator<Item = i16> + '_ {
        self.keys.iter().map(|k| k.id)
    }

    fn key_for(&self, sealed: &SealedSecret) -> Result<&MasterKey, CryptoError> {
        self.get(sealed.master_key_id)
            .ok_or(CryptoError::UnknownMasterKey {
                stored: sealed.master_key_id,
                active: self.active().id,
            })
    }

    /// Rewraps the DEK with the active key; the ciphertext stays as is. `None` if the secret is
    /// already wrapped with the active key. Error if the DEK cannot be decrypted (wrong key,
    /// tampered data).
    pub fn rewrap(
        &self,
        project: ProjectId,
        sealed: &SealedSecret,
    ) -> Result<Option<SealedSecret>, CryptoError> {
        let active = self.active();
        if sealed.master_key_id == active.id {
            return Ok(None);
        }
        let old = self.key_for(sealed)?;
        let mut dek = open(&old.key, &dek_aad(project, old.id), &sealed.wrapped_dek)?;
        let wrapped = if dek.len() == KEY_LEN {
            seal(&active.key, &dek_aad(project, active.id), &dek)
        } else {
            Err(CryptoError::Open)
        };
        dek.fill(0);
        Ok(Some(SealedSecret {
            master_key_id: active.id,
            wrapped_dek: wrapped?,
            ciphertext: sealed.ciphertext.clone(),
        }))
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// An encrypted project secret stored in the meta database.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    pub master_key_id: i16,
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecret")
            .field("master_key_id", &self.master_key_id)
            .finish_non_exhaustive()
    }
}

/// Purpose of an encrypted project secret: it goes into the AAD, so a value encrypted for one
/// purpose does not decrypt for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPurpose {
    /// Password of `p_<id>_login`.
    LoginPassword,
    /// JWT signing key (Ed25519 PKCS#8).
    SigningKey,
    /// Webhook signing secret (HMAC-SHA256 key).
    WebhookSecret,
    /// A user's TOTP secret (HMAC-SHA1 key).
    TotpSecret,
    /// The OAuth provider's client secret.
    OAuthClientSecret,
}

impl SecretPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::LoginPassword => "login-password",
            Self::SigningKey => "signing-key",
            Self::WebhookSecret => "webhook-secret",
            Self::TotpSecret => "totp-secret",
            Self::OAuthClientSecret => "oauth-client-secret",
        }
    }
}

/// Encrypts the secret with a new DEK and wraps the DEK with the master key.
pub fn seal_project_secret(
    keys: &MasterKeys,
    project: ProjectId,
    purpose: SecretPurpose,
    plaintext: &[u8],
) -> Result<SealedSecret, CryptoError> {
    let master = keys.active();
    let mut dek = [0u8; KEY_LEN];
    fill_random(&mut dek)?;
    let wrapped = seal(&master.key, &dek_aad(project, master.id), &dek);
    let ciphertext = seal(&aes_key(&dek), &purpose_aad(purpose, project), plaintext);
    dek.fill(0);
    Ok(SealedSecret {
        master_key_id: master.id,
        wrapped_dek: wrapped?,
        ciphertext: ciphertext?,
    })
}

/// A decrypted secret; the caller must zero it when done.
pub fn open_project_secret(
    keys: &MasterKeys,
    project: ProjectId,
    purpose: SecretPurpose,
    sealed: &SealedSecret,
) -> Result<Vec<u8>, CryptoError> {
    let master = keys.key_for(sealed)?;
    let mut dek = open(
        &master.key,
        &dek_aad(project, master.id),
        &sealed.wrapped_dek,
    )?;
    let dek_key = <[u8; KEY_LEN]>::try_from(dek.as_slice())
        .map(|k| aes_key(&k))
        .map_err(|_| CryptoError::Open);
    dek.fill(0);
    open(
        &dek_key?,
        &purpose_aad(purpose, project),
        &sealed.ciphertext,
    )
}

/// Encrypts the `p_<id>_login` password.
pub fn seal_login_password(
    keys: &MasterKeys,
    project: ProjectId,
    password: &SecretString,
) -> Result<SealedSecret, CryptoError> {
    seal_project_secret(
        keys,
        project,
        SecretPurpose::LoginPassword,
        password.expose_secret().as_bytes(),
    )
}

pub fn open_login_password(
    keys: &MasterKeys,
    project: ProjectId,
    sealed: &SealedSecret,
) -> Result<SecretString, CryptoError> {
    let mut plain = open_project_secret(keys, project, SecretPurpose::LoginPassword, sealed)?;
    let password = std::str::from_utf8(&plain)
        .map(SecretString::from)
        .map_err(|_| CryptoError::Open);
    plain.fill(0);
    password
}

/// 32 random bytes for a new master key (`qala master-key generate`).
pub fn generate_key() -> Result<[u8; KEY_LEN], CryptoError> {
    let mut key = [0u8; KEY_LEN];
    fill_random(&mut key)?;
    Ok(key)
}

fn dek_aad(project: ProjectId, master_key_id: i16) -> Vec<u8> {
    format!("qala/dek/v1/{}/{master_key_id}", project.get()).into_bytes()
}

/// Byte-for-byte the same as the previous version for `login-password`: existing encrypted
/// values stay valid.
fn purpose_aad(purpose: SecretPurpose, project: ProjectId) -> Vec<u8> {
    format!("qala/{}/v1/{}", purpose.as_str(), project.get()).into_bytes()
}

fn aes_key(bytes: &[u8; KEY_LEN]) -> LessSafeKey {
    // A 32-byte key is always valid for AES-256.
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, bytes).expect("32-byte AES-256 key"))
}

fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    SystemRandom::new().fill(buf).map_err(|_| CryptoError::Seal)
}

/// Random nonce: very few encryptions per key (DEK: 1, master key: 1 per secret, plus 1 per
/// secret on rotation).
fn seal(key: &LessSafeKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(plaintext);
    let mut body = out.split_off(NONCE_LEN);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut body,
    )
    .map_err(|_| CryptoError::Seal)?;
    out.append(&mut body);
    Ok(out)
}

fn open(key: &LessSafeKey, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Open);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Open)?;
    let mut buf = body.to_vec();
    let len = key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| CryptoError::Open)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: i16, b: u8) -> MasterKey {
        MasterKey::from_bytes(id, &[b; KEY_LEN])
    }

    fn master(id: i16, b: u8) -> MasterKeys {
        MasterKeys::single(key(id, b))
    }

    fn pid(n: i64) -> ProjectId {
        ProjectId::new(n).unwrap()
    }

    #[test]
    fn roundtrip() {
        let m = master(1, 7);
        let s = seal_login_password(&m, pid(42), &SecretString::from("şifre-ğ")).unwrap();
        assert_eq!(s.master_key_id, 1);
        assert_eq!(s.wrapped_dek.len(), NONCE_LEN + KEY_LEN + TAG_LEN);
        let p = open_login_password(&m, pid(42), &s).unwrap();
        assert_eq!(p.expose_secret(), "şifre-ğ");
    }

    #[test]
    fn nonces_differ() {
        let m = master(1, 7);
        let pw = SecretString::from("x");
        let a = seal_login_password(&m, pid(1), &pw).unwrap();
        let b = seal_login_password(&m, pid(1), &pw).unwrap();
        assert_ne!(a.wrapped_dek, b.wrapped_dek);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn wrong_key_project_or_tampering_fails() {
        let m = master(1, 7);
        let s = seal_login_password(&m, pid(42), &SecretString::from("pw")).unwrap();

        // same version number, different key
        assert!(matches!(
            open_login_password(&master(1, 8), pid(42), &s),
            Err(CryptoError::Open)
        ));
        // a value copied into another project's row
        assert!(matches!(
            open_login_password(&m, pid(43), &s),
            Err(CryptoError::Open)
        ));
        // a master key version that is not loaded
        assert!(matches!(
            open_login_password(&master(2, 7), pid(42), &s),
            Err(CryptoError::UnknownMasterKey {
                stored: 1,
                active: 2
            })
        ));
        // tampered ciphertext and short input
        let mut t = s.clone();
        *t.ciphertext.last_mut().unwrap() ^= 1;
        assert!(matches!(
            open_login_password(&m, pid(42), &t),
            Err(CryptoError::Open)
        ));
        let mut t = s.clone();
        t.wrapped_dek.truncate(10);
        assert!(matches!(
            open_login_password(&m, pid(42), &t),
            Err(CryptoError::Open)
        ));
    }

    #[test]
    fn purpose_is_bound() {
        let m = master(1, 7);
        let s = seal_project_secret(&m, pid(5), SecretPurpose::SigningKey, b"k").unwrap();
        assert_eq!(
            open_project_secret(&m, pid(5), SecretPurpose::SigningKey, &s).unwrap(),
            b"k"
        );
        assert!(open_login_password(&m, pid(5), &s).is_err());
    }

    #[test]
    fn debug_hides_material() {
        let k = key(3, 0xAB);
        assert_eq!(format!("{k:?}"), "MasterKey { id: 3, .. }");
        let m = MasterKeys::single(k);
        assert!(!format!("{m:?}").contains("171")); // the 0xAB byte never shows up in any form
        let s = seal_login_password(&m, pid(1), &SecretString::from("pw")).unwrap();
        assert_eq!(format!("{s:?}"), "SealedSecret { master_key_id: 3, .. }");
    }

    #[test]
    fn ring_seals_with_highest_and_opens_all() {
        let old = master(1, 7);
        let s1 = seal_login_password(&old, pid(9), &SecretString::from("old")).unwrap();

        let ring = MasterKeys::new(vec![key(1, 7), key(2, 8)]).unwrap();
        assert_eq!(ring.active().id(), 2);
        assert_eq!(ring.ids().collect::<Vec<_>>(), [2, 1]);
        // the old row decrypts with the old key in the ring
        assert_eq!(
            open_login_password(&ring, pid(9), &s1)
                .unwrap()
                .expose_secret(),
            "old"
        );
        // a new row is wrapped with the active key
        let s2 = seal_login_password(&ring, pid(9), &SecretString::from("new")).unwrap();
        assert_eq!(s2.master_key_id, 2);
        assert!(matches!(
            open_login_password(&old, pid(9), &s2),
            Err(CryptoError::UnknownMasterKey {
                stored: 2,
                active: 1
            })
        ));
    }

    #[test]
    fn rewrap_moves_dek_to_active_key_only() {
        let old = master(1, 7);
        let s = seal_project_secret(&old, pid(3), SecretPurpose::SigningKey, b"secret").unwrap();

        let ring = MasterKeys::new(vec![key(2, 8), key(1, 7)]).unwrap();
        let r = ring.rewrap(pid(3), &s).unwrap().unwrap();
        assert_eq!(r.master_key_id, 2);
        assert_eq!(r.ciphertext, s.ciphertext, "the secret is not re-encrypted");
        assert_ne!(r.wrapped_dek, s.wrapped_dek);

        // still decrypts once the old key is removed from the ring
        let new_only = master(2, 8);
        assert_eq!(
            open_project_secret(&new_only, pid(3), SecretPurpose::SigningKey, &r).unwrap(),
            b"secret"
        );
        // left alone if already on the active key
        assert!(ring.rewrap(pid(3), &r).unwrap().is_none());
        // a row copied to another project cannot be rewrapped
        assert!(matches!(ring.rewrap(pid(4), &s), Err(CryptoError::Open)));
        // a version not in the ring
        let s5 = seal_login_password(&master(5, 1), pid(3), &SecretString::from("x")).unwrap();
        assert!(matches!(
            ring.rewrap(pid(3), &s5),
            Err(CryptoError::UnknownMasterKey {
                stored: 5,
                active: 2
            })
        ));
    }

    #[test]
    fn ring_rejects_bad_sets() {
        assert_eq!(MasterKeys::new(vec![]).unwrap_err(), KeyRingError::Empty);
        assert_eq!(
            MasterKeys::new(vec![key(0, 1)]).unwrap_err(),
            KeyRingError::InvalidId(0)
        );
        assert_eq!(
            MasterKeys::new(vec![key(1, 1), key(1, 2)]).unwrap_err(),
            KeyRingError::DuplicateId(1)
        );
        assert_eq!(
            MasterKeys::new(vec![key(1, 1), key(2, 1)]).unwrap_err(),
            KeyRingError::SameKey(1, 2)
        );
    }
}
