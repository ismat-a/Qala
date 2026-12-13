//! Zarf şifreleme (AES-256-GCM): proje başına veri anahtarı (DEK) ana anahtarla sarılır,
//! proje sırları DEK ile şifrelenir. Ana anahtar rotasyonu yalnızca DEK'i yeniden sarar
//! ([`MasterKeys::rewrap`]); sırrın kendisi (şifreli metin) değişmez.
//!
//! Ana anahtarlar bir anahtar halkasında ([`MasterKeys`]) tutulur: yeni sırlar yalnızca etkin
//! (en yüksek sürümlü) anahtarla sarılır, eski sürümler yalnızca çözmek için yüklü kalır.
//!
//! Her şifreli değer `nonce (12) || şifreli metin || etiket (16)` biçimindedir. AAD, değeri
//! proje kimliğine, amacına ve (DEK için) ana anahtar sürümüne bağlar: bir projenin satırı
//! başka projeye kopyalanırsa çözülmez.
//!
//! `ring` kullanılır: rustls üzerinden zaten ağaçta, ayrı bir kripto crate'i eklemez.

use std::fmt;

use qala_types::ProjectId;
use qala_types::secret::{ExposeSecret, SecretString};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

pub const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// Yanlış anahtar, değiştirilmiş veri veya yanlış AAD. Ayrıntı bilinçli olarak yok.
    #[error("şifreli değer çözülemedi")]
    Open,
    #[error("şifreleme başarısız")]
    Seal,
    /// Satırın ana anahtar sürümü halkada yok; `active` etkin sürümdür.
    #[error("ana anahtar sürümü {stored} yüklü değil (etkin: {active})")]
    UnknownMasterKey { stored: i16, active: i16 },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyRingError {
    #[error("ana anahtar yok")]
    Empty,
    #[error("ana anahtar sürümü pozitif olmalı: {0}")]
    InvalidId(i16),
    #[error("ana anahtar sürümü {0} iki kez yüklendi")]
    DuplicateId(i16),
    /// Aynı anahtar iki sürümle yüklenmiş: rotasyon hiçbir şeyi değiştirmezdi.
    #[error("ana anahtar sürüm {0} ile {1} aynı")]
    SameKey(i16, i16),
}

/// Ana anahtar. Yalnızca ortam değişkeni / dosyadan yüklenir (önyükleme ayarı).
pub struct MasterKey {
    id: i16,
    key: LessSafeKey,
    /// Aynı anahtarın iki sürümle yüklenmesini yakalamak için anahtarın SHA-256 özeti.
    fingerprint: [u8; 32],
}

impl MasterKey {
    /// `id`: rotasyonda artan sürüm numarası, `project_secrets.master_key_id`'ye yazılır.
    pub fn from_bytes(id: i16, bytes: &[u8; KEY_LEN]) -> Self {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(digest.as_ref());
        Self {
            id,
            key: aes_key(bytes),
            fingerprint,
        }
    }

    pub fn id(&self) -> i16 {
        self.id
    }
}

/// Ana anahtar halkası: etkin anahtar en yüksek sürümlüdür ve yeni sırları o sarar; diğerleri
/// yalnızca eski satırları çözmek ve [`MasterKeys::rewrap`] ile etkin anahtara taşımak içindir.
///
/// Rotasyon: yeni sürümü halkaya ekle, sunucuları yeniden başlat, `qala master-key rotate`
/// çalıştır, eski sürüm hiçbir satırda kalmayınca halkadan çıkar.
#[derive(Debug)]
pub struct MasterKeys {
    /// Sürüme göre azalan; ilki etkin.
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

    /// Tek anahtarlı halka (rotasyon yokken olağan durum).
    pub fn single(key: MasterKey) -> Self {
        Self { keys: vec![key] }
    }

    /// Yeni sırları saran anahtar.
    pub fn active(&self) -> &MasterKey {
        &self.keys[0]
    }

    pub fn get(&self, id: i16) -> Option<&MasterKey> {
        self.keys.iter().find(|k| k.id == id)
    }

    /// Yüklü sürümler, azalan sırada.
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

    /// DEK'i etkin anahtarla yeniden sarar; şifreli metin aynen kalır. Sır zaten etkin
    /// anahtarla sarılıysa `None`. DEK çözülemezse (yanlış anahtar, değiştirilmiş veri) hata.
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

/// Meta veritabanında saklanan şifreli proje sırrı.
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

/// Şifreli proje sırrının amacı: AAD'ye girer, bir amaçla şifrelenen değer başka amaçla çözülmez.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPurpose {
    /// `p_<id>_login` şifresi.
    LoginPassword,
    /// JWT imza anahtarı (Ed25519 PKCS#8).
    SigningKey,
    /// Webhook imza sırrı (HMAC-SHA256 anahtarı).
    WebhookSecret,
    /// Kullanıcının TOTP sırrı (HMAC-SHA1 anahtarı).
    TotpSecret,
    /// OAuth sağlayıcısının istemci gizli anahtarı.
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

/// Sırrı yeni bir DEK ile şifreler ve DEK'i ana anahtarla sarar.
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

/// Çözülmüş sır; çağıran işi bitince sıfırlamalıdır.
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

/// `p_<id>_login` şifresini şifreler.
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

/// Yeni ana anahtar için 32 rastgele bayt (`qala master-key generate`).
pub fn generate_key() -> Result<[u8; KEY_LEN], CryptoError> {
    let mut key = [0u8; KEY_LEN];
    fill_random(&mut key)?;
    Ok(key)
}

fn dek_aad(project: ProjectId, master_key_id: i16) -> Vec<u8> {
    format!("qala/dek/v1/{}/{master_key_id}", project.get()).into_bytes()
}

/// `login-password` için önceki sürümle bayt bayt aynı: mevcut şifreli değerler geçerli kalır.
fn purpose_aad(purpose: SecretPurpose, project: ProjectId) -> Vec<u8> {
    format!("qala/{}/v1/{}", purpose.as_str(), project.get()).into_bytes()
}

fn aes_key(bytes: &[u8; KEY_LEN]) -> LessSafeKey {
    // 32 baytlık anahtar AES-256 için her zaman geçerlidir.
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, bytes).expect("32 bayt AES-256 anahtarı"))
}

fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    SystemRandom::new().fill(buf).map_err(|_| CryptoError::Seal)
}

/// Rastgele nonce: anahtar başına şifreleme sayısı çok düşük (DEK: 1, ana anahtar: sır başına 1,
/// rotasyonda sır başına 1 daha).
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

        // aynı sürüm numarası, farklı anahtar
        assert!(matches!(
            open_login_password(&master(1, 8), pid(42), &s),
            Err(CryptoError::Open)
        ));
        // başka projenin satırına kopyalanmış değer
        assert!(matches!(
            open_login_password(&m, pid(43), &s),
            Err(CryptoError::Open)
        ));
        // yüklü olmayan ana anahtar sürümü
        assert!(matches!(
            open_login_password(&master(2, 7), pid(42), &s),
            Err(CryptoError::UnknownMasterKey {
                stored: 1,
                active: 2
            })
        ));
        // değiştirilmiş şifreli metin ve kısa girdi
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
        assert!(!format!("{m:?}").contains("171")); // 0xAB baytı hiçbir biçimde görünmez
        let s = seal_login_password(&m, pid(1), &SecretString::from("pw")).unwrap();
        assert_eq!(format!("{s:?}"), "SealedSecret { master_key_id: 3, .. }");
    }

    #[test]
    fn ring_seals_with_highest_and_opens_all() {
        let old = master(1, 7);
        let s1 = seal_login_password(&old, pid(9), &SecretString::from("eski")).unwrap();

        let ring = MasterKeys::new(vec![key(1, 7), key(2, 8)]).unwrap();
        assert_eq!(ring.active().id(), 2);
        assert_eq!(ring.ids().collect::<Vec<_>>(), [2, 1]);
        // eski satır halkadaki eski anahtarla çözülür
        assert_eq!(
            open_login_password(&ring, pid(9), &s1)
                .unwrap()
                .expose_secret(),
            "eski"
        );
        // yeni satır etkin anahtarla sarılır
        let s2 = seal_login_password(&ring, pid(9), &SecretString::from("yeni")).unwrap();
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
        let s = seal_project_secret(&old, pid(3), SecretPurpose::SigningKey, b"gizli").unwrap();

        let ring = MasterKeys::new(vec![key(2, 8), key(1, 7)]).unwrap();
        let r = ring.rewrap(pid(3), &s).unwrap().unwrap();
        assert_eq!(r.master_key_id, 2);
        assert_eq!(r.ciphertext, s.ciphertext, "sır yeniden şifrelenmez");
        assert_ne!(r.wrapped_dek, s.wrapped_dek);

        // eski anahtar halkadan çıkarılınca da çözülür
        let new_only = master(2, 8);
        assert_eq!(
            open_project_secret(&new_only, pid(3), SecretPurpose::SigningKey, &r).unwrap(),
            b"gizli"
        );
        // zaten etkin anahtardaysa dokunulmaz
        assert!(ring.rewrap(pid(3), &r).unwrap().is_none());
        // başka projeye kopyalanmış satır yeniden sarılamaz
        assert!(matches!(ring.rewrap(pid(4), &s), Err(CryptoError::Open)));
        // halkada olmayan sürüm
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
