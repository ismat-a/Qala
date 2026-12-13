//! Zarf şifreleme (AES-256-GCM): proje başına veri anahtarı (DEK) ana anahtarla sarılır,
//! proje sırları DEK ile şifrelenir. Ana anahtar rotasyonu yalnızca DEK'i yeniden sarar.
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
    #[error("ana anahtar sürümü {stored} yüklü değil (yüklü: {loaded})")]
    UnknownMasterKey { stored: i16, loaded: i16 },
}

/// Ana anahtar. Yalnızca ortam değişkeni / dosyadan yüklenir (önyükleme ayarı).
pub struct MasterKey {
    id: i16,
    key: LessSafeKey,
}

impl MasterKey {
    /// `id`: rotasyonda artan sürüm numarası, `project_secrets.master_key_id`'ye yazılır.
    pub fn from_bytes(id: i16, bytes: &[u8; KEY_LEN]) -> Self {
        Self {
            id,
            key: aes_key(bytes),
        }
    }

    pub fn id(&self) -> i16 {
        self.id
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
}

impl SecretPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::LoginPassword => "login-password",
            Self::SigningKey => "signing-key",
        }
    }
}

/// Sırrı yeni bir DEK ile şifreler ve DEK'i ana anahtarla sarar.
pub fn seal_project_secret(
    master: &MasterKey,
    project: ProjectId,
    purpose: SecretPurpose,
    plaintext: &[u8],
) -> Result<SealedSecret, CryptoError> {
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
    master: &MasterKey,
    project: ProjectId,
    purpose: SecretPurpose,
    sealed: &SealedSecret,
) -> Result<Vec<u8>, CryptoError> {
    if sealed.master_key_id != master.id {
        return Err(CryptoError::UnknownMasterKey {
            stored: sealed.master_key_id,
            loaded: master.id,
        });
    }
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
    master: &MasterKey,
    project: ProjectId,
    password: &SecretString,
) -> Result<SealedSecret, CryptoError> {
    seal_project_secret(
        master,
        project,
        SecretPurpose::LoginPassword,
        password.expose_secret().as_bytes(),
    )
}

pub fn open_login_password(
    master: &MasterKey,
    project: ProjectId,
    sealed: &SealedSecret,
) -> Result<SecretString, CryptoError> {
    let mut plain = open_project_secret(master, project, SecretPurpose::LoginPassword, sealed)?;
    let password = std::str::from_utf8(&plain)
        .map(SecretString::from)
        .map_err(|_| CryptoError::Open);
    plain.fill(0);
    password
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

/// Rastgele nonce: anahtar başına şifreleme sayısı çok düşük (DEK: 1, ana anahtar: proje başına 1).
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

    fn master(id: i16, b: u8) -> MasterKey {
        MasterKey::from_bytes(id, &[b; KEY_LEN])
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
                loaded: 2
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
        let m = master(3, 0xAB);
        assert_eq!(format!("{m:?}"), "MasterKey { id: 3, .. }");
        let s = seal_login_password(&m, pid(1), &SecretString::from("pw")).unwrap();
        assert_eq!(format!("{s:?}"), "SealedSecret { master_key_id: 3, .. }");
    }
}
