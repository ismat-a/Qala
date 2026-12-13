//! Publishable API anahtarı: `qala_pk_<proje>_<base64url(24 bayt)>`. Tarayıcıda durabilir;
//! yalnızca projeyi tanıtır ve `anon` rolünü verir. Saklanan tek şey SHA-256 özetidir.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qala_db::MetaDb;
use qala_types::ProjectId;
use qala_types::secret::{SecretString, TokenHash};
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::AuthError;

const PREFIX: &str = "qala_pk_";

/// Yeni anahtarı üretir ve özetini meta'ya yazar; ham değer yalnızca burada bir kez döner.
pub async fn create(meta: &MetaDb, project: ProjectId) -> Result<SecretString, AuthError> {
    let key = generate(project)?;
    meta.insert_api_key(project, &TokenHash::of(&key)).await?;
    Ok(key)
}

/// Anahtarı iptal eder; bilinmiyor veya zaten iptal edilmişse `false`. Çalışan sunucular
/// önbelleklerindeki kaydı en geç `API_KEY_TTL` sonra bırakır.
pub async fn revoke(meta: &MetaDb, key: &SecretString) -> Result<bool, AuthError> {
    Ok(meta.revoke_api_key(&TokenHash::of(key)).await?)
}

pub fn generate(project: ProjectId) -> Result<SecretString, AuthError> {
    let mut b = [0u8; 24];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| AuthError::Internal("rastgele anahtar üretilemedi"))?;
    Ok(SecretString::from(format!(
        "{PREFIX}{}_{}",
        project.get(),
        URL_SAFE_NO_PAD.encode(b)
    )))
}

/// Anahtarın yazdığı proje; biçim yanlışsa `None`. Veritabanına gitmeden yanlış projeyi eler.
pub fn project_of(key: &str) -> Option<ProjectId> {
    let (id, secret) = key.strip_prefix(PREFIX)?.split_once('_')?;
    // base64url(24 bayt) = 32 karakter
    if secret.len() != 32 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    ProjectId::new(id.parse().ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qala_types::secret::ExposeSecret;

    #[test]
    fn format_roundtrip() {
        let p = ProjectId::new(42).unwrap();
        let k = generate(p).unwrap();
        assert!(k.expose_secret().starts_with("qala_pk_42_"));
        assert_eq!(project_of(k.expose_secret()), Some(p));
        assert_eq!(project_of("qala_pk_42_short"), None);
        assert_eq!(
            project_of("qala_sk_42_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            None
        );
        assert_eq!(
            project_of("qala_pk_0_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            None
        );
        assert_eq!(
            project_of("qala_pk_+4_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            None
        );
    }
}
