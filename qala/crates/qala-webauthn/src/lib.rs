//! Passkey (WebAuthn Level 3) bağlı taraf doğrulaması, ağ ve veritabanı olmadan.
//!
//! - Kayıt: `clientDataJSON` (tür, görev, origin) + `attestationObject` (`authData`: RP kimliği
//!   özeti, bayraklar, kimlik bilgisi, COSE açık anahtarı). Onay belgesi (attestation)
//!   doğrulanmaz: seçenekler `attestation: "none"` ister; cihaz modeli güveni gerekmez.
//! - Giriş: imza `authData || SHA-256(clientDataJSON)` üzerinde, kayıtlı açık anahtarla.
//!   Sayaç geriye giderse (kopyalanmış doğrulayıcı) reddedilir.
//!
//! Algoritmalar: ES256 (-7), EdDSA / Ed25519 (-8), RS256 (-257). Görev (challenge) 32 bayt,
//! tek kullanımlıktır; saklama ve süre çağırana aittir.

mod cbor;
#[cfg(feature = "soft-authenticator")]
pub mod soft;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Value as Json, json};

pub use cbor::Value as CborValue;

pub const ES256: i64 = -7;
pub const EDDSA: i64 = -8;
pub const RS256: i64 = -257;
const ALGS: [i64; 3] = [ES256, EDDSA, RS256];

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("bozuk veri: {0}")]
    Malformed(&'static str),
    #[error("doğrulanamadı: {0}")]
    Rejected(&'static str),
}

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// base64url (dolgusuz; dolgulu da kabul edilir).
pub fn unb64(s: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| Error::Malformed("base64url"))
}

/// Yeni 32 baytlık görev.
pub fn new_challenge() -> [u8; 32] {
    let mut c = [0u8; 32];
    SystemRandom::new()
        .fill(&mut c)
        .expect("işletim sistemi rastgele sayı üreteci");
    c
}

/// Bağlı taraf: `rp_id` alan adı (`example.com`), `origins` tam origin listesi
/// (`https://app.example.com`). Origin, RP kimliğinin kendisi ya da alt alan adı olmalı.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    pub id: String,
    pub name: String,
    pub origins: Vec<String>,
}

impl RelyingParty {
    pub fn new(id: &str, name: &str, origins: Vec<String>) -> Result<Self, Error> {
        let valid_host = |h: &str| {
            !h.is_empty()
                && h.len() <= 253
                && h.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        };
        let id = id.to_ascii_lowercase();
        if !valid_host(&id) {
            return Err(Error::Malformed("RP kimliği alan adı olmalı"));
        }
        if origins.is_empty() {
            return Err(Error::Malformed("en az bir origin gerekli"));
        }
        for o in &origins {
            let host = o
                .strip_prefix("https://")
                .or_else(|| o.strip_prefix("http://").filter(|_| id == "localhost"))
                .ok_or(Error::Malformed("origin https:// olmalı (localhost hariç)"))?;
            let host = host.split(':').next().unwrap_or_default();
            if host.contains('/') || !(host == id || host.ends_with(&format!(".{id}"))) {
                return Err(Error::Malformed("origin RP kimliğinin alt alanı olmalı"));
            }
        }
        Ok(Self {
            id,
            name: name.to_owned(),
            origins,
        })
    }
}

/// Kayıt seçenekleri (`PublicKeyCredentialCreationOptionsJSON`; tarayıcıda
/// `PublicKeyCredential.parseCreationOptionsFromJSON`). Keşfedilebilir anahtar ve kullanıcı
/// doğrulaması istenir; `exclude`: kullanıcının var olan kimlik bilgileri.
pub fn creation_options(
    rp: &RelyingParty,
    challenge: &[u8],
    user_handle: &[u8],
    user_name: &str,
    exclude: &[Vec<u8>],
) -> Json {
    json!({
        "rp": {"id": rp.id, "name": rp.name},
        "user": {"id": b64(user_handle), "name": user_name, "displayName": user_name},
        "challenge": b64(challenge),
        "pubKeyCredParams": ALGS.iter().map(|a| json!({"type": "public-key", "alg": a})).collect::<Vec<_>>(),
        "timeout": 300_000,
        "excludeCredentials": exclude.iter().map(|c| json!({"type": "public-key", "id": b64(c)})).collect::<Vec<_>>(),
        "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
        "attestation": "none",
        "hints": ["client-device"]
    })
}

/// Giriş seçenekleri (`PublicKeyCredentialRequestOptionsJSON`). `allow` boşsa keşfedilebilir
/// anahtarla (kullanıcı adı sormadan) giriş.
pub fn request_options(rp: &RelyingParty, challenge: &[u8], allow: &[Vec<u8>]) -> Json {
    json!({
        "rpId": rp.id,
        "challenge": b64(challenge),
        "timeout": 300_000,
        "allowCredentials": allow.iter().map(|c| json!({"type": "public-key", "id": b64(c)})).collect::<Vec<_>>(),
        "userVerification": "required"
    })
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    ty: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

fn check_client_data(
    raw: &[u8],
    ty: &str,
    challenge: &[u8],
    rp: &RelyingParty,
) -> Result<(), Error> {
    let c: ClientData =
        serde_json::from_slice(raw).map_err(|_| Error::Malformed("clientDataJSON"))?;
    if c.ty != ty {
        return Err(Error::Rejected("clientData türü"));
    }
    let got = unb64(&c.challenge)?;
    // Görev gizli değildir (istemciye gönderildi); sabit zamanlı karşılaştırma gerekmez.
    if got != challenge {
        return Err(Error::Rejected("görev uyuşmuyor"));
    }
    if !rp.origins.contains(&c.origin) {
        return Err(Error::Rejected("origin izinli değil"));
    }
    if c.cross_origin == Some(true) {
        return Err(Error::Rejected("çapraz origin çerçeve"));
    }
    Ok(())
}

#[derive(Debug)]
struct AuthData<'a> {
    flags: u8,
    sign_count: u32,
    credential: Option<(Vec<u8>, &'a [u8])>,
}

fn parse_auth_data<'a>(
    a: &'a [u8],
    rp: &RelyingParty,
    need_uv: bool,
) -> Result<AuthData<'a>, Error> {
    if a.len() < 37 {
        return Err(Error::Malformed("authenticatorData kısa"));
    }
    if digest(&SHA256, rp.id.as_bytes()).as_ref() != &a[..32] {
        return Err(Error::Rejected("RP kimliği özeti uyuşmuyor"));
    }
    let flags = a[32];
    if flags & FLAG_UP == 0 {
        return Err(Error::Rejected("kullanıcı varlığı (UP) yok"));
    }
    if need_uv && flags & FLAG_UV == 0 {
        return Err(Error::Rejected("kullanıcı doğrulaması (UV) yok"));
    }
    if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
        return Err(Error::Malformed("BS bayrağı BE olmadan"));
    }
    let sign_count = u32::from_be_bytes([a[33], a[34], a[35], a[36]]);
    let credential = if flags & FLAG_AT != 0 {
        let rest = &a[37..];
        if rest.len() < 18 {
            return Err(Error::Malformed("kimlik bilgisi verisi kısa"));
        }
        let n = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if !(16..=1023).contains(&n) || rest.len() < 18 + n {
            return Err(Error::Malformed("kimlik bilgisi kimliği"));
        }
        let id = rest[18..18 + n].to_vec();
        let key_bytes = &rest[18 + n..];
        let (_, used) = cbor::decode_prefix(key_bytes)?;
        Some((id, &key_bytes[..used]))
    } else {
        None
    };
    Ok(AuthData {
        flags,
        sign_count,
        credential,
    })
}

/// COSE açık anahtarı (RFC 9053), doğrulama için çözülmüş.
enum PublicKey {
    Es256(Vec<u8>),
    Ed25519(Vec<u8>),
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

fn parse_cose(bytes: &[u8]) -> Result<(i64, PublicKey), Error> {
    let k = cbor::decode(bytes)?;
    let kty = k.get_int(1).and_then(cbor::Value::int);
    let alg = k
        .get_int(3)
        .and_then(cbor::Value::int)
        .and_then(|a| i64::try_from(a).ok())
        .ok_or(Error::Malformed("COSE alg"))?;
    let b = |label| k.get_int(label).and_then(cbor::Value::bytes);
    let key = match (alg, kty) {
        (ES256, Some(2)) => {
            if k.get_int(-1).and_then(cbor::Value::int) != Some(1) {
                return Err(Error::Rejected("ES256 eğrisi P-256 değil"));
            }
            let (x, y) = (b(-2), b(-3));
            let (Some(x), Some(y)) = (x, y) else {
                return Err(Error::Malformed("ES256 x / y"));
            };
            if x.len() != 32 || y.len() != 32 {
                return Err(Error::Malformed("ES256 koordinat uzunluğu"));
            }
            let mut p = vec![4u8];
            p.extend(x);
            p.extend(y);
            PublicKey::Es256(p)
        }
        (EDDSA, Some(1)) => {
            if k.get_int(-1).and_then(cbor::Value::int) != Some(6) {
                return Err(Error::Rejected("EdDSA eğrisi Ed25519 değil"));
            }
            let x = b(-2)
                .filter(|x| x.len() == 32)
                .ok_or(Error::Malformed("Ed25519 x"))?;
            PublicKey::Ed25519(x.to_vec())
        }
        (RS256, Some(3)) => {
            let (n, e) = (b(-1), b(-2));
            let (Some(n), Some(e)) = (n, e) else {
                return Err(Error::Malformed("RS256 n / e"));
            };
            if n.len() < 256 {
                return Err(Error::Rejected("RSA anahtarı 2048 bitten kısa"));
            }
            PublicKey::Rs256 {
                n: n.to_vec(),
                e: e.to_vec(),
            }
        }
        _ => return Err(Error::Rejected("desteklenmeyen algoritma")),
    };
    Ok((alg, key))
}

fn verify_sig(key: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let ok = match key {
        PublicKey::Es256(p) => {
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, p).verify(msg, sig)
        }
        PublicKey::Ed25519(x) => UnparsedPublicKey::new(&signature::ED25519, x).verify(msg, sig),
        PublicKey::Rs256 { n, e } => signature::RsaPublicKeyComponents { n, e }.verify(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            msg,
            sig,
        ),
    };
    ok.map_err(|_| Error::Rejected("imza geçersiz"))
}

/// Kayıtlı kimlik bilgisi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: Vec<u8>,
    /// COSE_Key baytları, olduğu gibi.
    pub public_key: Vec<u8>,
    pub alg: i64,
    pub sign_count: u32,
    /// Yedeklenebilir (eşitlenen passkey) ve şu an yedekli.
    pub backup_eligible: bool,
    pub backed_up: bool,
}

/// `navigator.credentials.create()` sonucu (`toJSON()` biçimi): `id`, `response.clientDataJSON`,
/// `response.attestationObject` (base64url).
pub fn verify_registration(
    rp: &RelyingParty,
    challenge: &[u8],
    response: &Json,
) -> Result<Credential, Error> {
    let s = |v: &Json, k: &str| v.get(k).and_then(Json::as_str).map(unb64);
    if response.get("type").and_then(Json::as_str) != Some("public-key") {
        return Err(Error::Malformed("type public-key olmalı"));
    }
    let r = response
        .get("response")
        .ok_or(Error::Malformed("response"))?;
    let client = s(r, "clientDataJSON").ok_or(Error::Malformed("clientDataJSON"))??;
    let att = s(r, "attestationObject").ok_or(Error::Malformed("attestationObject"))??;
    check_client_data(&client, "webauthn.create", challenge, rp)?;
    let att = cbor::decode(&att)?;
    att.get_text("fmt")
        .and_then(cbor::Value::text)
        .ok_or(Error::Malformed("attestationObject fmt"))?;
    let auth = att
        .get_text("authData")
        .and_then(cbor::Value::bytes)
        .ok_or(Error::Malformed("authData"))?;
    let a = parse_auth_data(auth, rp, true)?;
    let (id, key) = a
        .credential
        .ok_or(Error::Malformed("kimlik bilgisi yok (AT)"))?;
    if let Some(claimed) = s(response, "id")
        && claimed? != id
    {
        return Err(Error::Rejected("kimlik bilgisi kimliği uyuşmuyor"));
    }
    let (alg, _) = parse_cose(key)?;
    Ok(Credential {
        id,
        public_key: key.to_vec(),
        alg,
        sign_count: a.sign_count,
        backup_eligible: a.flags & FLAG_BE != 0,
        backed_up: a.flags & FLAG_BS != 0,
    })
}

/// Giriş yanıtından kimlik bilgisi kimliği ve (varsa) kullanıcı tutamacı; kaydı bulmak için.
pub fn assertion_ids(response: &Json) -> Result<(Vec<u8>, Option<Vec<u8>>), Error> {
    let id = response
        .get("id")
        .and_then(Json::as_str)
        .ok_or(Error::Malformed("id"))
        .and_then(unb64)?;
    let handle = response
        .get("response")
        .and_then(|r| r.get("userHandle"))
        .and_then(Json::as_str)
        .map(unb64)
        .transpose()?;
    Ok((id, handle))
}

/// Doğrulanmış giriş: yeni sayaç ve yedek durumu.
#[derive(Debug, PartialEq, Eq)]
pub struct Assertion {
    pub sign_count: u32,
    pub backed_up: bool,
}

/// `navigator.credentials.get()` sonucu (`toJSON()` biçimi). `stored`: kayıtlı kimlik bilgisi.
pub fn verify_assertion(
    rp: &RelyingParty,
    challenge: &[u8],
    stored: &Credential,
    response: &Json,
) -> Result<Assertion, Error> {
    let (id, _) = assertion_ids(response)?;
    if id != stored.id {
        return Err(Error::Rejected("kimlik bilgisi kimliği uyuşmuyor"));
    }
    let r = response
        .get("response")
        .ok_or(Error::Malformed("response"))?;
    let field = |k: &str| {
        r.get(k)
            .and_then(Json::as_str)
            .ok_or(Error::Malformed("response alanı eksik"))
            .and_then(unb64)
    };
    let client = field("clientDataJSON")?;
    let auth = field("authenticatorData")?;
    let sig = field("signature")?;
    check_client_data(&client, "webauthn.get", challenge, rp)?;
    let a = parse_auth_data(&auth, rp, true)?;
    let (alg, key) = parse_cose(&stored.public_key)?;
    if alg != stored.alg {
        return Err(Error::Rejected("algoritma değişmiş"));
    }
    let mut msg = auth.clone();
    msg.extend_from_slice(digest(&SHA256, &client).as_ref());
    verify_sig(&key, &msg, &sig)?;
    // Sayaç kullanan doğrulayıcıda geriye gitmek kopyalanmış anahtar demektir.
    if (a.sign_count != 0 || stored.sign_count != 0) && a.sign_count <= stored.sign_count {
        return Err(Error::Rejected("imza sayacı geriye gitti"));
    }
    Ok(Assertion {
        sign_count: a.sign_count,
        backed_up: a.flags & FLAG_BS != 0,
    })
}
