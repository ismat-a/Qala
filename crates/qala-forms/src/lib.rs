//! Herkese açık formlar (iletişim formu gibi oturumsuz yazma noktaları).
//!
//! Bu crate veritabanına dokunmaz: form tanımını ayrıştırır, gönderimi doğrular, iş ispatı
//! görevini üretir ve içerik kontrollerini yapar. Kayıt, tek kullanımlık görev ve spam kutusu
//! tenant veritabanında (`qala.forms`, `qala.form_submit`).

use std::collections::BTreeSet;

use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Bir alanın tipi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    /// Tek satır metin (varsayılan en çok 200 karakter); satır sonu kabul edilmez.
    Text,
    /// Çok satırlı metin (varsayılan en çok 5000 karakter).
    Long,
    Email,
    Number,
    Bool,
}

/// Alan tanımı.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: FieldType,
    #[serde(default)]
    pub required: bool,
    /// Metinde en çok karakter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
}

/// Formun tanımı (yönetim ucu `PUT /forms/{ad}` gövdesi).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSpec {
    pub fields: Vec<Field>,
    /// Görünmez bal küpü alanı: doluysa gönderim spam kutusuna düşer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honeypot: Option<String>,
    /// İş ispatı zorluğu: istemcinin deneyeceği en büyük sayı.
    #[serde(default = "default_pow_max")]
    pub pow_max: u32,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_pow_max() -> u32 {
    DEFAULT_POW_MAX
}
fn yes() -> bool {
    true
}

pub const DEFAULT_POW_MAX: u32 = 50_000;
pub const MAX_FIELDS: usize = 30;
/// Bundan çok bağlantı içeren gönderim spam kutusuna düşer.
pub const MAX_LINKS: usize = 2;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FormError {
    #[error("geçersiz form tanımı: {0}")]
    Spec(String),
    #[error("{0}")]
    Invalid(String),
}

/// Alan adı: küçük harf ya da `_` ile başlar, `a-z 0-9 _`, en çok 63.
fn valid_name(s: &str) -> bool {
    s.bytes()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        && s.len() <= 63
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Form adı: küçük harf / rakam ile başlar, `a-z 0-9 _ -`, en çok 63.
pub fn valid_form_name(s: &str) -> bool {
    s.bytes()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.len() <= 63
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

impl FormSpec {
    pub fn check(&self) -> Result<(), FormError> {
        let bad = |m: String| Err(FormError::Spec(m));
        if self.fields.is_empty() || self.fields.len() > MAX_FIELDS {
            return bad(format!("1-{MAX_FIELDS} alan olmalı"));
        }
        let mut seen = BTreeSet::new();
        for f in &self.fields {
            if !valid_name(&f.name) {
                return bad(format!("alan adı geçersiz: {:?}", f.name));
            }
            if !seen.insert(f.name.as_str()) {
                return bad(format!("alan iki kez: {}", f.name));
            }
            if f.max.is_some_and(|m| m == 0 || m > 50_000) {
                return bad(format!("{}: max 1-50000 olmalı", f.name));
            }
        }
        if let Some(h) = &self.honeypot
            && (!valid_name(h) || seen.contains(h.as_str()))
        {
            return bad(format!(
                "bal küpü alan adı geçersiz ya da bir alanla aynı: {h:?}"
            ));
        }
        if !(1000..=10_000_000).contains(&self.pow_max) {
            return bad("pow_max 1000-10000000 olmalı".into());
        }
        Ok(())
    }
}

/// Doğrulanmış gönderim: yalnızca tanımlı alanlar, spam nedenleriyle.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub data: Value,
    pub reasons: Vec<&'static str>,
}

/// Tek kullanımlık e-posta servisleri (kısa, elle tutulan liste).
const DISPOSABLE: &[&str] = &[
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "trashmail.com",
    "sharklasers.com",
    "getnada.com",
    "dispostable.com",
    "maildrop.cc",
    "throwawaymail.com",
];

fn valid_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && s.len() <= 254
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>')
}

fn links(s: &str) -> usize {
    let l = s.to_ascii_lowercase();
    l.matches("http://").count() + l.matches("https://").count() + l.matches("www.").count()
}

/// Gönderimi tanıma göre doğrular. Hatalı veri `Invalid` (istemci düzeltir); spam belirtileri
/// hata değil, `reasons`'a yazılır.
pub fn check_submission(spec: &FormSpec, data: &Value) -> Result<Checked, FormError> {
    let bad = |m: String| Err(FormError::Invalid(m));
    let Value::Object(obj) = data else {
        return bad("data bir nesne olmalı".into());
    };
    let mut reasons = Vec::new();
    for k in obj.keys() {
        let known = spec.fields.iter().any(|f| &f.name == k) || spec.honeypot.as_ref() == Some(k);
        if !known {
            return bad(format!("bilinmeyen alan: {k}"));
        }
    }
    if let Some(h) = &spec.honeypot
        && obj
            .get(h)
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
    {
        reasons.push("honeypot");
    }
    let mut out = Map::new();
    let mut link_count = 0;
    for f in &spec.fields {
        let v = obj.get(&f.name).filter(|v| !v.is_null());
        let v = match v {
            Some(Value::String(s)) if s.trim().is_empty() => None,
            v => v,
        };
        let Some(v) = v else {
            if f.required {
                return bad(format!("{} gerekli", f.name));
            }
            continue;
        };
        let value = match f.ty {
            FieldType::Text | FieldType::Long | FieldType::Email => {
                let Some(s) = v.as_str() else {
                    return bad(format!("{} metin olmalı", f.name));
                };
                let s = s.trim();
                let max = f.max.unwrap_or(match f.ty {
                    FieldType::Long => 5000,
                    FieldType::Email => 254,
                    _ => 200,
                }) as usize;
                if s.chars().count() > max {
                    return bad(format!("{} en çok {max} karakter olabilir", f.name));
                }
                let multiline = f.ty == FieldType::Long;
                if s.chars()
                    .any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t')))
                {
                    return bad(format!("{} izin verilmeyen karakter içeriyor", f.name));
                }
                if f.ty == FieldType::Email {
                    if !valid_email(s) {
                        return bad(format!("{} geçerli bir e-posta adresi olmalı", f.name));
                    }
                    let domain = s.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
                    if DISPOSABLE.contains(&domain.as_str())
                        && !reasons.contains(&"disposable_email")
                    {
                        reasons.push("disposable_email");
                    }
                }
                link_count += links(s);
                Value::String(s.to_owned())
            }
            FieldType::Number => {
                if !v.is_number() {
                    return bad(format!("{} sayı olmalı", f.name));
                }
                v.clone()
            }
            FieldType::Bool => {
                if !v.is_boolean() {
                    return bad(format!("{} true / false olmalı", f.name));
                }
                v.clone()
            }
        };
        out.insert(f.name.clone(), value);
    }
    if link_count > MAX_LINKS {
        reasons.push("links");
    }
    Ok(Checked {
        data: Value::Object(out),
        reasons,
    })
}

/// İş ispatı görevi (ALTCHA biçimi). `number` sunucuda kalır, istemciye gitmez.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pow {
    pub salt: String,
    pub challenge: String,
    pub max: u32,
}

/// `sha256(salt || number)` (onaltılık).
pub fn pow_hash(salt: &str, number: u64) -> String {
    hex(digest(&SHA256, format!("{salt}{number}").as_bytes()).as_ref())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Debug, thiserror::Error)]
#[error("rastgele sayı üretilemedi")]
pub struct RngError;

/// Yeni görev: rastgele tuz, `0..=max` aralığında rastgele sayı.
pub fn new_pow(max: u32) -> Result<Pow, RngError> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| RngError)?;
    let mut n = [0u8; 4];
    rng.fill(&mut n).map_err(|_| RngError)?;
    let number = u32::from_le_bytes(n) % (max + 1);
    let salt = hex(&salt);
    Ok(Pow {
        challenge: pow_hash(&salt, u64::from(number)),
        salt,
        max,
    })
}

/// Görevi çözer (testler ve Rust istemcileri için); bulunamazsa `None`.
pub fn solve(salt: &str, challenge: &str, max: u32) -> Option<u64> {
    (0..=u64::from(max)).find(|n| pow_hash(salt, *n) == challenge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec() -> FormSpec {
        serde_json::from_value(json!({
            "fields": [
                {"name": "ad", "type": "text", "required": true},
                {"name": "eposta", "type": "email", "required": true},
                {"name": "mesaj", "type": "long", "max": 100},
                {"name": "adet", "type": "number"},
                {"name": "onay", "type": "bool"}
            ],
            "honeypot": "website"
        }))
        .unwrap()
    }

    #[test]
    fn spec_defaults_and_checks() {
        let s = spec();
        s.check().unwrap();
        assert_eq!(s.pow_max, DEFAULT_POW_MAX);
        assert!(s.enabled);
        let mut dup = s.clone();
        dup.honeypot = Some("ad".into());
        assert!(dup.check().is_err());
        let mut bad = s.clone();
        bad.fields[0].name = "Ad".into();
        assert!(bad.check().is_err());
        assert!(serde_json::from_value::<FormSpec>(json!({"fields": [], "x": 1})).is_err());
        assert!(valid_form_name("iletisim-formu"));
        assert!(!valid_form_name("-x"));
    }

    #[test]
    fn valid_submission_is_cleaned() {
        let c = check_submission(
            &spec(),
            &json!({"ad": " Ayşe ", "eposta": "a@ornek.com", "mesaj": "satır\nikinci",
                    "adet": 3, "onay": true, "website": ""}),
        )
        .unwrap();
        assert_eq!(
            c.data,
            json!({"ad": "Ayşe", "eposta": "a@ornek.com", "mesaj": "satır\nikinci", "adet": 3,
                   "onay": true})
        );
        assert!(c.reasons.is_empty());
    }

    #[test]
    fn invalid_submissions_are_rejected() {
        for (d, why) in [
            (json!({"eposta": "a@ornek.com"}), "gerekli"),
            (json!({"ad": "x", "eposta": "yok"}), "e-posta"),
            (json!({"ad": "x\r\nBcc: y", "eposta": "a@b.co"}), "karakter"),
            (
                json!({"ad": "x", "eposta": "a@b.co", "baska": 1}),
                "bilinmeyen",
            ),
            (json!({"ad": "x", "eposta": "a@b.co", "adet": "3"}), "sayı"),
            (
                json!({"ad": "x", "eposta": "a@b.co", "mesaj": "m".repeat(101)}),
                "100",
            ),
            (json!(["x"]), "nesne"),
        ] {
            let e = check_submission(&spec(), &d).unwrap_err().to_string();
            assert!(e.contains(why), "{d}: {e}");
        }
    }

    #[test]
    fn spam_signals_are_reasons() {
        let c = check_submission(
            &spec(),
            &json!({"ad": "x", "eposta": "a@mailinator.com", "website": "http://spam",
                    "mesaj": "http://a https://b www.c"}),
        )
        .unwrap();
        assert_eq!(c.reasons, ["honeypot", "disposable_email", "links"]);
    }

    #[test]
    fn pow_round_trip() {
        let p = new_pow(2000).unwrap();
        let n = solve(&p.salt, &p.challenge, p.max).unwrap();
        assert_eq!(pow_hash(&p.salt, n), p.challenge);
        assert_eq!(
            pow_hash("abc", 123),
            "6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090"
        );
    }
}
