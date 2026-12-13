//! Public forms (write endpoints without a session, such as a contact form).
//!
//! This crate does not touch the database: it parses the form definition, validates
//! submissions, generates the proof-of-work challenge and runs content checks. Storage, the
//! single-use challenge and the spam box live in the tenant database (`qala.forms`,
//! `qala.form_submit`).

use std::collections::BTreeSet;

use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The type of a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    /// Single-line text (default at most 200 characters); line breaks are not accepted.
    Text,
    /// Multi-line text (default at most 5000 characters).
    Long,
    Email,
    Number,
    Bool,
}

/// Field definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: FieldType,
    #[serde(default)]
    pub required: bool,
    /// Maximum number of characters in text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
}

/// Form definition (body of the admin endpoint `PUT /forms/{name}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSpec {
    pub fields: Vec<Field>,
    /// Invisible honeypot field: if filled in, the submission goes to the spam box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honeypot: Option<String>,
    /// Proof-of-work difficulty: the largest number the client will try.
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
/// A submission with more links than this goes to the spam box.
pub const MAX_LINKS: usize = 2;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FormError {
    #[error("invalid form definition: {0}")]
    Spec(String),
    #[error("{0}")]
    Invalid(String),
}

/// Field name: starts with a lowercase letter or `_`, `a-z 0-9 _`, at most 63.
fn valid_name(s: &str) -> bool {
    s.bytes()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        && s.len() <= 63
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Form name: starts with a lowercase letter / digit, `a-z 0-9 _ -`, at most 63.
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
            return bad(format!("must have 1-{MAX_FIELDS} fields"));
        }
        let mut seen = BTreeSet::new();
        for f in &self.fields {
            if !valid_name(&f.name) {
                return bad(format!("invalid field name: {:?}", f.name));
            }
            if !seen.insert(f.name.as_str()) {
                return bad(format!("duplicate field: {}", f.name));
            }
            if f.max.is_some_and(|m| m == 0 || m > 50_000) {
                return bad(format!("{}: max must be 1-50000", f.name));
            }
        }
        if let Some(h) = &self.honeypot
            && (!valid_name(h) || seen.contains(h.as_str()))
        {
            return bad(format!(
                "honeypot field name is invalid or matches a field: {h:?}"
            ));
        }
        if !(1000..=10_000_000).contains(&self.pow_max) {
            return bad("pow_max must be 1000-10000000".into());
        }
        Ok(())
    }
}

/// Validated submission: only the defined fields, with spam reasons.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub data: Value,
    pub reasons: Vec<&'static str>,
}

/// Disposable email services (short, hand-maintained list).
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

/// Validates a submission against the definition. Bad data is `Invalid` (the client fixes it);
/// spam signals are not errors and are written to `reasons`.
pub fn check_submission(spec: &FormSpec, data: &Value) -> Result<Checked, FormError> {
    let bad = |m: String| Err(FormError::Invalid(m));
    let Value::Object(obj) = data else {
        return bad("data must be an object".into());
    };
    let mut reasons = Vec::new();
    for k in obj.keys() {
        let known = spec.fields.iter().any(|f| &f.name == k) || spec.honeypot.as_ref() == Some(k);
        if !known {
            return bad(format!("unknown field: {k}"));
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
                return bad(format!("{} is required", f.name));
            }
            continue;
        };
        let value = match f.ty {
            FieldType::Text | FieldType::Long | FieldType::Email => {
                let Some(s) = v.as_str() else {
                    return bad(format!("{} must be text", f.name));
                };
                let s = s.trim();
                let max = f.max.unwrap_or(match f.ty {
                    FieldType::Long => 5000,
                    FieldType::Email => 254,
                    _ => 200,
                }) as usize;
                if s.chars().count() > max {
                    return bad(format!("{} can be at most {max} characters", f.name));
                }
                let multiline = f.ty == FieldType::Long;
                if s.chars()
                    .any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t')))
                {
                    return bad(format!("{} contains a disallowed character", f.name));
                }
                if f.ty == FieldType::Email {
                    if !valid_email(s) {
                        return bad(format!("{} must be a valid email address", f.name));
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
                    return bad(format!("{} must be a number", f.name));
                }
                v.clone()
            }
            FieldType::Bool => {
                if !v.is_boolean() {
                    return bad(format!("{} must be true / false", f.name));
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

/// Proof-of-work challenge (ALTCHA format). `number` stays on the server and is not sent to
/// the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pow {
    pub salt: String,
    pub challenge: String,
    pub max: u32,
}

/// `sha256(salt || number)` (hex).
pub fn pow_hash(salt: &str, number: u64) -> String {
    hex(digest(&SHA256, format!("{salt}{number}").as_bytes()).as_ref())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Debug, thiserror::Error)]
#[error("failed to generate random bytes")]
pub struct RngError;

/// New challenge: random salt, random number in `0..=max`.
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

/// Solves the challenge (for tests and Rust clients); `None` if not found.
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
                {"name": "name", "type": "text", "required": true},
                {"name": "email", "type": "email", "required": true},
                {"name": "message", "type": "long", "max": 100},
                {"name": "count", "type": "number"},
                {"name": "consent", "type": "bool"}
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
        dup.honeypot = Some("name".into());
        assert!(dup.check().is_err());
        let mut bad = s.clone();
        bad.fields[0].name = "Name".into();
        assert!(bad.check().is_err());
        assert!(serde_json::from_value::<FormSpec>(json!({"fields": [], "x": 1})).is_err());
        assert!(valid_form_name("contact-form"));
        assert!(!valid_form_name("-x"));
    }

    #[test]
    fn valid_submission_is_cleaned() {
        let c = check_submission(
            &spec(),
            &json!({"name": " Alice ", "email": "a@example.com", "message": "line\nsecond",
                    "count": 3, "consent": true, "website": ""}),
        )
        .unwrap();
        assert_eq!(
            c.data,
            json!({"name": "Alice", "email": "a@example.com", "message": "line\nsecond",
                   "count": 3, "consent": true})
        );
        assert!(c.reasons.is_empty());
    }

    #[test]
    fn invalid_submissions_are_rejected() {
        for (d, why) in [
            (json!({"email": "a@example.com"}), "required"),
            (json!({"name": "x", "email": "none"}), "valid email"),
            (
                json!({"name": "x\r\nBcc: y", "email": "a@b.co"}),
                "character",
            ),
            (
                json!({"name": "x", "email": "a@b.co", "other": 1}),
                "unknown",
            ),
            (
                json!({"name": "x", "email": "a@b.co", "count": "3"}),
                "number",
            ),
            (
                json!({"name": "x", "email": "a@b.co", "message": "m".repeat(101)}),
                "100",
            ),
            (json!(["x"]), "object"),
        ] {
            let e = check_submission(&spec(), &d).unwrap_err().to_string();
            assert!(e.contains(why), "{d}: {e}");
        }
    }

    #[test]
    fn spam_signals_are_reasons() {
        let c = check_submission(
            &spec(),
            &json!({"name": "x", "email": "a@mailinator.com", "website": "http://spam",
                    "message": "http://a https://b www.c"}),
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
