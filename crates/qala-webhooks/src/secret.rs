use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

const PREFIX: &str = "whsec_";
const LEN: usize = 24;

/// Signing secret; shown to the user once as `whsec_<base64>`.
pub struct WebhookSecret(Vec<u8>);

impl std::fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebhookSecret(..)")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid webhook secret")]
pub struct InvalidSecret;

impl WebhookSecret {
    pub fn generate() -> Result<Self, InvalidSecret> {
        let mut b = vec![0u8; LEN];
        SystemRandom::new()
            .fill(&mut b)
            .map_err(|_| InvalidSecret)?;
        Ok(Self(b))
    }

    /// Base64, with or without the `whsec_` prefix.
    pub fn parse(s: &str) -> Result<Self, InvalidSecret> {
        let b = STANDARD
            .decode(s.strip_prefix(PREFIX).unwrap_or(s))
            .map_err(|_| InvalidSecret)?;
        if b.len() < 16 {
            return Err(InvalidSecret);
        }
        Ok(Self(b))
    }

    pub fn from_bytes(b: Vec<u8>) -> Self {
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The form shown to the user.
    pub fn reveal(&self) -> String {
        format!("{PREFIX}{}", STANDARD.encode(&self.0))
    }
}

impl Drop for WebhookSecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Value of the `webhook-signature` header.
pub fn sign(secret: &WebhookSecret, id: &str, timestamp: i64, body: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(id.as_bytes());
    ctx.update(b".");
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body.as_bytes());
    format!("v1,{}", STANDARD.encode(ctx.sign().as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example from the Standard Webhooks specification.
    #[test]
    fn matches_reference_vector() {
        let s = WebhookSecret::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
        assert_eq!(
            sign(
                &s,
                "msg_p5jXN8AQM9LWM0D4loKWxJek",
                1614265330,
                r#"{"test": 2432232314}"#
            ),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
    }

    #[test]
    fn generated_secret_roundtrips() {
        let s = WebhookSecret::generate().unwrap();
        let shown = s.reveal();
        assert!(shown.starts_with("whsec_"));
        assert_eq!(
            WebhookSecret::parse(&shown).unwrap().as_bytes(),
            s.as_bytes()
        );
        assert!(WebhookSecret::parse("whsec_short").is_err());
    }
}
