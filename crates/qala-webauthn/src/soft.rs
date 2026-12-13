//! Software authenticator (tests only): produces `navigator.credentials.create()` / `get()`
//! responses with an ES256 key instead of a real device.

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value as Json, json};

use crate::cbor::{Value, encode};
use crate::{FLAG_AT, FLAG_BE, FLAG_UP, FLAG_UV, SHA256, b64, digest, unb64};

#[allow(missing_debug_implementations)]
pub struct SoftAuthenticator {
    pub origin: String,
    pub rp_id: String,
    key: EcdsaKeyPair,
    pub credential_id: Vec<u8>,
    pub counter: u32,
    pub user_handle: Vec<u8>,
    /// User verification flag (UV).
    pub uv: bool,
}

impl SoftAuthenticator {
    pub fn new(rp_id: &str, origin: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let mut id = vec![0u8; 32];
        rng.fill(&mut id).unwrap();
        Self {
            origin: origin.into(),
            rp_id: rp_id.into(),
            key,
            credential_id: id,
            counter: 0,
            user_handle: Vec::new(),
            uv: true,
        }
    }

    fn auth_data(&self, attested: bool) -> Vec<u8> {
        let mut a = digest(&SHA256, self.rp_id.as_bytes()).as_ref().to_vec();
        let mut flags = FLAG_UP | FLAG_BE;
        if self.uv {
            flags |= FLAG_UV;
        }
        if attested {
            flags |= FLAG_AT;
        }
        a.push(flags);
        a.extend(self.counter.to_be_bytes());
        if attested {
            a.extend([0u8; 16]);
            a.extend((self.credential_id.len() as u16).to_be_bytes());
            a.extend(&self.credential_id);
            let p = self.key.public_key().as_ref();
            let cose = Value::Map(vec![
                (Value::Int(1), Value::Int(2)),
                (Value::Int(3), Value::Int(-7)),
                (Value::Int(-1), Value::Int(1)),
                (Value::Int(-2), Value::Bytes(p[1..33].to_vec())),
                (Value::Int(-3), Value::Bytes(p[33..65].to_vec())),
            ]);
            encode(&cose, &mut a);
        }
        a
    }

    fn client_data(&self, ty: &str, options: &Json) -> Vec<u8> {
        json!({
            "type": ty,
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": false
        })
        .to_string()
        .into_bytes()
    }

    /// Registration response from the output of `creation_options`.
    pub fn create(&mut self, options: &Json) -> Json {
        self.user_handle = unb64(options["user"]["id"].as_str().unwrap()).unwrap();
        let client = self.client_data("webauthn.create", options);
        let att = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(vec![])),
            (
                Value::Text("authData".into()),
                Value::Bytes(self.auth_data(true)),
            ),
        ]);
        let mut att_bytes = Vec::new();
        encode(&att, &mut att_bytes);
        json!({
            "id": b64(&self.credential_id),
            "rawId": b64(&self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client),
                "attestationObject": b64(&att_bytes),
                "transports": ["internal"]
            }
        })
    }

    /// Sign-in response from the output of `request_options`; the counter goes up by one.
    pub fn get(&mut self, options: &Json) -> Json {
        self.counter += 1;
        let client = self.client_data("webauthn.get", options);
        let auth = self.auth_data(false);
        let mut msg = auth.clone();
        msg.extend(digest(&SHA256, &client).as_ref());
        let sig = self.key.sign(&SystemRandom::new(), &msg).unwrap();
        json!({
            "id": b64(&self.credential_id),
            "rawId": b64(&self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client),
                "authenticatorData": b64(&auth),
                "signature": b64(sig.as_ref()),
                "userHandle": b64(&self.user_handle)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Error, RelyingParty, creation_options, new_challenge, request_options, verify_assertion,
        verify_registration,
    };

    fn rp() -> RelyingParty {
        RelyingParty::new(
            "example.com",
            "Example",
            vec!["https://app.example.com".into()],
        )
        .unwrap()
    }

    #[test]
    fn register_and_login_roundtrip() {
        let rp = rp();
        let mut dev = SoftAuthenticator::new("example.com", "https://app.example.com");
        let ch = new_challenge();
        let opts = creation_options(&rp, &ch, b"user-1", "alice@example.com", &[]);
        let cred = verify_registration(&rp, &ch, &dev.create(&opts)).unwrap();
        assert_eq!(cred.id, dev.credential_id);
        assert_eq!(cred.alg, -7);
        assert!(cred.backup_eligible);

        let ch2 = new_challenge();
        let ropts = request_options(&rp, &ch2, &[]);
        let resp = dev.get(&ropts);
        let a = verify_assertion(&rp, &ch2, &cred, &resp).unwrap();
        assert_eq!(a.sign_count, 1);

        // Another challenge, another origin, an old counter and a bad signature are rejected.
        assert_eq!(
            verify_assertion(&rp, &new_challenge(), &cred, &resp),
            Err(Error::Rejected("challenge mismatch"))
        );
        let mut stored = cred.clone();
        stored.sign_count = 5;
        assert_eq!(
            verify_assertion(&rp, &ch2, &stored, &resp),
            Err(Error::Rejected("signature counter went backwards"))
        );
        let mut bad = resp.clone();
        let mut sig = unb64(bad["response"]["signature"].as_str().unwrap()).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 1;
        bad["response"]["signature"] = json!(b64(&sig));
        assert!(verify_assertion(&rp, &ch2, &cred, &bad).is_err());

        let other =
            RelyingParty::new("example.com", "x", vec!["https://evil.example.com".into()]).unwrap();
        assert_eq!(
            verify_assertion(&other, &ch2, &cred, &resp),
            Err(Error::Rejected("origin not allowed"))
        );
        let phish = RelyingParty::new("evil.com", "x", vec!["https://app.example.com".into()]);
        assert!(phish.is_err(), "origin must be a subdomain of the RP ID");
    }

    #[test]
    fn user_verification_is_required() {
        let rp = rp();
        let mut dev = SoftAuthenticator::new("example.com", "https://app.example.com");
        dev.uv = false;
        let ch = new_challenge();
        let opts = creation_options(&rp, &ch, b"u", "u", &[]);
        assert_eq!(
            verify_registration(&rp, &ch, &dev.create(&opts)),
            Err(Error::Rejected("user verification (UV) missing"))
        );
        let mut dev = SoftAuthenticator::new("other.com", "https://app.example.com");
        assert_eq!(
            verify_registration(&rp, &ch, &dev.create(&opts)),
            Err(Error::Rejected("RP ID hash mismatch"))
        );
    }
}
