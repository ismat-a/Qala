//! Sign-in with OAuth 2.0 / OpenID Connect: provider interface and presets.
//!
//! Flow (authorization code + PKCE, per RFC 9700): the server generates and stores the `state`
//! and the PKCE verifier and redirects the user to [`Provider::authorize_url`]; on return it
//! exchanges the code at the provider's token endpoint (with the client secret) through
//! [`Provider::exchange`] and reads the user info (`sub`, email, whether it is verified). The
//! access token never reaches the client.
//!
//! The identity is read from the userinfo endpoint with the access token received directly from
//! the token endpoint over TLS; so the ID token signature is not verified and no `nonce` is
//! needed (the code passes through the browser but cannot be exchanged without PKCE + secret).
//!
//! Presets: [`Kind::Github`], [`Kind::Google`] and [`Kind::Oidc`] with endpoints given by hand.
//! Real providers require a client ID and secret (an app registration in the provider's
//! developer console); tests exercise [`OAuth2`] end to end against a local fake provider.
//! [`Provider`] can be implemented for other providers.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qala_webhooks::{Client, Fetch};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_RESPONSE: usize = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    #[error("invalid provider settings: {0}")]
    Config(String),
    #[error("could not reach the provider: {0}")]
    Http(#[from] qala_webhooks::SendError),
    #[error("the provider did not accept the code ({0})")]
    Exchange(String),
    #[error("could not parse the provider response: {0}")]
    Response(&'static str),
}

/// The user as reported by the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Stable identifier at the provider (`sub`, the numeric `id` on GitHub).
    pub subject: String,
    pub email: Option<String>,
    /// Whether the provider verified ownership of the email.
    pub email_verified: bool,
}

/// Inputs for the authorization URL.
#[derive(Debug, Clone, Copy)]
pub struct Authorize<'a> {
    pub state: &'a str,
    pub code_challenge: &'a str,
    pub redirect_uri: &'a str,
}

pub type ExchangeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Identity, OAuthError>> + Send + 'a>>;

/// Pluggable provider.
pub trait Provider: Send + Sync + fmt::Debug {
    fn authorize_url(&self, a: &Authorize<'_>) -> String;
    /// Exchanges the code for a token and reads the user. `verifier` is the PKCE verifier.
    fn exchange<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a str,
        redirect_uri: &'a str,
    ) -> ExchangeFuture<'a>;
}

/// Preset kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Github,
    Google,
    /// OpenID Connect provider with endpoints given by hand (Keycloak, Authentik, Zitadel, ...).
    Oidc,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "github" => Some(Self::Github),
            "google" => Some(Self::Google),
            "oidc" => Some(Self::Oidc),
            _ => None,
        }
    }
}

/// Settings other than the secret (stored in plain form in meta).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub kind: Kind,
    pub client_id: String,
    pub authorize_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub scopes: Vec<String>,
}

impl Config {
    /// GitHub OAuth app (`https://github.com/settings/developers`).
    pub fn github(client_id: impl Into<String>) -> Self {
        Self {
            kind: Kind::Github,
            client_id: client_id.into(),
            authorize_url: "https://github.com/login/oauth/authorize".into(),
            token_url: "https://github.com/login/oauth/access_token".into(),
            userinfo_url: "https://api.github.com/user".into(),
            scopes: vec!["read:user".into(), "user:email".into()],
        }
    }

    /// Google OAuth client (Google Cloud console → Credentials → OAuth client ID, Web).
    pub fn google(client_id: impl Into<String>) -> Self {
        Self {
            kind: Kind::Google,
            client_id: client_id.into(),
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            userinfo_url: "https://openidconnect.googleapis.com/v1/userinfo".into(),
            scopes: vec!["openid".into(), "email".into()],
        }
    }

    /// Generic OIDC: endpoints come from the provider's `/.well-known/openid-configuration`.
    pub fn oidc(
        client_id: impl Into<String>,
        authorize_url: impl Into<String>,
        token_url: impl Into<String>,
        userinfo_url: impl Into<String>,
    ) -> Self {
        Self {
            kind: Kind::Oidc,
            client_id: client_id.into(),
            authorize_url: authorize_url.into(),
            token_url: token_url.into(),
            userinfo_url: userinfo_url.into(),
            scopes: vec!["openid".into(), "email".into()],
        }
    }

    /// URLs are absolute `https` (`http` with `allow_http` in development), client ID is set.
    pub fn validate(&self, allow_http: bool) -> Result<(), OAuthError> {
        let bad = |m: &str| Err(OAuthError::Config(m.into()));
        if self.client_id.is_empty() || self.client_id.len() > 512 {
            return bad("client_id is empty or too long");
        }
        for (name, u) in [
            ("authorize_url", &self.authorize_url),
            ("token_url", &self.token_url),
            ("userinfo_url", &self.userinfo_url),
        ] {
            let ok = u.len() <= 2048
                && (u.starts_with("https://") || (allow_http && u.starts_with("http://")))
                && !u.contains(['#', ' ', '\n', '\r']);
            if !ok {
                return bad(&format!("{name} must be an absolute https URL"));
            }
        }
        if self.scopes.iter().any(|s| s.is_empty() || s.contains(' ')) {
            return bad("scopes must not contain spaces");
        }
        Ok(())
    }
}

/// Standard OAuth 2.0 authorization code + PKCE client; reads the user according to the settings.
pub struct OAuth2 {
    config: Config,
    secret: SecretString,
    http: Client,
}

impl fmt::Debug for OAuth2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OAuth2 {
    pub fn new(config: Config, secret: SecretString, http: Client) -> Self {
        Self {
            config,
            secret,
            http,
        }
    }

    async fn token(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<String, OAuthError> {
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("client_id", &self.config.client_id)
            .append_pair("client_secret", self.secret.expose_secret())
            .append_pair("code_verifier", verifier)
            .finish();
        let (status, body) = self
            .http
            .fetch(Fetch {
                method: http::Method::POST,
                url: &self.config.token_url,
                headers: &[("accept", "application/json")],
                body: Some(("application/x-www-form-urlencoded", form.into_bytes())),
                max_body: MAX_RESPONSE,
            })
            .await?;
        let v: Value =
            serde_json::from_slice(&body).map_err(|_| OAuthError::Response("token response"))?;
        // GitHub returns errors with status 200 in the `error` field.
        if let Some(e) = v.get("error").and_then(Value::as_str) {
            return Err(OAuthError::Exchange(clip(e)));
        }
        if !(200..300).contains(&status) {
            return Err(OAuthError::Exchange(format!("HTTP {status}")));
        }
        v.get("access_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .ok_or(OAuthError::Response("missing access_token"))
    }

    async fn get_json(&self, url: &str, token: &str) -> Result<Value, OAuthError> {
        let auth = format!("Bearer {token}");
        let (status, body) = self
            .http
            .fetch(Fetch {
                method: http::Method::GET,
                url,
                headers: &[("authorization", &auth), ("accept", "application/json")],
                body: None,
                max_body: MAX_RESPONSE,
            })
            .await?;
        if !(200..300).contains(&status) {
            return Err(OAuthError::Exchange(format!("userinfo HTTP {status}")));
        }
        serde_json::from_slice(&body).map_err(|_| OAuthError::Response("userinfo response"))
    }

    async fn identity(&self, token: &str) -> Result<Identity, OAuthError> {
        let info = self.get_json(&self.config.userinfo_url, token).await?;
        match self.config.kind {
            Kind::Github => {
                let subject = match &info["id"] {
                    Value::Number(n) => n.to_string(),
                    _ => return Err(OAuthError::Response("missing GitHub id")),
                };
                // The email on `/user` is the public one and is not marked as verified; the
                // primary, verified address comes from `/user/emails`.
                let emails = self
                    .get_json(&format!("{}/emails", self.config.userinfo_url), token)
                    .await?;
                let primary = emails.as_array().and_then(|a| {
                    a.iter().find(|e| {
                        e["primary"].as_bool() == Some(true)
                            && e["verified"].as_bool() == Some(true)
                    })
                });
                Ok(Identity {
                    subject,
                    email: primary.and_then(|e| e["email"].as_str()).map(str::to_owned),
                    email_verified: primary.is_some(),
                })
            }
            Kind::Google | Kind::Oidc => {
                let subject = info["sub"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(OAuthError::Response("missing sub"))?
                    .to_owned();
                // Some providers return the string `"true"`.
                let verified = match &info["email_verified"] {
                    Value::Bool(b) => *b,
                    Value::String(s) => s == "true",
                    _ => false,
                };
                Ok(Identity {
                    subject,
                    email: info["email"].as_str().map(str::to_owned),
                    email_verified: verified,
                })
            }
        }
    }
}

impl Provider for OAuth2 {
    fn authorize_url(&self, a: &Authorize<'_>) -> String {
        let q = form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", a.redirect_uri)
            .append_pair("scope", &self.config.scopes.join(" "))
            .append_pair("state", a.state)
            .append_pair("code_challenge", a.code_challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let sep = if self.config.authorize_url.contains('?') {
            '&'
        } else {
            '?'
        };
        format!("{}{sep}{q}", self.config.authorize_url)
    }

    fn exchange<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a str,
        redirect_uri: &'a str,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            let token = self.token(code, verifier, redirect_uri).await?;
            self.identity(&token).await
        })
    }
}

fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(100).collect()
}

/// 32 random bytes, base64url (state, PKCE verifier, single-use code).
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
        .expect("system random generator");
    URL_SAFE_NO_PAD.encode(b)
}

/// PKCE S256: `base64url(sha256(verifier))`.
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ))
}

/// Hash for storage (state and single-use codes are not kept in plain text).
pub fn token_hash(token: &str) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_example() {
        // RFC 7636 Appendix B.
        assert_eq!(
            code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let (a, b) = (random_token(), random_token());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
    }

    #[test]
    fn configs_validate() {
        assert!(Config::github("x").validate(false).is_ok());
        assert!(Config::google("x").validate(false).is_ok());
        let local = Config::oidc("x", "http://a/auth", "http://a/token", "http://a/me");
        assert!(local.validate(false).is_err());
        assert!(local.validate(true).is_ok());
        assert!(Config::github("").validate(false).is_err());
        let json = serde_json::to_value(Config::github("abc")).unwrap();
        assert_eq!(json["kind"], "github");
        assert_eq!(
            serde_json::from_value::<Config>(json).unwrap(),
            Config::github("abc")
        );
    }

    #[test]
    fn authorize_url_has_pkce_and_state() {
        let p = OAuth2::new(
            Config::google("client"),
            SecretString::from("secret"),
            Client::new(false),
        );
        let u = p.authorize_url(&Authorize {
            state: "state1",
            code_challenge: "challenge1",
            redirect_uri: "https://api.example.com/p/1/v1/auth/oauth/google/callback",
        });
        assert!(u.starts_with("https://accounts.google.com/o/oauth2/v2/auth?response_type=code"));
        for part in [
            "client_id=client",
            "state=state1",
            "code_challenge=challenge1",
            "code_challenge_method=S256",
            "scope=openid+email",
            "redirect_uri=https%3A%2F%2Fapi.example.com%2Fp%2F1%2Fv1%2Fauth%2Foauth%2Fgoogle%2Fcallback",
        ] {
            assert!(u.contains(part), "{u} / {part}");
        }
        assert!(!u.contains("secret"));
    }
}
