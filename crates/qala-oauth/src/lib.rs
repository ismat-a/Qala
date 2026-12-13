//! OAuth 2.0 / OpenID Connect ile giriş: sağlayıcı arayüzü ve hazır ayarlar.
//!
//! Akış (authorization code + PKCE, RFC 9700'e göre): sunucu `state` ve PKCE doğrulayıcısını
//! üretip saklar, kullanıcıyı [`Provider::authorize_url`]'e yönlendirir; dönüşte kodu
//! [`Provider::exchange`] ile sağlayıcının token ucunda (gizli anahtarla) değiştirir ve
//! kullanıcı bilgisini (`sub`, e-posta, doğrulanmış mı) okur. Access token istemciye hiç gitmez.
//!
//! Kimlik, token ucundan TLS üzerinden doğrudan alınan access token'la userinfo ucundan okunur;
//! bu yüzden ID token imzası doğrulanmaz ve `nonce` gerekmez (kod tarayıcıdan geçer ama PKCE +
//! gizli anahtar olmadan değiştirilemez).
//!
//! Hazır ayarlar: [`Kind::Github`], [`Kind::Google`] ve uç adresleri elle verilen [`Kind::Oidc`].
//! Gerçek sağlayıcılar istemci kimliği ve gizli anahtar ister (sağlayıcının geliştirici
//! konsolunda uygulama kaydı); testler yerel bir sahte sağlayıcıyla [`OAuth2`]'yi uçtan uca
//! dener. Başka bir sağlayıcı için [`Provider`] uygulanabilir.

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
    #[error("sağlayıcı ayarı geçersiz: {0}")]
    Config(String),
    #[error("sağlayıcıya ulaşılamadı: {0}")]
    Http(#[from] qala_webhooks::SendError),
    #[error("sağlayıcı kodu kabul etmedi ({0})")]
    Exchange(String),
    #[error("sağlayıcı yanıtı anlaşılamadı: {0}")]
    Response(&'static str),
}

/// Sağlayıcının bildirdiği kullanıcı.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Sağlayıcıdaki değişmez kimlik (`sub`, GitHub'da sayısal `id`).
    pub subject: String,
    pub email: Option<String>,
    /// Sağlayıcı e-postanın sahibini doğruladı mı.
    pub email_verified: bool,
}

/// Yetkilendirme adresi için girdiler.
#[derive(Debug, Clone, Copy)]
pub struct Authorize<'a> {
    pub state: &'a str,
    pub code_challenge: &'a str,
    pub redirect_uri: &'a str,
}

pub type ExchangeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Identity, OAuthError>> + Send + 'a>>;

/// Takılabilir sağlayıcı.
pub trait Provider: Send + Sync + fmt::Debug {
    fn authorize_url(&self, a: &Authorize<'_>) -> String;
    /// Kodu token'a çevirip kullanıcıyı okur. `verifier` PKCE doğrulayıcısı.
    fn exchange<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a str,
        redirect_uri: &'a str,
    ) -> ExchangeFuture<'a>;
}

/// Hazır ayar türü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Github,
    Google,
    /// Uç adresleri elle verilen OpenID Connect sağlayıcısı (Keycloak, Authentik, Zitadel, ...).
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

/// Gizli anahtar dışındaki ayar (meta'da açık saklanır).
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
    /// GitHub OAuth uygulaması (`https://github.com/settings/developers`).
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

    /// Google OAuth istemcisi (Google Cloud konsolu → Credentials → OAuth client ID, Web).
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

    /// Genel OIDC: uçlar sağlayıcının `/.well-known/openid-configuration` belgesinden alınır.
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

    /// Adresler mutlak `https` (geliştirmede `allow_http` ile `http`), istemci kimliği dolu.
    pub fn validate(&self, allow_http: bool) -> Result<(), OAuthError> {
        let bad = |m: &str| Err(OAuthError::Config(m.into()));
        if self.client_id.is_empty() || self.client_id.len() > 512 {
            return bad("client_id boş ya da çok uzun");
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
                return bad(&format!("{name} mutlak https adresi olmalı"));
            }
        }
        if self.scopes.iter().any(|s| s.is_empty() || s.contains(' ')) {
            return bad("kapsamlar boşluksuz olmalı");
        }
        Ok(())
    }
}

/// Standart OAuth 2.0 authorization code + PKCE istemcisi; kullanıcıyı ayara göre okur.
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
            serde_json::from_slice(&body).map_err(|_| OAuthError::Response("token yanıtı"))?;
        // GitHub hatayı 200 ile ve `error` alanında döner.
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
            .ok_or(OAuthError::Response("access_token yok"))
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
        serde_json::from_slice(&body).map_err(|_| OAuthError::Response("userinfo yanıtı"))
    }

    async fn identity(&self, token: &str) -> Result<Identity, OAuthError> {
        let info = self.get_json(&self.config.userinfo_url, token).await?;
        match self.config.kind {
            Kind::Github => {
                let subject = match &info["id"] {
                    Value::Number(n) => n.to_string(),
                    _ => return Err(OAuthError::Response("GitHub id yok")),
                };
                // `/user`'daki e-posta herkese açık olandır ve doğrulandığı söylenmez; birincil ve
                // doğrulanmış adres `/user/emails`'ten.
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
                    .ok_or(OAuthError::Response("sub yok"))?
                    .to_owned();
                // Bazı sağlayıcılar `"true"` metni döner.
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

/// 32 rastgele bayt, base64url (state, PKCE doğrulayıcısı, tek kullanımlık kod).
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
        .expect("sistem rastgele üreteci");
    URL_SAFE_NO_PAD.encode(b)
}

/// PKCE S256: `base64url(sha256(verifier))`.
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ))
}

/// Saklamak için özet (state ve tek kullanımlık kod düz metin tutulmaz).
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
        // RFC 7636 Ek B.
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
            Config::google("istemci"),
            SecretString::from("gizli"),
            Client::new(false),
        );
        let u = p.authorize_url(&Authorize {
            state: "durum",
            code_challenge: "meydan",
            redirect_uri: "https://api.ornek.com/p/1/v1/auth/oauth/google/callback",
        });
        assert!(u.starts_with("https://accounts.google.com/o/oauth2/v2/auth?response_type=code"));
        for part in [
            "client_id=istemci",
            "state=durum",
            "code_challenge=meydan",
            "code_challenge_method=S256",
            "scope=openid+email",
            "redirect_uri=https%3A%2F%2Fapi.ornek.com%2Fp%2F1%2Fv1%2Fauth%2Foauth%2Fgoogle%2Fcallback",
        ] {
            assert!(u.contains(part), "{u} / {part}");
        }
        assert!(!u.contains("gizli"));
    }
}
