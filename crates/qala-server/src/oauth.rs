//! OAuth / OIDC sign-in endpoints (`docs/oauth.md`).
//!
//! - `GET /p/{id}/v1/auth/oauth`: names of the enabled providers (for sign-in buttons)
//! - `GET /p/{id}/v1/auth/oauth/{name}?apikey=&redirect_to=`: redirects to the provider
//! - `GET /p/{id}/v1/auth/oauth/{name}/callback?code=&state=`: the provider's return; goes back
//!   to the app with `redirect_to?qala_code=…` (or `?error=…`)
//! - `POST /p/{id}/v1/auth/token?grant_type=oauth_code` `{"code"}`: exchanges the code for a
//!   session
//!
//! The origin of `redirect_to` must be in the project's CORS list (no open redirect). Tokens are
//! never carried in the URL; the single-use code is valid for 2 minutes. If the server was not
//! set up with `with_oauth`, the endpoints return 404.

use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qala_auth::{Auth, OAuthLogin};
use qala_db::MasterKeys;
use qala_db::envelope::{SecretPurpose, open_project_secret};
use qala_oauth::{Authorize, Config, OAuth2, Provider, code_challenge, random_token, token_hash};
use qala_types::{ApiError, ProjectId};
use serde::Deserialize;

use crate::{ApiResult, Peer, json_text, limited_project};

/// Server-side settings: base of the callback URL, SSRF-protected client, master keys.
#[derive(Debug, Clone)]
pub struct OAuthWeb {
    public_url: String,
    http: qala_webhooks::Client,
    master: Arc<MasterKeys>,
}

impl OAuthWeb {
    /// `public_url`: the server's externally visible base (`https://api.example.com`), with no
    /// trailing `/`.
    pub fn new(
        public_url: impl Into<String>,
        http: qala_webhooks::Client,
        master: Arc<MasterKeys>,
    ) -> Self {
        Self {
            public_url: public_url.into().trim_end_matches('/').to_owned(),
            http,
            master,
        }
    }

    fn callback(&self, project: ProjectId, provider: &str) -> String {
        format!(
            "{}/p/{}/v1/auth/oauth/{provider}/callback",
            self.public_url,
            project.get()
        )
    }

    async fn provider(&self, auth: &Auth, project: ProjectId, name: &str) -> ApiResult<OAuth2> {
        if !valid_name(name) {
            return Err(ApiError::NotFound.into());
        }
        let row = auth
            .meta()
            .oauth_provider(project, name)
            .await
            .map_err(ApiError::internal)?
            .filter(|r| r.enabled)
            .ok_or(ApiError::NotFound)?;
        let config: Config = serde_json::from_value(row.config)
            .map_err(|_| ApiError::internal("could not read OAuth settings"))?;
        let mut plain = open_project_secret(
            &self.master,
            project,
            SecretPurpose::OAuthClientSecret,
            &row.secret,
        )
        .map_err(ApiError::internal)?;
        let secret = String::from_utf8(std::mem::take(&mut plain))
            .map_err(|_| ApiError::internal("OAuth client secret is corrupt"))?;
        Ok(OAuth2::new(config, secret.into(), self.http.clone()))
    }
}

/// Adds the OAuth endpoint settings to the router.
pub fn with_oauth(router: axum::Router, web: OAuthWeb) -> axum::Router {
    router.layer(Extension(Arc::new(web)))
}

type Web = Option<Extension<Arc<OAuthWeb>>>;

fn web_of(w: Web) -> ApiResult<Arc<OAuthWeb>> {
    Ok(w.ok_or(ApiError::NotFound)?.0)
}

pub(crate) fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// `scheme://host[:port]`; http(s) only, no user info and no fragment.
fn origin_of(url: &str) -> Option<&str> {
    if url.len() > 2048 || url.contains(['#', '\\', ' ', '\r', '\n', '\t']) {
        return None;
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let host = &rest[..end];
    if host.is_empty() || host.contains('@') {
        return None;
    }
    Some(&url[..url.len() - rest.len() + end])
}

fn with_param(redirect_to: &str, key: &str, value: &str) -> String {
    let sep = if redirect_to.contains('?') { '&' } else { '?' };
    let q = form_urlencoded::Serializer::new(String::new())
        .append_pair(key, value)
        .finish();
    format!("{redirect_to}{sep}{q}")
}

fn redirect(to: &str) -> ApiResult<Response> {
    let loc = HeaderValue::from_str(to).map_err(|_| ApiError::internal("invalid redirect"))?;
    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, loc),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ],
    )
        .into_response())
}

pub(crate) async fn list(
    State(auth): State<Arc<Auth>>,
    web: Web,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    web_of(web)?;
    let project = crate::project(&auth, id, &headers).await?;
    let names: Vec<String> = auth
        .meta()
        .oauth_providers(project)
        .await
        .map_err(ApiError::internal)?
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| r.name)
        .collect();
    Ok(json_text(
        StatusCode::OK,
        serde_json::json!({ "providers": names }).to_string(),
    ))
}

#[derive(Deserialize)]
pub(crate) struct StartQuery {
    apikey: Option<String>,
    redirect_to: Option<String>,
}

pub(crate) async fn start(
    State(auth): State<Arc<Auth>>,
    web: Web,
    Path((id, name)): Path<(i64, String)>,
    Query(q): Query<StartQuery>,
    peer: Peer,
    mut headers: HeaderMap,
) -> ApiResult<Response> {
    let web = web_of(web)?;
    // A browser redirect cannot add headers, so the publishable key is in the query string.
    if let Some(k) = q
        .apikey
        .as_deref()
        .and_then(|k| HeaderValue::from_str(k).ok())
    {
        headers.insert("apikey", k);
    }
    let project = limited_project(&auth, id, &headers, peer).await?;
    let redirect_to = q
        .redirect_to
        .ok_or_else(|| ApiError::InvalidInput("redirect_to is required".into()))?;
    let origin = origin_of(&redirect_to).ok_or_else(|| {
        ApiError::InvalidInput("redirect_to must be an absolute http(s) URL".into())
    })?;
    let allowed = auth.cors_origins(project).await?;
    if !allowed.is_some_and(|l| l.iter().any(|o| o == origin)) {
        return Err(ApiError::InvalidInput(
            "the origin of redirect_to is not in the project's CORS list".into(),
        )
        .into());
    }
    let provider = web.provider(&auth, project, &name).await?;
    let (state, verifier) = (random_token(), random_token());
    auth.meta()
        .put_oauth_state(project, &name, &token_hash(&state), &verifier, &redirect_to)
        .await
        .map_err(ApiError::internal)?;
    let url = provider.authorize_url(&Authorize {
        state: &state,
        code_challenge: &code_challenge(&verifier),
        redirect_uri: &web.callback(project, &name),
    });
    redirect(&url)
}

#[derive(Deserialize)]
pub(crate) struct CallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

pub(crate) async fn callback(
    State(auth): State<Arc<Auth>>,
    web: Web,
    Path((id, name)): Path<(i64, String)>,
    Query(q): Query<CallbackQuery>,
) -> ApiResult<Response> {
    let web = web_of(web)?;
    let project = ProjectId::new(id).ok_or(ApiError::NotFound)?;
    if !valid_name(&name) {
        return Err(ApiError::NotFound.into());
    }
    let expired =
        || ApiError::InvalidInput("the sign-in request expired or is invalid; try again".into());
    let state = q
        .state
        .as_deref()
        .filter(|s| s.len() <= 128)
        .ok_or_else(expired)?;
    let st = auth
        .meta()
        .take_oauth_state(project, &name, &token_hash(state))
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(expired)?;
    let back = |err: &str| redirect(&with_param(&st.redirect_to, "error", err));
    if q.error.is_some() {
        return back("access_denied");
    }
    let Some(code) = q
        .code
        .as_deref()
        .filter(|c| !c.is_empty() && c.len() <= 2048)
    else {
        return back("invalid_request");
    };
    let provider = web.provider(&auth, project, &name).await?;
    let identity = match provider
        .exchange(code, &st.verifier, &web.callback(project, &name))
        .await
    {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(project = id, provider = %name, error = %e, "OAuth code exchange failed");
            return back("provider_error");
        }
    };
    let Some(email) = identity.email.filter(|_| identity.email_verified) else {
        return back("email_not_verified");
    };
    match auth
        .oauth_complete(project, &name, &identity.subject, &email)
        .await
    {
        Ok(OAuthLogin::Code(c)) => redirect(&with_param(&st.redirect_to, "qala_code", &c)),
        Ok(OAuthLogin::EmailTaken) => back("email_taken"),
        Err(qala_auth::AuthError::InvalidEmail) => back("email_not_verified"),
        Err(e) => {
            tracing::warn!(project = id, provider = %name, error = %e, "OAuth sign-in failed");
            back("server_error")
        }
    }
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

pub(crate) fn code_grant(body: &[u8]) -> ApiResult<String> {
    serde_json::from_slice::<CodeBody>(body)
        .map(|b| b.code)
        .map_err(|_| ApiError::InvalidInput("body must be {\"code\"}".into()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_and_names() {
        assert_eq!(
            origin_of("https://app.example.com/login?x=1"),
            Some("https://app.example.com")
        );
        assert_eq!(
            origin_of("http://localhost:3000"),
            Some("http://localhost:3000")
        );
        assert_eq!(
            origin_of("http://localhost:3000?a"),
            Some("http://localhost:3000")
        );
        for bad in [
            "javascript:alert(1)",
            "//evil.com",
            "https://u@evil.com/",
            "https://app.example.com/#x",
            "https:///x",
            "ftp://a/",
        ] {
            assert_eq!(origin_of(bad), None, "{bad}");
        }
        assert_eq!(
            with_param("https://a/b?x=1", "qala_code", "k+l"),
            "https://a/b?x=1&qala_code=k%2Bl"
        );
        assert!(valid_name("github") && valid_name("corp-sso"));
        assert!(!valid_name("") && !valid_name("A") && !valid_name("1a") && !valid_name("a/b"));
    }
}
