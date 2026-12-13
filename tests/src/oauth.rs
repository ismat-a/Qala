//! OAuth login end to end: with a fake OIDC provider running locally (token and userinfo
//! endpoints, checking PKCE and the client secret): start → provider → callback → `qala_code` →
//! session. No real GitHub / Google keys are needed; the only provider-specific part is reading
//! the user (unit tests live in `qala-oauth`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use qala_db::{MasterKey, MasterKeys, SecretPurpose};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

const SECRET: &str = "fake-client-secret";
const CLIENT: &str = "qala-test-client";
const PUBLIC: &str = "http://qala.test";
const APP: &str = "http://localhost:5173";

/// A code issued by the provider: PKCE challenge, redirect URI and the user who will sign in.
type Codes = HashMap<String, (String, String, Value)>;

#[derive(Default)]
struct Fake {
    codes: Mutex<Codes>,
    tokens: Mutex<HashMap<String, Value>>,
}

fn s256(verifier: &str) -> String {
    use base64::Engine;
    let d = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d.as_ref())
}

async fn fake_token(State(f): State<Arc<Fake>>, body: Bytes) -> impl IntoResponse {
    let form: HashMap<String, String> = form_urlencoded::parse(&body).into_owned().collect();
    let err = |e: &str| (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": e })));
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("client_id").map(String::as_str) != Some(CLIENT)
        || form.get("client_secret").map(String::as_str) != Some(SECRET)
    {
        return err("invalid_client");
    }
    let Some((challenge, redirect, user)) = form
        .get("code")
        .and_then(|c| f.codes.lock().unwrap().remove(c))
    else {
        return err("invalid_grant");
    };
    if form.get("redirect_uri") != Some(&redirect)
        || form.get("code_verifier").map(|v| s256(v)) != Some(challenge)
    {
        return err("invalid_grant");
    }
    let token = format!("at-{}", uuid::Uuid::now_v7());
    f.tokens.lock().unwrap().insert(token.clone(), user);
    (
        StatusCode::OK,
        axum::Json(json!({ "access_token": token, "token_type": "Bearer" })),
    )
}

async fn fake_userinfo(State(f): State<Arc<Fake>>, headers: HeaderMap) -> impl IntoResponse {
    let user = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|t| f.tokens.lock().unwrap().get(t).cloned());
    match user {
        Some(u) => (StatusCode::OK, axum::Json(u)).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// Starts the local provider; returns its base URL.
async fn spawn_fake(f: Arc<Fake>) -> String {
    let app = Router::new()
        .route("/token", post(fake_token))
        .route("/userinfo", get(fake_userinfo))
        .with_state(f);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// A GET that does not follow redirects: status and `Location`.
async fn get_raw(app: &Router, uri: &str) -> (StatusCode, Option<String>, Value) {
    let res = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let loc = res
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        loc,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn query(url: &str) -> HashMap<String, String> {
    let q = url.split_once('?').map(|(_, q)| q).unwrap_or("");
    form_urlencoded::parse(q.as_bytes()).into_owned().collect()
}

struct Flow<'a> {
    app: &'a Router,
    fake: &'a Fake,
    project: i64,
    key: &'a str,
}

impl Flow<'_> {
    fn start_uri(&self, redirect_to: &str) -> String {
        let q = form_urlencoded::Serializer::new(String::new())
            .append_pair("apikey", self.key)
            .append_pair("redirect_to", redirect_to)
            .finish();
        format!("/p/{}/v1/auth/oauth/fake?{q}", self.project)
    }

    /// Starts the flow and approves it at the provider as `user`; returns Qala's callback path.
    async fn authorize(&self, user: Value) -> String {
        let (s, loc, body) = get_raw(self.app, &self.start_uri(&format!("{APP}/login"))).await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        let loc = loc.unwrap();
        let q = query(&loc);
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], CLIENT);
        assert_eq!(q["code_challenge_method"], "S256");
        let redirect = q["redirect_uri"].clone();
        assert_eq!(
            redirect,
            format!("{PUBLIC}/p/{}/v1/auth/oauth/fake/callback", self.project)
        );
        let code = format!("code-{}", uuid::Uuid::now_v7());
        self.fake.codes.lock().unwrap().insert(
            code.clone(),
            (q["code_challenge"].clone(), redirect.clone(), user),
        );
        let back = form_urlencoded::Serializer::new(String::new())
            .append_pair("code", &code)
            .append_pair("state", &q["state"])
            .finish();
        format!("{}?{back}", redirect.strip_prefix(PUBLIC).unwrap())
    }

    /// Calls the callback endpoint; returns the query of the URL sent back to the app.
    async fn callback(&self, path: &str) -> HashMap<String, String> {
        let (s, loc, body) = get_raw(self.app, path).await;
        assert_eq!(s, StatusCode::FOUND, "{body}");
        let loc = loc.unwrap();
        assert!(loc.starts_with(&format!("{APP}/login?")), "{loc}");
        query(&loc)
    }

    async fn exchange(&self, code: &str) -> (StatusCode, Value) {
        call(
            self.app,
            "POST",
            &format!("/p/{}/v1/auth/token?grant_type=oauth_code", self.project),
            self.key,
            None,
            json!({ "code": code }),
        )
        .await
    }
}

#[tokio::test]
async fn oauth_login_end_to_end() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let key = st.key(p).await;
    let fake = Arc::new(Fake::default());
    let base = spawn_fake(fake.clone()).await;

    // Endpoints with no provider and OAuth disabled
    let (s, _, _) = get_raw(
        &st.app,
        &format!("/p/{}/v1/auth/oauth?apikey={key}", p.get()),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "OAuth is disabled without QALA_PUBLIC_URL"
    );

    let master = MasterKeys::single(MasterKey::from_bytes(1, &[9; 32]));
    let config = qala_oauth::Config::oidc(
        CLIENT,
        format!("{base}/authorize"),
        format!("{base}/token"),
        format!("{base}/userinfo"),
    );
    config.validate(true).unwrap();
    let sealed = qala_db::envelope::seal_project_secret(
        &master,
        p,
        SecretPurpose::OAuthClientSecret,
        SECRET.as_bytes(),
    )
    .unwrap();
    st.meta
        .db
        .put_oauth_provider(p, "fake", &serde_json::to_value(&config).unwrap(), &sealed)
        .await
        .unwrap();
    st.meta
        .db
        .set_project_cors_origins(p, Some(&[APP.to_owned()]))
        .await
        .unwrap();
    st.auth.invalidate_all();
    let app = qala_server::with_oauth(
        st.app.clone(),
        qala_server::OAuthWeb::new(PUBLIC, qala_webhooks::Client::new(true), Arc::new(master)),
    );
    let flow = Flow {
        app: &app,
        fake: &fake,
        project: p.get(),
        key: &key,
    };

    let (s, list) = call(
        &app,
        "GET",
        &format!("/p/{}/v1/auth/oauth", p.get()),
        &key,
        None,
        json!(null),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list, json!({ "providers": ["fake"] }));

    // The first login creates the account; a second login with the same identity is the same user
    let alice = json!({ "sub": "u-1", "email": "alice@example.com", "email_verified": true });
    let path = flow.authorize(alice.clone()).await;
    let back = flow.callback(&path).await;
    let code = back.get("qala_code").expect("qala_code").clone();
    let (s, first) = flow.exchange(&code).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    assert!(first["access_token"].as_str().is_some(), "{first}");
    let me = call(
        &app,
        "GET",
        &format!("/p/{}/v1/auth/user", p.get()),
        &key,
        first["access_token"].as_str(),
        json!(null),
    )
    .await;
    assert_eq!(me.0, StatusCode::OK, "{}", me.1);
    assert_eq!(me.1["email"], "alice@example.com");

    // A code is used once; the callback request (state) cannot be replayed either
    assert_eq!(flow.exchange(&code).await.0, StatusCode::UNAUTHORIZED);
    let (s, _, _) = get_raw(&app, &path).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "state was reused");

    let path = flow.authorize(alice).await;
    let code = flow.callback(&path).await["qala_code"].clone();
    let (s, second) = flow.exchange(&code).await;
    assert_eq!(s, StatusCode::OK, "{second}");
    assert_eq!(second["user"]["id"], first["user"]["id"]);

    // No automatic linking to a password account (takeover via an unverified email)
    let (s, _) = call(
        &app,
        "POST",
        &format!("/p/{}/v1/auth/signup", p.get()),
        &key,
        None,
        json!({ "email": "bob@example.com", "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let path = flow
        .authorize(json!({ "sub": "u-2", "email": "bob@example.com", "email_verified": true }))
        .await;
    assert_eq!(flow.callback(&path).await["error"], "email_taken");

    // An unverified email is rejected
    let path = flow
        .authorize(json!({ "sub": "u-3", "email": "carol@example.com", "email_verified": false }))
        .await;
    assert_eq!(flow.callback(&path).await["error"], "email_not_verified");

    // A request denied at the provider
    let path = flow.authorize(json!({ "sub": "u-4" })).await;
    let denied = path.replace("code=", "error=access_denied&x=");
    assert_eq!(flow.callback(&denied).await["error"], "access_denied");

    // Code exchange fails (wrong code): provider error
    let path = flow.authorize(json!({ "sub": "u-5" })).await;
    let q = query(&path);
    let wrong = format!(
        "{}?{}",
        path.split_once('?').unwrap().0,
        form_urlencoded::Serializer::new(String::new())
            .append_pair("code", "bogus")
            .append_pair("state", &q["state"])
            .finish()
    );
    assert_eq!(flow.callback(&wrong).await["error"], "provider_error");

    // A redirect URL not in the CORS list, a missing key, an unknown provider
    let (s, _, body) = get_raw(&app, &flow.start_uri("https://evil.example.com/x")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let (s, _, _) = get_raw(&app, &flow.start_uri("javascript:alert(1)")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = get_raw(
        &app,
        &format!("/p/{}/v1/auth/oauth/fake?redirect_to={APP}", p.get()),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = get_raw(
        &app,
        &format!(
            "/p/{}/v1/auth/oauth/missing?apikey={key}&redirect_to={APP}",
            p.get()
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A disabled provider is not listed and cannot be started
    assert!(
        st.meta
            .db
            .set_oauth_provider_enabled(p, "fake", false)
            .await
            .unwrap()
    );
    let (_, list) = call(
        &app,
        "GET",
        &format!("/p/{}/v1/auth/oauth", p.get()),
        &key,
        None,
        json!(null),
    )
    .await;
    assert_eq!(list, json!({ "providers": [] }));
    let (s, _, _) = get_raw(&app, &flow.start_uri(&format!("{APP}/login"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The identity is in the project's `auth.identities` table
    let mut db = st.db(p).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.identities WHERE provider = 'fake'")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(n, 1);
    drop(db);

    st.meta.db.delete_expired_oauth().await.unwrap();
    st.cleanup().await;
}
