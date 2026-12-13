//! End-to-end authentication: a real project database, through the HTTP router.
//! Signup / login / user, API keys, cross-project tokens, RLS and password hash secrecy.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use qala_auth::Auth;
use qala_auth::apikey::KeyKind;
use qala_db::{
    Budget, MasterKey, MasterKeys, PgSslMode, PoolRegistry, ProjectStatus, RegistryConfig,
};
use qala_tenant::Provisioner;
use qala_types::secret::{ExposeSecret, SecretString};
use qala_types::{ApiKeyId, ProjectId};
use serde_json::{Value, json};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use tower::ServiceExt;

use crate::support::{TestMeta, admin_or_skip, mgmt_options, next_project_id};

/// The server's per-file limit in tests.
pub(crate) const STORAGE_MAX_BYTES: u64 = 64 * 1024;

pub(crate) const PW: &str = "a long and memorable password";

pub(crate) async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    key: &str,
    bearer: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("apikey", key);
    if let Some(t) = bearer {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = req
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Projects provisioned in a real database + the HTTP router.
pub(crate) struct Stack {
    pub admin: PgConnectOptions,
    pub meta: TestMeta,
    pub prov: Provisioner,
    pub registry: Arc<PoolRegistry>,
    pub auth: Arc<Auth>,
    pub app: Router,
    pub projects: Vec<ProjectId>,
    /// Directory for storage files (temporary, per test).
    pub storage_dir: std::path::PathBuf,
}

impl Stack {
    pub async fn new(admin: PgConnectOptions, n: usize) -> Self {
        let meta = TestMeta::create(&admin).await;
        let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
        let prov = Provisioner::new(mgmt_options(&admin).await, meta.db.clone(), master.clone());
        let mut projects = Vec::new();
        for _ in 0..n {
            let id = next_project_id();
            meta.register_id(id, ProjectStatus::Provisioning).await;
            prov.provision(id).await.unwrap();
            projects.push(id);
        }
        let registry = Arc::new(PoolRegistry::new(
            meta.db.clone(),
            master.clone(),
            Budget::new(8),
            RegistryConfig {
                host: admin.get_host().to_owned(),
                port: admin.get_port(),
                ssl_mode: PgSslMode::Disable,
                max_connections_per_pool: 2,
                max_pools: 4,
                idle_after: Duration::from_secs(60),
            },
        ));
        let auth = Arc::new(Auth::new(meta.db.clone(), master, registry.clone(), 2).unwrap());
        let storage_dir = std::env::temp_dir().join(format!("qala-it-{}", uuid::Uuid::now_v7()));
        let storage = qala_server::Storage::new(&storage_dir, STORAGE_MAX_BYTES);
        Self {
            app: qala_server::router_with(auth.clone(), None, Some(storage)),
            auth,
            storage_dir,
            admin,
            meta,
            prov,
            registry,
            projects,
        }
    }

    pub async fn key(&self, id: ProjectId) -> String {
        self.key_of(id, KeyKind::Publishable, None).await.1
    }

    pub async fn key_of(
        &self,
        id: ProjectId,
        kind: KeyKind,
        ttl: Option<Duration>,
    ) -> (ApiKeyId, String) {
        let (key_id, k) = qala_auth::apikey::create(&self.meta.db, id, kind, ttl)
            .await
            .unwrap();
        (key_id, k.expose_secret().to_owned())
    }

    pub async fn db(&self, id: ProjectId) -> PgConnection {
        PgConnection::connect_with(&self.admin.clone().database(&format!("p_{}", id.get())))
            .await
            .unwrap()
    }

    pub async fn cleanup(self) {
        for id in self.projects {
            self.registry.evict(id).await;
            self.meta.set_status(id, ProjectStatus::Deleting).await;
            self.prov.deprovision(id).await.unwrap();
        }
        self.meta.cleanup().await;
    }
}

#[tokio::test]
async fn signup_login_user_and_isolation() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (a, b, app) = (st.projects[0], st.projects[1], &st.app);
    let (key_a, key_b) = (st.key(a).await, st.key(b).await);
    let (key_a, key_b) = (key_a.as_str(), key_b.as_str());
    let pa = |p: &str| format!("/p/{}/v1/auth/{p}", a.get());
    let pb = |p: &str| format!("/p/{}/v1/auth/{p}", b.get());

    // API key: missing, another project's, made up
    let creds = json!({"email": "alice@example.com", "password": PW});
    assert_eq!(
        call(app, "POST", &pa("signup"), "", None, creds.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(app, "POST", &pa("signup"), key_b, None, creds.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let fake = format!("qala_pk_{}_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", a.get());
    assert_eq!(
        call(app, "POST", &pa("signup"), &fake, None, creds.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // Signup: weak password, malformed body, success, same email (differing only in case)
    let weak = json!({"email": "alice@example.com", "password": "short"});
    let (s, body) = call(app, "POST", &pa("signup"), key_a, None, weak).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "unprocessable");
    // Blocklist: long but guessable, or the email itself
    for pw in [
        "passwordpassword1",
        "alice@example.com12345",
        "123456789012345",
    ] {
        let common = json!({"email": "alice@example.com", "password": pw});
        let (s, body) = call(app, "POST", &pa("signup"), key_a, None, common).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{pw}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("too common"),
            "{pw}"
        );
    }
    assert_eq!(
        call(app, "POST", &pa("signup"), key_a, None, json!({"x": 1}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (s, alice) = call(app, "POST", &pa("signup"), key_a, None, creds.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{alice}");
    let dup = json!({"email": "ALICE@example.com", "password": PW});
    assert_eq!(
        call(app, "POST", &pa("signup"), key_a, None, dup).await.0,
        StatusCode::CONFLICT
    );
    let bob = json!({"email": "bob@example.com", "password": PW});
    let (s, bob) = call(app, "POST", &pa("signup"), key_a, None, bob).await;
    assert_eq!(s, StatusCode::CREATED);

    // Login: grant_type is required; a wrong password and a missing user get the same response
    let token = |q: &str| format!("{}?grant_type={q}", pa("token"));
    assert_eq!(
        call(app, "POST", &pa("token"), key_a, None, creds.clone())
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let wrong = json!({"email": "alice@example.com", "password": "a wrong but long password"});
    let ghost = json!({"email": "nobody@example.com", "password": PW});
    let (s1, b1) = call(app, "POST", &token("password"), key_a, None, wrong).await;
    let (s2, b2) = call(app, "POST", &token("password"), key_a, None, ghost).await;
    assert_eq!(
        (s1, s2),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(b1["error"]["code"], b2["error"]["code"]);
    let (s, login) = call(app, "POST", &token("password"), key_a, None, creds.clone()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(login["user"]["id"], alice["user"]["id"]);
    assert_eq!(login["expires_in"], 900);
    // Login limit: after 5 wrong attempts even the right password gets 429; other emails are fine.
    let bad = json!({"email": "bob@example.com", "password": "a wrong but long password"});
    for _ in 0..5 {
        let r = call(app, "POST", &token("password"), key_a, None, bad.clone()).await;
        assert_eq!(r.0, StatusCode::UNAUTHORIZED);
    }
    let good_bob = json!({"email": "BOB@example.com", "password": PW});
    let (s, body) = call(app, "POST", &token("password"), key_a, None, good_bob).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(
        call(app, "POST", &token("password"), key_a, None, creds.clone())
            .await
            .0,
        StatusCode::OK
    );

    // Refresh: rotates on every use; replaying an old token revokes the whole family (the user's
    // tokens).
    let rt0 = login["refresh_token"].as_str().unwrap();
    let by = |rt: &str| json!({"refresh_token": rt});
    let (s, r1) = call(app, "POST", &token("refresh_token"), key_a, None, by(rt0)).await;
    assert_eq!(s, StatusCode::OK, "{r1}");
    let rt1 = r1["refresh_token"].as_str().unwrap();
    assert_ne!(rt0, rt1);
    assert_eq!(r1["user"]["id"], alice["user"]["id"]);
    let (s, _) = call(
        app,
        "GET",
        &pa("user"),
        key_a,
        r1["access_token"].as_str(),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // A replay within the grace window (30 s) counts as a client retry: a new pair is returned in
    // the same session, the successor from the lost response (rt1) is invalidated, sessions live.
    let (s, r1b) = call(app, "POST", &token("refresh_token"), key_a, None, by(rt0)).await;
    assert_eq!(s, StatusCode::OK, "{r1b}");
    assert_eq!(r1b["session_id"], r1["session_id"]);
    assert_eq!(r1["session_id"], login["session_id"]);
    let rt1b = r1b["refresh_token"].as_str().unwrap();
    assert_ne!(rt1b, rt1);
    let (s, _) = call(app, "POST", &token("refresh_token"), key_a, None, by(rt1)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(
        app,
        "GET",
        &pa("user"),
        key_a,
        r1["access_token"].as_str(),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let mut meta = st.meta.conn().await;
    sqlx::query(
        "UPDATE refresh_tokens SET used_at = now() - interval '31 seconds'
         WHERE token_hash = sha256(convert_to($1, 'UTF8'))",
    )
    .bind(rt0)
    .execute(&mut meta)
    .await
    .unwrap();
    meta.close().await.unwrap();
    let (s, _) = call(app, "POST", &token("refresh_token"), key_a, None, by(rt0)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // reuse outside the window: the currently open access token is revoked too
    let (s, _) = call(
        app,
        "GET",
        &pa("user"),
        key_a,
        r1b["access_token"].as_str(),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(app, "POST", &token("refresh_token"), key_a, None, by(rt1b)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A's refresh token is not valid in project B
    let (_, again) = call(app, "POST", &token("password"), key_a, None, creds.clone()).await;
    let rt2 = again["refresh_token"].as_str().unwrap();
    let (s, _) = call(
        app,
        "POST",
        &format!("/p/{}/v1/auth/token?grant_type=refresh_token", b.get()),
        key_b,
        None,
        by(rt2),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let access2 = again["access_token"].as_str().unwrap();
    let (s, _) = call(app, "GET", &pa("user"), key_a, Some(access2), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    // Logout: 204, then the token is useless; an unknown token also gets 204 (no existence leak)
    let (s, _) = call(app, "POST", &pa("logout"), key_a, None, by(rt2)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(
        app,
        "POST",
        &pa("logout"),
        key_a,
        None,
        by("qala_rt_missing"),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(app, "POST", &token("refresh_token"), key_a, None, by(rt2)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // an access token issued before logout is revoked at once too (`tv` version was bumped)
    let (s, _) = call(app, "GET", &pa("user"), key_a, Some(access2), Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, login) = call(app, "POST", &token("password"), key_a, None, creds.clone()).await;
    let t_alice = login["access_token"].as_str().unwrap();

    // User: each token only sees its own row
    let (s, me) = call(app, "GET", &pa("user"), key_a, Some(t_alice), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        me,
        json!({"id": alice["user"]["id"], "email": "alice@example.com"})
    );
    let t_bob = bob["access_token"].as_str().unwrap();
    let (_, me) = call(app, "GET", &pa("user"), key_a, Some(t_bob), Value::Null).await;
    assert_eq!(me["email"], "bob@example.com");
    assert_eq!(
        call(app, "GET", &pa("user"), key_a, None, Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // change one character in the middle of the signature
    let mut forged = t_alice.to_owned().into_bytes();
    let i = forged.len() - 20;
    forged[i] = if forged[i] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    assert_eq!(
        call(app, "GET", &pa("user"), key_a, Some(&forged), Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // A's token is not valid in B (B generates its own signing key)
    assert_eq!(
        call(app, "GET", &pb("user"), key_b, Some(t_alice), Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // Database: the user role cannot see others' rows or the password hash, anon cannot read the
    // table at all
    let alice_id = alice["user"]["id"].as_str().unwrap();
    let mut db = st.db(a).await;
    let as_role = |role: &str, claims: &str, sql: &str| {
        format!(
            "BEGIN; SET LOCAL ROLE p_{}_{role}; SELECT set_config('request.jwt.claims', '{claims}', true); {sql}",
            a.get()
        )
    };
    let claims = format!(r#"{{"sub":"{alice_id}"}}"#);
    let mut tx = db.begin().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(as_role("user", &claims, "")))
        .execute(&mut *tx)
        .await
        .unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.users")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(visible, 1);
    let hash = sqlx::query("SELECT password_hash FROM auth.users")
        .fetch_all(&mut *tx)
        .await;
    assert!(
        hash.is_err(),
        "the user role must not read the password hash"
    );
    tx.rollback().await.unwrap();
    let mut tx = db.begin().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(as_role("anon", "", "")))
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT id FROM auth.users")
            .fetch_all(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    let stored: String = sqlx::query_scalar(
        "SELECT password_hash FROM auth.users WHERE email = 'alice@example.com'",
    )
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert!(stored.starts_with("$argon2id$"));

    // An expired refresh token cannot close the user's other sessions via logout.
    let (_, s1) = call(app, "POST", &token("password"), key_a, None, creds.clone()).await;
    let (_, s2) = call(app, "POST", &token("password"), key_a, None, creds.clone()).await;
    let (rt_old, rt_live) = (
        s1["refresh_token"].as_str().unwrap(),
        s2["refresh_token"].as_str().unwrap(),
    );
    let mut meta = st.meta.conn().await;
    sqlx::query(
        "UPDATE refresh_tokens SET expires_at = now() - interval '1 second'
         WHERE token_hash = sha256(convert_to($1, 'UTF8'))",
    )
    .bind(rt_old)
    .execute(&mut meta)
    .await
    .unwrap();
    meta.close().await.unwrap();
    let (s, _) = call(app, "POST", &pa("logout"), key_a, None, by(rt_old)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // periodic maintenance deletes the expired one
    assert!(st.meta.db.delete_expired_refresh_tokens(100).await.unwrap() >= 1);
    let (s, r) = call(
        app,
        "POST",
        &token("refresh_token"),
        key_a,
        None,
        by(rt_live),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    // If a logout racing the consumption bumped the version, the new generation cannot refresh.
    let rt_next = r["refresh_token"].as_str().unwrap();
    sqlx::query("SELECT auth.bump_token_version($1::uuid)")
        .bind(alice_id)
        .execute(&mut db)
        .await
        .unwrap();
    let (s, _) = call(
        app,
        "POST",
        &token("refresh_token"),
        key_a,
        None,
        by(rt_next),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A token left from the old generation (rt_live, before the bump) cannot close the new session.
    let (_, s4) = call(app, "POST", &token("password"), key_a, None, creds.clone()).await;
    let (s, _) = call(app, "POST", &pa("logout"), key_a, None, by(rt_live)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let t4 = s4["access_token"].as_str().unwrap();
    let (s, _) = call(app, "GET", &pa("user"), key_a, Some(t4), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    // Logout's delete only touches the old generation: a token of the current one can refresh.
    let tv: i32 = sqlx::query_scalar("SELECT token_version FROM auth.users WHERE id = $1::uuid")
        .bind(alice_id)
        .fetch_one(&mut db)
        .await
        .unwrap();
    let alice_uuid: uuid::Uuid = alice_id.parse().unwrap();
    st.meta
        .db
        .revoke_refresh_tokens(a, alice_uuid, tv)
        .await
        .unwrap();
    let (s, r) = call(
        app,
        "POST",
        &token("refresh_token"),
        key_a,
        None,
        by(s4["refresh_token"].as_str().unwrap()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    // A lowercase scheme counts as a token too (unrecognized headers: server unit test).
    let (_, s3) = call(app, "POST", &token("password"), key_a, None, creds.clone()).await;
    let t3 = s3["access_token"].as_str().unwrap();
    let with_auth = |v: String| {
        Request::builder()
            .uri(pa("user"))
            .header("apikey", key_a)
            .header("authorization", v)
            .body(Body::empty())
            .unwrap()
    };
    let res = app
        .clone()
        .oneshot(with_auth(format!("bearer {t3}")))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    db.close().await.unwrap();

    st.cleanup().await;
}

#[tokio::test]
async fn revoked_api_key_is_rejected() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let a = st.projects[0];
    let auth = |ttl: Duration| {
        let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
        Auth::new(st.meta.db.clone(), master, st.registry.clone(), 1)
            .unwrap()
            .with_api_key_ttl(ttl)
    };
    let (fresh, cached) = (auth(Duration::ZERO), auth(qala_auth::API_KEY_TTL));
    let key = st.key(a).await;
    assert!(cached.check_api_key(a, &key).await.is_ok());
    // while the key is valid a missing table is 404; after revocation, 401 because of the key
    let uri = format!("/p/{}/v1/rest/missing", a.get());
    let (s, _) = call(&st.app, "GET", &uri, &key, None, Value::Null).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let secret = SecretString::from(key.clone());
    assert!(
        qala_auth::apikey::revoke(&st.meta.db, &secret)
            .await
            .unwrap()
    );
    assert!(
        !qala_auth::apikey::revoke(&st.meta.db, &secret)
            .await
            .unwrap()
    );
    // An uncached key is rejected at once; a cached one after API_KEY_TTL at the latest.
    assert!(fresh.check_api_key(a, &key).await.is_err());
    assert!(cached.check_api_key(a, &key).await.is_ok());
    let app = qala_server::router(Arc::new(auth(Duration::ZERO)));
    let (s, _) = call(&app, "GET", &uri, &key, None, Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    st.cleanup().await;
}

fn from_ip(method: &str, uri: &str, key: &str, ip: &str) -> Request<Body> {
    let addr: std::net::SocketAddr = format!("{ip}:1000").parse().unwrap();
    Request::builder()
        .method(method)
        .uri(uri)
        .header("apikey", key)
        .extension(axum::extract::ConnectInfo(addr))
        .body(Body::from("{}"))
        .unwrap()
}

#[tokio::test]
async fn password_change_ip_limit_and_project_cors() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let (p, app) = (st.projects[0], &st.app);
    let key = st.key(p).await;
    let key = key.as_str();
    let url = |s: &str| format!("/p/{}/v1/auth/{s}", p.get());
    let login = url("token?grant_type=password");
    let refresh = url("token?grant_type=refresh_token");
    let new_pw = "a completely different long password";
    let creds = json!({"email": "alice@example.com", "password": PW});
    let (s, first) = call(app, "POST", &url("signup"), key, None, creds.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    let (s, other) = call(app, "POST", &login, key, None, creds.clone()).await;
    assert_eq!(s, StatusCode::OK);
    let token = other["access_token"].as_str().unwrap();

    // A wrong current password or a weak new password changes nothing.
    let wrong = json!({"current_password": "a wrong but long password", "password": new_pw});
    let r = call(app, "PUT", &url("user"), key, Some(token), wrong).await;
    assert_eq!(r.0, StatusCode::UNAUTHORIZED);
    let weak = json!({"current_password": PW, "password": "short"});
    let r = call(app, "PUT", &url("user"), key, Some(token), weak).await;
    assert_eq!(r.0, StatusCode::UNPROCESSABLE_ENTITY);

    let change = json!({"current_password": PW, "password": new_pw});
    let (s, fresh) = call(app, "PUT", &url("user"), key, Some(token), change).await;
    assert_eq!(s, StatusCode::OK, "{fresh}");
    // Old sessions are closed, the returned new session works.
    let r = call(app, "GET", &url("user"), key, Some(token), Value::Null).await;
    assert_eq!(r.0, StatusCode::UNAUTHORIZED);
    let body = json!({"refresh_token": first["refresh_token"]});
    let r = call(app, "POST", &refresh, key, None, body).await;
    assert_eq!(r.0, StatusCode::UNAUTHORIZED);
    let new_token = fresh["access_token"].as_str().unwrap();
    let r = call(app, "GET", &url("user"), key, Some(new_token), Value::Null).await;
    assert_eq!(r.0, StatusCode::OK);
    let body = json!({"refresh_token": fresh["refresh_token"]});
    let r = call(app, "POST", &refresh, key, None, body).await;
    assert_eq!(r.0, StatusCode::OK);
    let r = call(app, "POST", &login, key, None, creds).await;
    assert_eq!(r.0, StatusCode::UNAUTHORIZED);
    let creds = json!({"email": "alice@example.com", "password": new_pw});
    let r = call(app, "POST", &login, key, None, creds).await;
    assert_eq!(r.0, StatusCode::OK);

    // IP limit: 429 once the same address exceeds the limit, other addresses are unaffected.
    let send = |ip| {
        app.clone()
            .oneshot(from_ip("POST", &url("signup"), key, ip))
    };
    for _ in 0..qala_auth::service::IP_MAX_REQUESTS {
        assert_eq!(
            send("10.0.0.1").await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
    let limited = send("10.0.0.1").await.unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key("retry-after"));
    assert_eq!(
        send("10.0.0.2").await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // The password limit is per client: wrong guesses from one address do not lock the owner out
    // on another.
    let sign_in = |ip: &str, password: &str| {
        let addr: std::net::SocketAddr = format!("{ip}:1000").parse().unwrap();
        let body = json!({"email": "alice@example.com", "password": password}).to_string();
        let req = Request::builder()
            .method("POST")
            .uri(&login)
            .header("apikey", key)
            .extension(axum::extract::ConnectInfo(addr))
            .body(Body::from(body))
            .unwrap();
        app.clone().oneshot(req)
    };
    for _ in 0..5 {
        let r = sign_in("10.0.0.3", "a wrong but long password")
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let r = sign_in("10.0.0.3", new_pw).await.unwrap();
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    let r = sign_in("10.0.0.4", new_pw).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // The sign-in endpoints take small bodies only.
    let big = json!({"email": "x@example.com", "password": "p".repeat(20 * 1024)});
    let (s, body) = call(app, "POST", &url("signup"), key, None, big).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["error"]["code"], "payload_too_large", "{body}");

    // The project CORS list overrides the global setting (here: open to all).
    let own = vec!["https://project.example".to_owned()];
    assert!(
        st.meta
            .db
            .set_project_cors_origins(p, Some(&own))
            .await
            .unwrap()
    );
    for (origin, allowed) in [
        ("https://project.example", true),
        ("https://evil.example", false),
    ] {
        let req = Request::builder()
            .method("OPTIONS")
            .uri(url("user"))
            .header("origin", origin)
            .header("access-control-request-method", "PUT")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let got = res.headers().contains_key("access-control-allow-origin");
        assert_eq!(got, allowed, "{origin}");
    }

    st.cleanup().await;
}

#[tokio::test]
async fn sessions_jwks_and_replica_logout() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let a = st.projects[0];
    let key = st.key(a).await;
    let app = &st.app;
    let url = |p: &str| format!("/p/{}/v1/auth/{p}", a.get());
    let creds = json!({"email": "alice@example.com", "password": PW});
    let (s, first) = call(app, "POST", &url("signup"), &key, None, creds.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    let login = url("token?grant_type=password");
    let (_, second) = call(app, "POST", &login, &key, None, creds.clone()).await;
    let access = second["access_token"].as_str().unwrap();

    // Two sessions, most recent first
    let (s, list) = call(
        app,
        "GET",
        &url("sessions"),
        &key,
        Some(access),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let ids: Vec<&Value> = list.as_array().unwrap().iter().map(|s| &s["id"]).collect();
    assert_eq!(ids, [&second["session_id"], &first["session_id"]]);
    assert!(list[0]["expires_at"].as_i64() > list[0]["started_at"].as_i64());
    // Rotation keeps the session, it stays a single row in the list
    let refresh = url("token?grant_type=refresh_token");
    let body = json!({"refresh_token": first["refresh_token"]});
    let (s, rotated) = call(app, "POST", &refresh, &key, None, body).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rotated["session_id"], first["session_id"]);
    let (_, list) = call(
        app,
        "GET",
        &url("sessions"),
        &key,
        Some(access),
        Value::Null,
    )
    .await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["id"], first["session_id"]);

    // Closing one session: it cannot refresh, the other lives on; another's / missing one is 404
    let one = format!("sessions/{}", first["session_id"].as_str().unwrap());
    let (s, _) = call(app, "DELETE", &url(&one), &key, Some(access), Value::Null).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(app, "DELETE", &url(&one), &key, Some(access), Value::Null).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        app,
        "DELETE",
        &url("sessions/x"),
        &key,
        Some(access),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let body = json!({"refresh_token": rotated["refresh_token"]});
    let (s, _) = call(app, "POST", &refresh, &key, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let body = json!({"refresh_token": second["refresh_token"]});
    let (s, third) = call(app, "POST", &refresh, &key, None, body).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(app, "GET", &url("sessions"), &key, None, Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Bob cannot close Alice's session
    let bob = json!({"email": "bob@example.com", "password": PW});
    let (_, bob) = call(app, "POST", &url("signup"), &key, None, bob).await;
    let theirs = format!("sessions/{}", third["session_id"].as_str().unwrap());
    let (s, _) = call(
        app,
        "DELETE",
        &url(&theirs),
        &key,
        bob["access_token"].as_str(),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // JWKS: no apikey needed; the published public key verifies the access token
    let jwks_uri = format!("/p/{}/.well-known/jwks.json", a.get());
    let res = app
        .clone()
        .oneshot(Request::get(&jwks_uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().contains_key("cache-control"));
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    let jwks: Value = serde_json::from_slice(&bytes).unwrap();
    let jwk = &jwks["keys"][0];
    assert_eq!(
        (jwk["kty"].as_str(), jwk["alg"].as_str()),
        (Some("OKP"), Some("EdDSA"))
    );
    let t = third["access_token"].as_str().unwrap();
    let (input, sig) = t.rsplit_once('.').unwrap();
    let header: Value = serde_json::from_slice(&b64(input.split('.').next().unwrap())).unwrap();
    assert_eq!(header["kid"], jwk["kid"]);
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ED25519,
        b64(jwk["x"].as_str().unwrap()),
    )
    .verify(input.as_bytes(), &b64(sig))
    .unwrap();
    // A missing project is 404 (no key is generated)
    let res = app
        .clone()
        .oneshot(
            Request::get("/p/987654321/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Multiple replicas: a logout on replica 1 takes effect on replica 2, which cached `tv`,
    // once the TTL expires.
    let replica = |ttl: Duration| {
        let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
        Arc::new(
            Auth::new(st.meta.db.clone(), master, st.registry.clone(), 1)
                .unwrap()
                .with_tv_ttl(ttl),
        )
    };
    let (r1, r2) = (
        replica(qala_auth::TV_CACHE_TTL),
        replica(Duration::from_millis(200)),
    );
    let r2_app = qala_server::router(r2.clone());
    let (s, _) = call(&r2_app, "GET", &url("user"), &key, Some(t), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    r1.logout(a, third["refresh_token"].as_str().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (s, _) = call(&r2_app, "GET", &url("user"), &key, Some(t), Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    st.cleanup().await;
}

fn b64(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}
