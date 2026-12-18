//! Admin panel: the page holds no secrets and is served with strict headers; panel endpoints
//! only work with the secret key (without a Bearer) and show tables' Data API status and users.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use qala_auth::apikey::KeyKind;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

#[tokio::test]
async fn admin_panel_and_endpoints() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let n = p.get();
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let app = &st.app;

    // The page and its files: no key, no secrets, CSP + framing ban.
    for (path, ty) in [
        ("admin", "text/html"),
        ("account", "text/html"),
        ("account/app.js", "text/javascript"),
        ("admin/app.js", "text/javascript"),
        ("admin/app.css", "text/css"),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::get(format!("/p/{n}/{path}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let h = res.headers();
        assert!(h["content-type"].to_str().unwrap().starts_with(ty));
        let csp = h["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("script-src 'self'"));
        assert_eq!(h["x-frame-options"], "DENY");
        assert_eq!(h["cache-control"], "no-store");
        let body = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            !text.contains("innerHTML"),
            "{path}: data is only written via textContent"
        );
    }

    st.prov
        .run_user_sql(
            p,
            &format!(
                "CREATE TABLE notes (id bigserial PRIMARY KEY, body text NOT NULL);
                 INSERT INTO notes (body) VALUES ('a'), ('b');
                 ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE notes FORCE ROW LEVEL SECURITY;
                 GRANT SELECT ON notes TO p_{n}_service;
                 CREATE TABLE hidden_notes (id int PRIMARY KEY);
                 ALTER TABLE hidden_notes ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE hidden_notes FORCE ROW LEVEL SECURITY;
                 INSERT INTO qala.exposed_tables (table_name) VALUES ('notes');
                 INSERT INTO storage.buckets (id, max_bytes) VALUES ('images', 8192);
                 CREATE TABLE secret_stuff (id int PRIMARY KEY);"
            ),
        )
        .await
        .unwrap();
    for email in ["alice@example.com", "bob@example.com", "carol@other.net"] {
        let (s, _) = call(
            app,
            "POST",
            &format!("/p/{n}/v1/auth/signup"),
            &pk,
            None,
            json!({"email": email, "password": PW}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
    }

    let overview = format!("/p/{n}/v1/admin/overview");
    // The publishable key and a request without a key are rejected.
    let (s, _) = call(app, "GET", &overview, &pk, None, Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(app, "GET", &overview, "", None, Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Secret key + Bearer (on behalf of a user) is rejected too.
    let (_, v) = call(
        app,
        "POST",
        &format!("/p/{n}/v1/auth/token?grant_type=password"),
        &pk,
        None,
        json!({"email": "alice@example.com", "password": PW}),
    )
    .await;
    let at = v["access_token"].as_str().unwrap().to_owned();
    let (s, _) = call(app, "GET", &overview, &sk, Some(&at), Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, v) = call(app, "GET", &overview, &sk, None, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["users"], 3);
    assert_eq!(v["project"]["id"], n);
    assert_eq!(v["project"]["mcp_writes"], false);
    assert!(v["project"]["passkeys"].is_null());
    let tables = v["tables"].as_array().unwrap();
    let find = |name: &str| tables.iter().find(|t| t["name"] == name).unwrap().clone();
    assert_eq!(
        v["buckets"],
        json!([{"id":"images","public":false,"max_bytes":8192}])
    );
    assert_eq!(find("hidden_notes")["api_exposed"], false);
    assert_eq!(find("hidden_notes")["allowed"], false);
    assert_eq!(find("notes")["api_exposed"], true);
    assert_eq!(find("secret_stuff")["api_exposed"], false);
    assert!(v["usage"].is_array() && v["webhooks"].is_array());

    // The panel's table view uses the Data API.
    let (s, rows) = call(
        app,
        "GET",
        &format!("/p/{n}/v1/rest/notes?limit=50&offset=0"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rows.as_array().unwrap().len(), 2);

    // Users: search, paging, no password hash.
    let users = format!("/p/{n}/v1/admin/users");
    let (s, v) = call(app, "GET", &users, &sk, None, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["total"], 3);
    let first = &v["users"][0];
    assert!(first.get("password_hash").is_none());
    assert_eq!(first.as_object().unwrap().len(), 3);
    let (_, v) = call(
        app,
        "GET",
        &format!("{users}?search=EXAMPLE.com"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(v["total"], 2);
    let (_, v) = call(
        app,
        "GET",
        &format!("{users}?search=example&limit=1&offset=1"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(v["total"], 2);
    assert_eq!(v["users"].as_array().unwrap().len(), 1);
    let (_, v) = call(
        app,
        "GET",
        &format!("{users}?search=nobody"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(v["total"], 0);
    let (s, _) = call(
        app,
        "GET",
        &format!("{users}?unknown=1"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(app, "GET", &users, &pk, None, Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    st.cleanup().await;
}

#[tokio::test]
async fn policy_is_versioned_and_shared_across_replicas() {
    use StatusCode as S;
    use qala_auth::Auth;
    use qala_db::{MasterKey, MasterKeys};
    use std::sync::Arc;
    let st = Stack::new(admin_or_skip!(), 2).await;
    let p = st.projects[0];
    let other = st.projects[1];
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let second = qala_server::router(Arc::new(
        Auth::new(
            st.meta.db.clone(),
            Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32]))),
            st.registry.clone(),
            1,
        )
        .unwrap(),
    ));
    let root = format!("/p/{}/v1", p.get());
    let policy = format!("{root}/admin/password-policy");
    let signup = format!("{root}/auth/signup");
    let credentials = json!({"email":"existing@example.org","password":PW});
    let (s, session) = call(&second, "POST", &signup, &pk, None, credentials.clone()).await;
    assert_eq!(s, S::CREATED);
    let original = st.meta.db.password_policy(p).await.unwrap();
    assert!(original.signup && !original.editable);
    assert_eq!(original.min_chars, 15);
    let update = json!({"version":1,"signup":false,"min_chars":40});
    assert_eq!(
        call(&st.app, "PUT", &policy, &sk, None, update.clone())
            .await
            .0,
        S::FORBIDDEN
    );
    let mut enabled = original;
    enabled.editable = true;
    assert!(st.meta.db.set_password_policy(p, enabled).await.unwrap());
    assert!(!st.meta.db.set_password_policy(p, original).await.unwrap());
    assert_eq!(
        call(&st.app, "PUT", &policy, &pk, None, update.clone())
            .await
            .0,
        S::FORBIDDEN
    );
    assert_eq!(
        call(
            &st.app,
            "PUT",
            &policy,
            &sk,
            session["access_token"].as_str(),
            update.clone()
        )
        .await
        .0,
        S::FORBIDDEN
    );
    for invalid in [14, 129] {
        assert_eq!(
            call(
                &st.app,
                "PUT",
                &policy,
                &sk,
                None,
                json!({"version":1,"signup":true,"min_chars":invalid})
            )
            .await
            .0,
            S::BAD_REQUEST
        );
    }
    let (a, b) = tokio::join!(
        call(&st.app, "PUT", &policy, &sk, None, update.clone()),
        call(&second, "PUT", &policy, &sk, None, update)
    );
    assert!(matches!(
        (a.0, b.0),
        (S::NO_CONTENT, S::CONFLICT) | (S::CONFLICT, S::NO_CONTENT)
    ));
    let (_, view) = call(
        &second,
        "GET",
        &format!("{root}/admin/overview"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(
        view["project"]["password_policy"],
        json!({"version":2,"signup":false,"min_chars":40,"editable":true})
    );
    assert_eq!(st.meta.db.password_policy(other).await.unwrap(), original);
    let new = json!({"email":"another@example.org","password":PW});
    assert_eq!(
        call(&second, "POST", &signup, &pk, None, new.clone())
            .await
            .0,
        S::FORBIDDEN
    );
    assert_eq!(
        call(
            &second,
            "POST",
            &format!("{root}/auth/token?grant_type=password"),
            &pk,
            None,
            credentials
        )
        .await
        .0,
        S::OK
    );
    assert_eq!(
        call(
            &second,
            "PUT",
            &format!("{root}/auth/user"),
            &pk,
            session["access_token"].as_str(),
            json!({"current_password":PW,"password":"a new password of moderate length"})
        )
        .await
        .0,
        S::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        call(
            &st.app,
            "PUT",
            &policy,
            &sk,
            None,
            json!({"version":2,"signup":true,"min_chars":40})
        )
        .await
        .0,
        S::NO_CONTENT
    );
    assert_eq!(
        call(&second, "POST", &signup, &pk, None, new).await.0,
        S::UNPROCESSABLE_ENTITY
    );
    assert_eq!(call(&second,"POST",&signup,&pk,None,json!({"email":"another@example.org","password":"a much longer sentence with uncommon features and punctuation!"})).await.0,S::CREATED);
    drop(second);
    st.cleanup().await;
}
