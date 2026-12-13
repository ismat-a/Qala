//! Idempotency-Key (Y16), proje hız sınırı ve kullanım sayaçları (Y15) uçtan uca.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use qala_auth::Auth;
use qala_auth::apikey::KeyKind;
use qala_db::{Idempotency, MasterKey, MasterKeys};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn notes_table(st: &Stack, p: qala_types::ProjectId) {
    let n = p.get();
    st.prov
        .run_user_sql(
            p,
            &format!(
                "CREATE TABLE notes (
                     id bigserial PRIMARY KEY,
                     owner uuid DEFAULT auth.uid(),
                     body text NOT NULL
                 );
                 ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE notes FORCE ROW LEVEL SECURITY;
                 CREATE POLICY own ON notes TO p_{n}_user
                     USING (owner = (SELECT auth.uid())) WITH CHECK (owner = (SELECT auth.uid()));
                 GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO p_{n}_user;
                 GRANT USAGE ON SEQUENCE notes_id_seq TO p_{n}_user;"
            ),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn idempotency_key_replays_and_guards() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let n = p.get();
    notes_table(&st, p).await;
    let pk = st.key(p).await;
    let app = &st.app;
    let signup = |email: &'static str| {
        let (app, pk) = (app.clone(), pk.clone());
        async move {
            let (_, v) = call(
                &app,
                "POST",
                &format!("/p/{n}/v1/auth/signup"),
                &pk,
                None,
                json!({"email": email, "password": PW}),
            )
            .await;
            format!("Bearer {}", v["access_token"].as_str().unwrap())
        }
    };
    let (ali, veli) = (
        signup("ali@ornek.com").await,
        signup("veli@ornek.com").await,
    );
    let rest = format!("/p/{n}/v1/rest/notes");
    let h = |bearer: &'static str, key: &'static str| -> Vec<(&'static str, &'static str)> {
        vec![("authorization", bearer), ("idempotency-key", key)]
    };
    let ali: &'static str = Box::leak(ali.into_boxed_str());
    let veli: &'static str = Box::leak(veli.into_boxed_str());
    let with_key = |hs: Vec<(&'static str, &'static str)>| {
        let mut hs = hs;
        hs.push(("apikey", Box::leak(pk.clone().into_boxed_str())));
        hs
    };

    // İlk istek işlenir, tekrarı aynı yanıtı döner ve satır bir kez yazılır.
    let (s1, h1, b1) = send(
        app,
        "POST",
        &rest,
        &with_key(h(ali, "k-1")),
        json!({"body": "bir"}),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED, "{b1}");
    assert!(h1.get("idempotent-replay").is_none());
    let (s2, h2, b2) = send(
        app,
        "POST",
        &rest,
        &with_key(h(ali, "k-1")),
        json!({"body": "bir"}),
    )
    .await;
    assert_eq!(s2, StatusCode::CREATED);
    assert_eq!(h2.get("idempotent-replay").unwrap(), "true");
    assert_eq!(b1, b2);
    let (_, _, rows) = send(
        app,
        "GET",
        &rest,
        &with_key(vec![("authorization", ali)]),
        Value::Null,
    )
    .await;
    assert_eq!(rows.as_array().unwrap().len(), 1);

    // Aynı anahtar, farklı gövde: 422. Başka kullanıcı aynı anahtarı kendi adına kullanabilir.
    let (s, _, _) = send(
        app,
        "POST",
        &rest,
        &with_key(h(ali, "k-1")),
        json!({"body": "iki"}),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, h3, _) = send(
        app,
        "POST",
        &rest,
        &with_key(h(veli, "k-1")),
        json!({"body": "bir"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert!(h3.get("idempotent-replay").is_none());

    // Hatalı istek saklanmaz: aynı anahtarla düzeltilmiş istek işlenir.
    let bad = format!("/p/{n}/v1/rest/yok");
    let (s, _, _) = send(
        app,
        "POST",
        &bad,
        &with_key(h(ali, "k-2")),
        json!({"body": "x"}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = send(
        app,
        "POST",
        &bad,
        &with_key(h(ali, "k-2")),
        json!({"body": "x"}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Anahtarsız çağıranda (sk) sahip anahtar kimliğidir; başka istekle alınmış anahtar 422.
    let (sk_id, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let principal = format!("k:{sk_id}");
    assert_eq!(
        st.meta
            .db
            .idempotency_begin(p, &principal, "k-3", b"baska istek")
            .await
            .unwrap(),
        Idempotency::Begun
    );
    let sk: &'static str = Box::leak(sk.into_boxed_str());
    let (s, _, _) = send(
        app,
        "POST",
        &rest,
        &[("apikey", sk), ("idempotency-key", "k-3")],
        json!({"body": "servis"}),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    st.meta
        .db
        .idempotency_abort(p, &principal, "k-3")
        .await
        .unwrap();
    let (s, _, _) = send(
        app,
        "POST",
        &rest,
        &[("apikey", sk), ("idempotency-key", "k-3")],
        json!({"body": "servis"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, _) = send(
        app,
        "DELETE",
        &format!("{rest}?body=eq.servis"),
        &[("apikey", sk), ("idempotency-key", "boşluk var")],
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Süren istek (yanıtı henüz yazılmamış, aynı parmak izi): 409.
    let (s, _, _) = send(
        app,
        "DELETE",
        &format!("{rest}?body=eq.servis"),
        &[("apikey", sk), ("idempotency-key", "k-4")],
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let mut meta = st.meta.conn().await;
    sqlx::query("UPDATE idempotency_keys SET status = NULL, response = NULL WHERE key = 'k-4'")
        .execute(&mut meta)
        .await
        .unwrap();
    let (s, _, _) = send(
        app,
        "DELETE",
        &format!("{rest}?body=eq.servis"),
        &[("apikey", sk), ("idempotency-key", "k-4")],
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // 24 saati geçen kayıt süpürülür.
    sqlx::query("UPDATE idempotency_keys SET started_at = now() - interval '25 hours'")
        .execute(&mut meta)
        .await
        .unwrap();
    assert!(st.meta.db.delete_expired_idempotency(1000).await.unwrap() >= 4);
    drop(meta);
    st.cleanup().await;
}

#[tokio::test]
async fn project_rate_limit_and_usage_counters() {
    let st = Stack::new(admin_or_skip!(), 2).await;
    let (a, b) = (st.projects[0], st.projects[1]);
    let (ka, kb) = (st.key(a).await, st.key(b).await);
    let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
    let auth = Arc::new(
        Auth::new(st.meta.db.clone(), master, st.registry.clone(), 1)
            .unwrap()
            .with_project_rate(1, 2),
    );
    let app = qala_server::router(auth.clone());
    let get = |p: qala_types::ProjectId, key: &str| {
        let (app, key) = (app.clone(), key.to_owned());
        async move {
            send(
                &app,
                "GET",
                &format!("/p/{}/v1/rest/yok", p.get()),
                &[("apikey", Box::leak(key.into_boxed_str()) as &str)],
                Value::Null,
            )
            .await
        }
    };
    assert_eq!(get(a, &ka).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(a, &ka).await.0, StatusCode::NOT_FOUND);
    let (s, h, body) = get(a, &ka).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(h.get("retry-after").is_some());
    // Başka proje etkilenmez; auth uçları bu sınırda değil.
    assert_eq!(get(b, &kb).await.0, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &app,
        "POST",
        &format!("/p/{}/v1/auth/token?grant_type=password", a.get()),
        &ka,
        None,
        json!({"email": "yok@ornek.com", "password": PW}),
    )
    .await;
    assert_ne!(s, StatusCode::TOO_MANY_REQUESTS);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(get(a, &ka).await.0, StatusCode::NOT_FOUND);

    // Sayaçlar bellekte; flush sonrası meta'da.
    assert!(st.meta.db.usage(a, 1).await.unwrap().is_empty());
    assert!(auth.flush_usage().await.unwrap() >= 3);
    let usage = st.meta.db.usage(a, 1).await.unwrap();
    let count = |m: &str| usage.iter().find(|r| r.1 == m).map_or(0, |r| r.2);
    assert_eq!(count("rest"), 3);
    assert_eq!(count("rate_limited"), 1);
    assert_eq!(count("auth"), 1);
    // İkinci flush üstüne ekler.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(get(a, &ka).await.0, StatusCode::NOT_FOUND);
    auth.flush_usage().await.unwrap();
    let usage = st.meta.db.usage(a, 1).await.unwrap();
    assert_eq!(usage.iter().find(|r| r.1 == "rest").unwrap().2, 4);
    st.cleanup().await;
}
