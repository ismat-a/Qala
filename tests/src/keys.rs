//! API key lifecycle end to end: the secret key's `service` role, expiry, rotation overlap,
//! batched `last_used_at` writes.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use qala_auth::Auth;
use qala_auth::apikey::{self, KeyKind};
use qala_db::{MasterKey, MasterKeys};
use qala_types::secret::{ExposeSecret, SecretString};
use serde_json::{Value, json};

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

#[tokio::test]
async fn secret_key_is_service_role_and_bypasses_rls() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let n = p.get();
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let app = &st.app;

    // No separate GRANT for `service`: default privileges (tenant migration 2) grant it.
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
                 GRANT SELECT, INSERT ON notes TO p_{n}_user;
                 GRANT USAGE ON SEQUENCE notes_id_seq TO p_{n}_user;"
            ),
        )
        .await
        .unwrap();
    let rest = format!("/p/{n}/v1/rest/notes");
    let (_, alice) = call(
        app,
        "POST",
        &format!("/p/{n}/v1/auth/signup"),
        &pk,
        None,
        json!({"email": "alice@example.com", "password": PW}),
    )
    .await;
    let t_alice = alice["access_token"].as_str().unwrap();
    let (s, _) = call(
        app,
        "POST",
        &rest,
        &pk,
        Some(t_alice),
        json!({"body": "alice"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // anon sees nothing (no grant)
    let (s, _) = call(app, "GET", &rest, &pk, None, Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // sk: RLS is bypassed, an ownerless row can be written, all rows are read
    let (s, row) = call(app, "POST", &rest, &sk, None, json!({"body": "system"})).await;
    assert_eq!(s, StatusCode::CREATED, "{row}");
    assert_eq!(row["owner"], Value::Null);
    let (s, rows) = call(app, "GET", &rest, &sk, None, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rows.as_array().unwrap().len(), 2);
    // sk + Bearer: the user's privileges apply, not the service's
    let (_, rows) = call(app, "GET", &rest, &sk, Some(t_alice), Value::Null).await;
    assert_eq!(rows.as_array().unwrap().len(), 1);
    // sk is not valid in another project
    let (s, _) = call(
        app,
        "GET",
        "/p/999999/v1/rest/notes",
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // update / delete with sk also bypass RLS
    let (s, out) = call(
        app,
        "DELETE",
        &format!("{rest}?owner=is.null"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert_eq!(out.as_array().unwrap().len(), 1);
    st.cleanup().await;
}

#[tokio::test]
async fn expiry_rotation_and_usage() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let n = p.get();
    let uri = format!("/p/{n}/v1/rest/missing");
    let master = || Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
    // Server without a cache: every request goes to meta.
    let auth = Arc::new(
        Auth::new(st.meta.db.clone(), master(), st.registry.clone(), 1)
            .unwrap()
            .with_api_key_ttl(Duration::ZERO),
    );
    let app = qala_server::router(auth.clone());
    let status = |key: String| {
        let (app, uri) = (app.clone(), uri.clone());
        async move { call(&app, "GET", &uri, &key, None, Value::Null).await.0 }
    };

    // An expired key is 401 (with a valid key, a missing table is 404).
    let (_, short) = st
        .key_of(p, KeyKind::Publishable, Some(Duration::from_secs(1)))
        .await;
    assert_eq!(status(short.clone()).await, StatusCode::NOT_FOUND);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(status(short).await, StatusCode::UNAUTHORIZED);

    // A cached key is also rejected on expiry (regardless of the TTL).
    let cached = Auth::new(st.meta.db.clone(), master(), st.registry.clone(), 1).unwrap();
    let (_, short) = st
        .key_of(p, KeyKind::Publishable, Some(Duration::from_secs(1)))
        .await;
    assert!(cached.check_api_key(p, &short).await.is_ok());
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert!(cached.check_api_key(p, &short).await.is_err());

    // Rotation: the new key has the same kind; the old one works during the overlap, then not.
    let (old_id, old) = st.key_of(p, KeyKind::Secret, None).await;
    let (new_id, new) = apikey::rotate(
        &st.meta.db,
        &SecretString::from(old.clone()),
        Duration::from_secs(1),
    )
    .await
    .unwrap()
    .unwrap();
    assert_ne!(old_id, new_id);
    let new = new.expose_secret().to_owned();
    assert_eq!(apikey::parse(&new).unwrap().kind, KeyKind::Secret);
    assert_eq!(status(old.clone()).await, StatusCode::NOT_FOUND);
    assert_eq!(status(new.clone()).await, StatusCode::NOT_FOUND);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(status(old.clone()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(new.clone()).await, StatusCode::NOT_FOUND);
    // An expired key cannot be rotated again.
    assert!(
        apikey::rotate(&st.meta.db, &SecretString::from(old), Duration::ZERO)
            .await
            .unwrap()
            .is_none()
    );

    // Usage time is recorded in the batched write, not on the request.
    let used = |id| {
        let meta = st.meta.db.clone();
        async move {
            apikey::list(&meta, p)
                .await
                .unwrap()
                .into_iter()
                .find(|k| k.id == id)
                .unwrap()
                .last_used_at
        }
    };
    assert_eq!(used(new_id).await, None);
    assert!(auth.flush_key_usage().await.unwrap() >= 1);
    assert!(used(new_id).await.is_some());
    assert_eq!(auth.flush_key_usage().await.unwrap(), 0);

    // Revocation by ID
    assert!(st.meta.db.revoke_api_key_id(new_id).await.unwrap());
    assert_eq!(status(new).await, StatusCode::UNAUTHORIZED);
    st.cleanup().await;
}
