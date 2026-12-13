//! Multiple nodes: two `Auth`s sharing the same meta (like two server processes). Key revocation
//! and logout reach the other node's cache through the `qala_cluster` channel before the TTL;
//! the login attempt limit is shared by both nodes; nodes are visible via heartbeats and their
//! rows are removed on shutdown.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::StatusCode;
use qala_auth::Auth;
use qala_auth::apikey::KeyKind;
use qala_db::{MasterKey, MasterKeys};
use qala_types::secret::SecretString;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::auth::{Stack, call};
use crate::support::admin_or_skip;

const PW: &str = "cluster-test-long-password-42";

fn node(st: &Stack, shared: bool) -> Arc<Auth> {
    let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
    Arc::new(
        Auth::new(st.meta.db.clone(), master, st.registry.clone(), 1)
            .unwrap()
            .with_shared_limits(shared),
    )
}

/// Retries until `want` comes back (at most 5 s); the TTLs (15 / 60 s) are longer than that.
async fn eventually(app: &Router, uri: &str, key: &str, bearer: Option<&str>, want: StatusCode) {
    let start = Instant::now();
    loop {
        let (s, body) = call(app, "GET", uri, key, bearer, Value::Null).await;
        if s == want {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{uri}: {s} {body}, expected {want}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn caches_follow_other_nodes_and_limits_are_shared() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let (a, b) = (node(&st, true), node(&st, true));
    let (stop, stopped) = watch::channel(false);
    let la = tokio::spawn(a.clone().run_cluster(stopped.clone()));
    let lb = tokio::spawn(b.clone().run_cluster(stopped.clone()));
    let (app_a, app_b) = (
        qala_server::router(a.clone()),
        qala_server::router(b.clone()),
    );
    // Let the listeners connect.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (_, key) = st.key_of(p, KeyKind::Publishable, None).await;
    let url = |s: &str| format!("/p/{}/v1/auth/{s}", p.get());
    let creds = json!({"email": "cluster@example.com", "password": PW});
    let (s, signed) = call(&app_a, "POST", &url("signup"), &key, None, creds.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{signed}");
    let access = signed["access_token"].as_str().unwrap();
    let refresh = signed["refresh_token"].as_str().unwrap();

    // B caches the user's version; a logout on A takes effect on B before the TTL (15 s).
    let (s, _) = call(&app_b, "GET", &url("user"), &key, Some(access), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    a.logout(p, refresh).await.unwrap();
    eventually(
        &app_b,
        &url("user"),
        &key,
        Some(access),
        StatusCode::UNAUTHORIZED,
    )
    .await;

    // The login attempt limit is shared by both nodes: after 5 wrong attempts spread across nodes
    // the 6th gets 429 on whichever node (with in-process counters each node would see 3).
    let wrong = json!({"email": "cluster@example.com", "password": "wrong-password-long-123"});
    let login = url("token?grant_type=password");
    for i in 0..5 {
        let app = if i % 2 == 0 { &app_a } else { &app_b };
        let (s, body) = call(app, "POST", &login, &key, None, wrong.clone()).await;
        assert_ne!(s, StatusCode::TOO_MANY_REQUESTS, "attempt {i}: {body}");
    }
    let (s, body) = call(&app_b, "POST", &login, &key, None, wrong.clone()).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    // The counter does not affect another email.
    let other = json!({"email": "other@example.com", "password": "wrong-password-long-123"});
    let (s, _) = call(&app_a, "POST", &login, &key, None, other).await;
    assert_ne!(s, StatusCode::TOO_MANY_REQUESTS);

    // Key revocation: B has cached the key (TTL 60 s); revocation arrives at once via the channel.
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let users = format!("/p/{}/v1/admin/users", p.get());
    let (s, _) = call(&app_b, "GET", &users, &sk, None, Value::Null).await;
    assert_ne!(s, StatusCode::UNAUTHORIZED);
    assert!(
        qala_auth::apikey::revoke(&st.meta.db, &SecretString::from(sk.as_str()))
            .await
            .unwrap()
    );
    let start = Instant::now();
    loop {
        let (s, _) = call(&app_b, "GET", &users, &sk, None, Value::Null).await;
        if s == StatusCode::UNAUTHORIZED {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "revocation did not arrive: {s}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Heartbeat: both nodes are visible, the project rate limit is split in two; rows are removed
    // on shutdown.
    let ha = tokio::spawn(a.clone().run_heartbeat(
        uuid::Uuid::now_v7(),
        "a".into(),
        "test".into(),
        Duration::from_millis(50),
        stopped.clone(),
    ));
    let hb = tokio::spawn(b.clone().run_heartbeat(
        uuid::Uuid::now_v7(),
        "b".into(),
        "test".into(),
        Duration::from_millis(50),
        stopped,
    ));
    let start = Instant::now();
    loop {
        let nodes = st.meta.db.nodes().await.unwrap();
        if nodes.iter().filter(|n| n.alive).count() == 2 {
            let mut names: Vec<_> = nodes.iter().map(|n| n.name.as_str()).collect();
            names.sort_unstable();
            assert_eq!(names, ["a", "b"]);
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "{nodes:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.send(true).unwrap();
    for t in [la, lb, ha, hb] {
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .unwrap()
            .unwrap();
    }
    assert!(st.meta.db.nodes().await.unwrap().is_empty());
    st.cleanup().await;
}
