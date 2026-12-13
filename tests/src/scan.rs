//! Virus scanning on upload: a malicious file is rejected with `422` and leaves no row or file
//! behind, a clean file is uploaded; if the scanner is unreachable the upload gets `503` (fail
//! closed). The ClamAV protocol is exercised in the `qala-server::scan` unit test with a fake
//! `clamd`.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use qala_auth::apikey::KeyKind;
use qala_server::Storage;
use qala_server::scan::{Clamd, Eicar, VirusScanner, eicar};
use serde_json::Value;
use tower::ServiceExt;

use crate::auth::{STORAGE_MAX_BYTES, Stack};
use crate::support::admin_or_skip;

async fn put(app: &axum::Router, uri: &str, key: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let res = app
        .clone()
        .oneshot(
            Request::put(uri)
                .header("apikey", key)
                .header("content-type", "application/octet-stream")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn uploads_are_scanned_and_fail_closed() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    st.prov
        .run_user_sql(p, "INSERT INTO storage.buckets (id) VALUES ('docs');")
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("qala-scan-it-{}", uuid::Uuid::now_v7()));
    let app_with = |s: Arc<dyn VirusScanner>| {
        qala_server::router_with(
            st.auth.clone(),
            None,
            Some(Storage::new(&dir, STORAGE_MAX_BYTES).with_scanner(s)),
        )
    };
    let base = format!("/p/{}/v1/storage/docs", p.get());

    let app = app_with(Arc::new(Eicar));
    let (s, body) = put(&app, &format!("{base}/clean.txt"), &sk, b"hello".to_vec()).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let mut bad = eicar();
    bad.extend_from_slice(b"\r\n");
    let (s, body) = put(&app, &format!("{base}/bad.com"), &sk, bad).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], "unprocessable", "{body}");

    // The rejected file has no row; only the clean file is on disk (the temp file was removed).
    let n = p.get();
    let mut db = st.db(p).await;
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM storage.objects ORDER BY name")
        .fetch_all(&mut db)
        .await
        .unwrap();
    drop(db);
    assert_eq!(names, ["clean.txt"]);
    let files = std::fs::read_dir(dir.join(n.to_string()))
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_type().unwrap().is_file())
        .count();
    let tmp = std::fs::read_dir(dir.join(n.to_string()).join(".tmp"))
        .unwrap()
        .count();
    assert_eq!((files, tmp), (1, 0));

    // Scanner down: no file gets through.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = dead.local_addr().unwrap().to_string();
    drop(dead);
    let app = app_with(Arc::new(Clamd::new(addr, Duration::from_secs(2))));
    let (s, body) = put(&app, &format!("{base}/other.txt"), &sk, b"x".to_vec()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    std::fs::remove_dir_all(&dir).unwrap();
    st.cleanup().await;
}
