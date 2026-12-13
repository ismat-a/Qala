//! Storage end to end: upload, download, listing, deletion; access via `storage.objects` RLS.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use qala_auth::apikey::KeyKind;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::{PW, STORAGE_MAX_BYTES, Stack, call};
use crate::support::admin_or_skip;

async fn req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    key: &str,
    bearer: Option<&str>,
    ctype: Option<&str>,
    body: Vec<u8>,
) -> Response {
    let mut r = Request::builder()
        .method(method)
        .uri(uri)
        .header("apikey", key);
    if let Some(t) = bearer {
        r = r.header("authorization", format!("Bearer {t}"));
    }
    if let Some(c) = ctype {
        r = r.header(header::CONTENT_TYPE, c);
    }
    app.clone()
        .oneshot(r.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

async fn bytes(res: Response) -> Vec<u8> {
    axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec()
}

async fn json(res: Response) -> Value {
    serde_json::from_slice(&bytes(res).await).unwrap_or(Value::Null)
}

#[tokio::test]
async fn storage_follows_rls_and_limits() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let n = p.get();
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let app = &st.app;
    // A user only writes to and reads their own folder (`<uid>/...`) in the `docs` bucket.
    st.prov
        .run_user_sql(
            p,
            &format!(
                "INSERT INTO storage.buckets (id, public) VALUES ('docs', false), ('pub', true);
                 INSERT INTO storage.buckets (id, max_bytes) VALUES ('tiny', 4);
                 CREATE POLICY own_rw ON storage.objects TO p_{n}_user
                     USING (bucket IN ('docs', 'tiny') AND owner = (SELECT auth.uid()))
                     WITH CHECK (bucket IN ('docs', 'tiny') AND owner = (SELECT auth.uid())
                                 AND split_part(name, '/', 1) = (SELECT auth.uid())::text);"
            ),
        )
        .await
        .unwrap();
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
            (
                v["access_token"].as_str().unwrap().to_owned(),
                v["user"]["id"].as_str().unwrap().to_owned(),
            )
        }
    };
    let (alice, alice_id) = signup("alice@example.com").await;
    let (bob, _) = signup("bob@example.com").await;
    let base = format!("/p/{n}/v1/storage");
    let own = format!("{base}/docs/{alice_id}/note.txt");

    // Upload: anon cannot write, Bob cannot write to Alice's folder, Alice can.
    let r = req(
        app,
        "PUT",
        &own,
        &pk,
        None,
        Some("text/plain"),
        b"hello".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = req(
        app,
        "PUT",
        &own,
        &pk,
        Some(&bob),
        Some("text/plain"),
        b"x".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = req(
        app,
        "PUT",
        &own,
        &pk,
        Some(&alice),
        Some("text/plain"),
        b"hello".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let row = json(r).await;
    assert_eq!(row["size"], 5);
    assert_eq!(row["owner"], alice_id.as_str());
    // Same name: 409, no overwrite.
    let r = req(app, "PUT", &own, &pk, Some(&alice), None, b"new".to_vec()).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // Download: the owner reads it, others and anon do not (404, existence does not leak).
    let r = req(app, "GET", &own, &pk, Some(&alice), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_TYPE], "text/plain");
    assert_eq!(r.headers()[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(bytes(r).await, b"hello");
    for bearer in [Some(bob.as_str()), None] {
        let r = req(app, "GET", &own, &pk, bearer, None, vec![]).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    // Listing: everyone sees what they are allowed to see.
    let list = format!("{base}/docs?prefix={alice_id}/");
    let v = json(req(app, "GET", &list, &pk, Some(&alice), None, vec![]).await).await;
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v[0]["name"], format!("{alice_id}/note.txt"));
    let v = json(req(app, "GET", &list, &pk, Some(&bob), None, vec![]).await).await;
    assert_eq!(v, json!([]));

    // The secret key (service) writes to a public bucket; anon reads, HTML comes as a download.
    let page = format!("{base}/pub/page.html");
    let r = req(
        app,
        "PUT",
        &page,
        &sk,
        None,
        Some("text/html"),
        b"<b>x</b>".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = req(app, "GET", &page, &pk, None, None, vec![]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_DISPOSITION], "attachment");
    assert_eq!(r.headers()[header::CACHE_CONTROL], "public, max-age=60");
    // anon cannot write to the public bucket (no INSERT policy).
    let r = req(
        app,
        "PUT",
        &format!("{base}/pub/b.txt"),
        &pk,
        None,
        None,
        b"x".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Limits: the bucket limit (4 bytes), the server limit, an invalid name, a missing bucket.
    let tiny = format!("{base}/tiny/{alice_id}/a.bin");
    let r = req(
        app,
        "PUT",
        &tiny,
        &pk,
        Some(&alice),
        None,
        b"12345".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let big = vec![0u8; usize::try_from(STORAGE_MAX_BYTES).unwrap() + 1];
    let r = req(
        app,
        "PUT",
        &format!("{base}/docs/{alice_id}/big"),
        &pk,
        Some(&alice),
        None,
        big,
    )
    .await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let r = req(
        app,
        "PUT",
        &format!("{base}/docs/{alice_id}/../x"),
        &pk,
        Some(&alice),
        None,
        vec![],
    )
    .await;
    assert_ne!(r.status(), StatusCode::CREATED);
    let r = req(
        app,
        "PUT",
        &format!("{base}/missing/{alice_id}/a"),
        &pk,
        Some(&alice),
        None,
        vec![],
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Only the two files with rows remain on disk (rejected uploads are cleaned up).
    let dir = st.storage_dir.join(n.to_string());
    let files = |d: std::path::PathBuf| {
        std::fs::read_dir(d)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_type().unwrap().is_file())
            .count()
    };
    assert_eq!(files(dir.clone()), 2);
    assert_eq!(files(st.storage_dir.join(".tmp")), 0);

    // Signed link: only someone who can read the object can make one; it works without a key,
    // only for that object, and not after the object is deleted.
    let url_of = format!("/p/{n}/v1/storage-url/docs/{alice_id}/note.txt");
    let r = req(app, "POST", &url_of, &pk, Some(&bob), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    for bad in [
        json!({"expires_in": 0}),
        json!({"expires_in": 999_999_999}),
        json!({"x": 1}),
    ] {
        let r = req(
            app,
            "POST",
            &url_of,
            &pk,
            Some(&alice),
            None,
            bad.to_string().into_bytes(),
        )
        .await;
        assert!(r.status().is_client_error(), "{bad}");
    }
    let r = req(
        app,
        "POST",
        &url_of,
        &pk,
        Some(&alice),
        Some("application/json"),
        json!({"expires_in": 60}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let link = json(r).await["url"].as_str().unwrap().to_owned();
    assert!(link.starts_with(&url_of), "{link}");
    let get = |uri: String| async move {
        app.clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    };
    let r = get(link.clone()).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_TYPE], "text/plain");
    assert_eq!(bytes(r).await, b"hello");
    let other = link.replace("note.txt", "other.txt");
    assert_eq!(get(other).await.status(), StatusCode::FORBIDDEN);
    let tampered = format!("{}A", link.trim_end_matches('A'));
    let tampered = if tampered == link {
        format!("{link}B")
    } else {
        tampered
    };
    assert_eq!(get(tampered).await.status(), StatusCode::FORBIDDEN);
    let other_project = link.replacen(&format!("/p/{n}/"), &format!("/p/{}/", n + 1000), 1);
    assert_eq!(get(other_project).await.status(), StatusCode::FORBIDDEN);

    // Delete: others cannot (404), the owner can, and the file leaves the disk.
    let r = req(app, "DELETE", &own, &pk, Some(&bob), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = req(app, "DELETE", &own, &pk, Some(&alice), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = req(app, "GET", &own, &pk, Some(&alice), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(files(dir), 1);
    assert_eq!(get(link).await.status(), StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&st.storage_dir);
}
