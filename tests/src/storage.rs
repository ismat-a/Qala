//! Storage uçtan uca: yükleme, indirme, listeleme, silme; erişim `storage.objects` RLS'iyle.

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
    // Kullanıcı yalnızca `docs` bucket'ında kendi klasörüne (`<uid>/...`) yazar ve onu okur.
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
    let (ali, ali_id) = signup("ali@ornek.com").await;
    let (ayse, _) = signup("ayse@ornek.com").await;
    let base = format!("/p/{n}/v1/storage");
    let own = format!("{base}/docs/{ali_id}/not.txt");

    // Yükleme: anon yazamaz, Ayşe Ali'nin klasörüne yazamaz, Ali yazar.
    let r = req(
        app,
        "PUT",
        &own,
        &pk,
        None,
        Some("text/plain"),
        b"selam".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = req(
        app,
        "PUT",
        &own,
        &pk,
        Some(&ayse),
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
        Some(&ali),
        Some("text/plain"),
        b"selam".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let row = json(r).await;
    assert_eq!(row["size"], 5);
    assert_eq!(row["owner"], ali_id.as_str());
    // Aynı ad: 409, üzerine yazılmaz.
    let r = req(app, "PUT", &own, &pk, Some(&ali), None, b"yeni".to_vec()).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // İndirme: sahibi okur, başkası ve anon görmez (404, var olduğu sızmaz).
    let r = req(app, "GET", &own, &pk, Some(&ali), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_TYPE], "text/plain");
    assert_eq!(r.headers()[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(bytes(r).await, b"selam");
    for bearer in [Some(ayse.as_str()), None] {
        let r = req(app, "GET", &own, &pk, bearer, None, vec![]).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    // Listeleme: herkes kendi görebildiğini görür.
    let list = format!("{base}/docs?prefix={ali_id}/");
    let v = json(req(app, "GET", &list, &pk, Some(&ali), None, vec![]).await).await;
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v[0]["name"], format!("{ali_id}/not.txt"));
    let v = json(req(app, "GET", &list, &pk, Some(&ayse), None, vec![]).await).await;
    assert_eq!(v, json!([]));

    // Herkese açık bucket'a gizli anahtar (service) yazar; anon okur, HTML indirme olarak gelir.
    let page = format!("{base}/pub/sayfa.html");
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
    // anon herkese açık bucket'a yazamaz (INSERT politikası yok).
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

    // Sınırlar: bucket sınırı (4 bayt), sunucu sınırı, geçersiz ad, olmayan bucket.
    let tiny = format!("{base}/tiny/{ali_id}/a.bin");
    let r = req(app, "PUT", &tiny, &pk, Some(&ali), None, b"12345".to_vec()).await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let big = vec![0u8; usize::try_from(STORAGE_MAX_BYTES).unwrap() + 1];
    let r = req(
        app,
        "PUT",
        &format!("{base}/docs/{ali_id}/big"),
        &pk,
        Some(&ali),
        None,
        big,
    )
    .await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let r = req(
        app,
        "PUT",
        &format!("{base}/docs/{ali_id}/../x"),
        &pk,
        Some(&ali),
        None,
        vec![],
    )
    .await;
    assert_ne!(r.status(), StatusCode::CREATED);
    let r = req(
        app,
        "PUT",
        &format!("{base}/yok/{ali_id}/a"),
        &pk,
        Some(&ali),
        None,
        vec![],
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Diskte yalnızca kaydı olan iki dosya kalır (reddedilen yüklemeler temizlenir).
    let dir = st.storage_dir.join(n.to_string());
    let files = |d: std::path::PathBuf| {
        std::fs::read_dir(d)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_type().unwrap().is_file())
            .count()
    };
    assert_eq!(files(dir.clone()), 2);
    assert_eq!(files(dir.join(".tmp")), 0);

    // Silme: başkası silemez (404), sahibi siler, dosya diskten kalkar.
    let r = req(app, "DELETE", &own, &pk, Some(&ayse), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = req(app, "DELETE", &own, &pk, Some(&ali), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = req(app, "GET", &own, &pk, Some(&ali), None, vec![]).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(files(dir), 1);
    let _ = std::fs::remove_dir_all(&st.storage_dir);
}
