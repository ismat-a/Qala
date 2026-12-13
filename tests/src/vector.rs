//! pgvector: eklentiyi açma (yönetim rolü superuser değilse yol gösteren hata), benzerlik
//! araması (RLS, filtre, k, uzaklık sınırı, metrikler, hatalı girdiler) ve kopyanın eklentiyi
//! taşıması. Sunucuda pgvector yoksa test atlanır; CI `QALA_REQUIRE_VECTOR=1` ile zorunlu kılar.

use axum::http::StatusCode;
use qala_tenant::branch::BranchOptions;
use qala_tenant::error::TenantError;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};

use crate::auth::{Stack, call};
use crate::support::admin_or_skip;

async fn superuser_install(db: &mut PgConnection) {
    sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public")
        .execute(db)
        .await
        .unwrap();
}

#[tokio::test]
async fn vector_search_end_to_end() {
    let admin = admin_or_skip!();
    {
        let mut c = PgConnection::connect_with(&admin).await.unwrap();
        let available: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector')",
        )
        .fetch_one(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
        if !available {
            assert!(
                std::env::var_os("QALA_REQUIRE_VECTOR").is_none(),
                "QALA_REQUIRE_VECTOR verildi ama sunucuda pgvector yok"
            );
            eprintln!("pgvector yok, test atlandı");
            return;
        }
    }
    let st = Stack::new(admin, 2).await;
    let (p, q) = (st.projects[0], st.projects[1]);
    let n = p.get();

    // Yönetim rolü superuser değil: hata çalıştırılacak komutu söyler.
    let e = st.prov.enable_vector(p).await.unwrap_err();
    assert!(
        matches!(&e, TenantError::Extension(m) if m.contains("superuser") && m.contains(&format!("p_{n}"))),
        "{e}"
    );
    let mut db = st.db(p).await;
    superuser_install(&mut db).await;
    // Kurulduktan sonra yönetim rolüyle tekrar çağırmak sorun değil.
    st.prov.enable_vector(p).await.unwrap();
    assert_eq!(
        st.prov.extensions(p).await.unwrap(),
        vec!["vector".to_owned()]
    );

    st.prov
        .run_user_sql(
            p,
            &format!(
                "CREATE TABLE items (
                     id int PRIMARY KEY,
                     title text NOT NULL,
                     category text NOT NULL,
                     private boolean NOT NULL DEFAULT false,
                     embedding vector(3)
                 );
                 INSERT INTO items VALUES
                     (1, 'kuzey', 'a', false, '[1,0,0]'),
                     (2, 'kuzeydoğu', 'a', false, '[0.9,0.1,0]'),
                     (3, 'doğu', 'b', false, '[0,1,0]'),
                     (4, 'gizli', 'a', true, '[1,0,0]'),
                     (5, 'boş', 'b', false, NULL);
                 CREATE INDEX items_embedding ON items USING hnsw (embedding vector_cosine_ops);
                 ALTER TABLE items ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE items FORCE ROW LEVEL SECURITY;
                 CREATE POLICY public_read ON items FOR SELECT TO p_{n}_anon, p_{n}_user
                     USING (NOT private);
                 GRANT SELECT ON items TO p_{n}_anon, p_{n}_user, p_{n}_service;"
            ),
        )
        .await
        .unwrap();
    let pk = st.key(p).await;
    let url = format!("/p/{n}/v1/rest/items/search");
    let search = |body: Value| {
        let (app, pk, url) = (&st.app, &pk, &url);
        async move { call(app, "POST", url, pk, None, body).await }
    };

    let (s, v) = search(json!({"column": "embedding", "vector": [1, 0, 0]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rows = v.as_array().unwrap();
    let ids: Vec<i64> = rows.iter().map(|r| r["id"].as_i64().unwrap()).collect();
    // RLS gizli satırı, NULL vektör boş satırı dışarıda bırakır; en yakın önce.
    assert_eq!(ids, vec![1, 2, 3]);
    assert!(rows[0].get("embedding").is_none());
    assert!(rows[0]["_distance"].as_f64().unwrap().abs() < 1e-6);
    assert!(rows[1]["_distance"].as_f64().unwrap() < rows[2]["_distance"].as_f64().unwrap());

    let (_, v) = search(json!({"column": "embedding", "vector": [1, 0, 0], "k": 1})).await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (_, v) =
        search(json!({"column": "embedding", "vector": [0, 1, 0], "filter": {"category": "eq.a"}}))
            .await;
    let ids: Vec<i64> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![2, 1]);
    let (_, v) =
        search(json!({"column": "embedding", "vector": [1, 0, 0], "max_distance": 0.1})).await;
    assert_eq!(v.as_array().unwrap().len(), 2);
    let (s, v) = search(json!({"column": "embedding", "vector": [0, 2, 0], "metric": "l2"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v[0]["id"], 3);
    assert!((v[0]["_distance"].as_f64().unwrap() - 1.0).abs() < 1e-6);
    let (s, v) =
        search(json!({"column": "embedding", "vector": [1, 0, 0], "metric": "inner_product"}))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v[0]["id"], 1);

    // Gizli anahtar RLS'i atlar.
    let (_, sk) = st.key_of(p, qala_auth::apikey::KeyKind::Secret, None).await;
    let (_, v) = call(
        &st.app,
        "POST",
        &url,
        &sk,
        None,
        json!({"column": "embedding", "vector": [1, 0, 0]}),
    )
    .await;
    assert_eq!(v.as_array().unwrap().len(), 4);

    // Hatalı girdiler 400.
    for bad in [
        json!({"column": "embedding", "vector": [1, 0]}),
        json!({"column": "embedding", "vector": []}),
        json!({"column": "title", "vector": [1, 0, 0]}),
        json!({"column": "yok", "vector": [1, 0, 0]}),
        json!({"column": "embedding", "vector": [1, 0, 0], "metric": "manhattan"}),
        json!({"column": "embedding", "vector": [1, 0, 0], "filter": {"limit": "1"}}),
        json!({"column": "embedding", "vector": [1, 0, 0], "filter": {"category": 5}}),
        json!({"column": "embedding", "vector": [1, 0, 0], "bilinmeyen": 1}),
    ] {
        let (s, v) = search(bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} → {v}");
    }
    // Açık olmayan tablo 404.
    let (s, _) = call(
        &st.app,
        "POST",
        &format!("/p/{n}/v1/rest/pg_class/search"),
        &pk,
        None,
        json!({"column": "embedding", "vector": [1, 0, 0]}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Kopya: hedefte eklenti yoksa şema oynatılmadan önce durur; kurulunca tekrar denenebilir.
    let opts = BranchOptions {
        anonymize: false,
        seed: "t".into(),
    };
    let e = st.prov.branch_into(p, q, &opts).await.unwrap_err();
    assert!(matches!(e, TenantError::Extension(_)), "{e}");
    let mut dq = st.db(q).await;
    superuser_install(&mut dq).await;
    st.prov.branch_into(p, q, &opts).await.unwrap();
    let qk = st.key(q).await;
    let (s, v) = call(
        &st.app,
        "POST",
        &format!("/p/{}/v1/rest/items/search", q.get()),
        &qk,
        None,
        json!({"column": "embedding", "vector": [1, 0, 0], "k": 1}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v[0]["title"], "kuzey");

    // Yedek eklentiyi manifestte taşır.
    let dir = std::env::temp_dir().join(format!(
        "qala-vector-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    st.prov.backup(p, &dir, None, false).await.unwrap();
    let m = qala_tenant::backup::read_manifest(&dir).await.unwrap();
    assert_eq!(m.extensions, vec!["vector".to_owned()]);
    std::fs::remove_dir_all(&dir).unwrap();

    drop((db, dq));
    st.cleanup().await;
}
