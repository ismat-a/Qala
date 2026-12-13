//! Veri API'si uçtan uca: kullanıcı SQL'i migrator yoluyla, RLS altında iki kullanıcı,
//! açık olmayan tablolar ve migration'dan kaçış denemesi.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Connection};

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

#[tokio::test]
async fn rest_select_insert_under_rls() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let key = st.key(p).await;
    let key = key.as_str();
    let app = &st.app;
    let n = p.get();

    st.prov
        .run_user_sql(
            p,
            &format!(
                "CREATE TABLE notes (
                     id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                     owner uuid NOT NULL DEFAULT auth.uid(),
                     body text NOT NULL
                 );
                 ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE notes FORCE ROW LEVEL SECURITY;
                 CREATE POLICY own_read ON notes FOR SELECT TO p_{n}_user USING (owner = (SELECT auth.uid()));
                 CREATE POLICY own_write ON notes FOR INSERT TO p_{n}_user WITH CHECK (owner = (SELECT auth.uid()));
                 CREATE POLICY own_update ON notes FOR UPDATE TO p_{n}_user USING (owner = (SELECT auth.uid())) WITH CHECK (owner = (SELECT auth.uid()));
                 CREATE POLICY own_delete ON notes FOR DELETE TO p_{n}_user USING (owner = (SELECT auth.uid()));
                 GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO p_{n}_user;
                 -- RLS'siz tablo: grant olsa da API'ye açılmaz
                 CREATE TABLE open_table (id int);
                 GRANT SELECT ON open_table TO p_{n}_anon;"
            ),
        )
        .await
        .unwrap();

    // Migration'dan kaçış: RESET ROLE yalnızca yetkisiz migrator'a döner; rol sonra yine kapalı.
    let escape = st
        .prov
        .run_user_sql(p, "RESET ROLE; CREATE ROLE qala_evil_escape;")
        .await;
    assert!(escape.is_err());
    let mut db = st.db(p).await;
    let (evil, can_login): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'qala_evil_escape'),
                (SELECT rolcanlogin FROM pg_roles WHERE rolname = $1)",
    )
    .bind(format!("p_{n}_migrator"))
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert!(!evil && !can_login);
    // Migration oturumu süre ve kilit sınırıyla açılır.
    st.prov
        .run_user_sql(
            p,
            "DO $$ BEGIN
               IF current_setting('transaction_timeout') <> '4min'
                  OR current_setting('lock_timeout') <> '30s' THEN
                 RAISE EXCEPTION 'migration zaman sınırı yok';
               END IF;
             END $$;",
        )
        .await
        .unwrap();

    let signup_path = format!("/p/{n}/v1/auth/signup");
    let signup = |email: &str| {
        let body = json!({"email": email, "password": PW});
        call(app, "POST", &signup_path, key, None, body)
    };
    let (_, ali) = signup("ali@ornek.com").await;
    let (_, veli) = signup("veli@ornek.com").await;
    let t_ali = ali["access_token"].as_str().unwrap();
    let t_veli = veli["access_token"].as_str().unwrap();
    let rest = |path: &str| format!("/p/{n}/v1/rest/{path}");

    // Ekleme: sahip varsayılan olarak token'ın kullanıcısı; başkası adına yazma WITH CHECK'e takılır.
    let (s, note) = call(
        app,
        "POST",
        &rest("notes"),
        key,
        Some(t_ali),
        json!({"body": "ali notu"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{note}");
    assert_eq!(note["owner"], ali["user"]["id"]);
    let forged = json!({"body": "sahte", "owner": veli["user"]["id"]});
    assert_eq!(
        call(app, "POST", &rest("notes"), key, Some(t_ali), forged)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Okuma: herkes yalnızca kendi satırını görür
    let (s, rows) = call(app, "GET", &rest("notes"), key, Some(t_ali), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    let (_, rows) = call(app, "GET", &rest("notes"), key, Some(t_veli), Value::Null).await;
    assert_eq!(rows, json!([]));
    let (_, rows) = call(
        app,
        "GET",
        &rest("notes?body=eq.ali%20notu&limit=5"),
        key,
        Some(t_ali),
        Value::Null,
    )
    .await;
    assert_eq!(rows[0]["id"], note["id"]);
    let (_, rows) = call(
        app,
        "GET",
        &rest("notes?body=eq.yok"),
        key,
        Some(t_ali),
        Value::Null,
    )
    .await;
    assert_eq!(rows, json!([]));

    // Sıralama ve sayfalama; kolon adı katalogdan doğrulanır, yön yalnızca asc/desc.
    for b in ["c", "a", "b"] {
        let (s, _) = call(
            app,
            "POST",
            &rest("notes"),
            key,
            Some(t_ali),
            json!({"body": b}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let bodies = |rows: &Value| -> Vec<String> {
        rows.as_array()
            .unwrap()
            .iter()
            .map(|r| r["body"].as_str().unwrap().to_owned())
            .collect()
    };
    let get = |q: &str| {
        let path = rest(&format!("notes?{q}"));
        async move { call(app, "GET", &path, key, Some(t_ali), Value::Null).await }
    };
    assert_eq!(bodies(&get("order=body.asc&body=eq.a").await.1), ["a"]);
    let asc = bodies(&get("order=body.asc").await.1);
    assert_eq!(asc, ["a", "ali notu", "b", "c"].map(String::from));
    assert_eq!(
        bodies(&get("order=body.desc&limit=1&offset=1").await.1),
        ["b"]
    );
    assert_eq!(get("order=body.desc&limit=2&offset=100").await.1, json!([]));
    // Keyset: son görülen değerden devam
    assert_eq!(
        bodies(&get("order=body.asc&body=gt.ali%20notu&limit=1").await.1),
        ["b"]
    );
    assert_eq!(
        bodies(&get("order=body.desc&body=lt.b").await.1),
        ["ali notu", "a"].map(String::from)
    );
    assert_eq!(
        bodies(&get("order=body&body=gte.b&body=lte.c").await.1),
        ["b", "c"].map(String::from)
    );
    assert_eq!(
        bodies(&get("order=body&body=neq.a&body=neq.c").await.1),
        ["ali notu", "b"].map(String::from)
    );
    assert_eq!(get("body=is.null").await.1, json!([]));
    assert_eq!(get("body=not.is.null").await.1.as_array().unwrap().len(), 4);
    // tipe çevrilemeyen değer 400 (SQL metnine girmez)
    assert_eq!(get("id=gt.x").await.0, StatusCode::BAD_REQUEST);
    for q in [
        "order=nope",
        "order=body.up",
        "offset=x",
        "offset=-1",
        "order=body%3B%20DROP",
    ] {
        assert_eq!(get(q).await.0, StatusCode::BAD_REQUEST, "{q}");
    }
    // yazma uçları limit / order / offset kabul etmez (sessizce yok sayılmaz)
    let (s, _) = call(
        app,
        "DELETE",
        &rest("notes?body=eq.a&limit=1"),
        key,
        Some(t_ali),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    for b in ["a", "b", "c"] {
        let (s, out) = call(
            app,
            "DELETE",
            &rest(&format!("notes?body=eq.{b}")),
            key,
            Some(t_ali),
            Value::Null,
        )
        .await;
        assert_eq!((s, out.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    }

    // Güncelleme / silme: yalnızca kendi satırı; başkasınınki RLS yüzünden "bulunamaz" (boş dizi).
    let id = note["id"].as_str().unwrap();
    let target = rest(&format!("notes?id=eq.{id}"));
    let (s, out) = call(
        app,
        "PATCH",
        &target,
        key,
        Some(t_ali),
        json!({"body": "yeni"}),
    )
    .await;
    assert_eq!(
        (s, out[0]["body"].as_str()),
        (StatusCode::OK, Some("yeni")),
        "{out}"
    );
    let steal = json!({"body": "ele geçirildi"});
    let (_, out) = call(app, "PATCH", &target, key, Some(t_veli), steal).await;
    assert_eq!(out, json!([]));
    let (_, out) = call(app, "DELETE", &target, key, Some(t_veli), Value::Null).await;
    assert_eq!(out, json!([]));
    // sahibi başkasına çevirmek WITH CHECK'e takılır
    let give = json!({"owner": veli["user"]["id"]});
    let (s, _) = call(app, "PATCH", &target, key, Some(t_ali), give).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // filtresiz toplu işlem reddedilir
    let all = rest("notes");
    let (s, _) = call(app, "PATCH", &all, key, Some(t_ali), json!({"body": "x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(app, "DELETE", &all, key, Some(t_ali), Value::Null).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        call(app, "PATCH", &target, key, None, json!({"body": "x"}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, out) = call(app, "DELETE", &target, key, Some(t_ali), Value::Null).await;
    assert_eq!((s, out.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    let (_, rows) = call(app, "GET", &rest("notes"), key, Some(t_ali), Value::Null).await;
    assert_eq!(rows, json!([]));

    // İzin listesi: boşken RLS kuralı yeter; bir tablo yazılınca yalnızca listedekiler açık.
    st.prov
        .run_user_sql(
            p,
            &format!(
                "CREATE TABLE tags (id int PRIMARY KEY);
                 ALTER TABLE tags ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE tags FORCE ROW LEVEL SECURITY;
                 CREATE POLICY all_read ON tags FOR SELECT TO p_{n}_user USING (true);
                 GRANT SELECT ON tags TO p_{n}_user;"
            ),
        )
        .await
        .unwrap();
    let status = |t: &'static str| {
        let path = rest(t);
        async move {
            call(app, "GET", &path, key, Some(t_ali), Value::Null)
                .await
                .0
        }
    };
    assert_eq!(status("tags").await, StatusCode::OK);
    st.prov
        .run_user_sql(
            p,
            "INSERT INTO qala.exposed_tables (table_name) VALUES ('notes')",
        )
        .await
        .unwrap();
    assert_eq!(status("notes").await, StatusCode::OK);
    assert_eq!(status("tags").await, StatusCode::NOT_FOUND);
    // liste kullanıcı rolünden değiştirilemez
    let mut tx = db.begin().await.unwrap();
    sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE p_{n}_user")))
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("INSERT INTO qala.exposed_tables VALUES ('tags')")
            .execute(&mut *tx)
            .await
            .is_err()
    );
    drop(tx);

    // anon'un grant'i yok: 403. RLS'siz, sistem ve uydurma tablolar: 404.
    assert_eq!(
        call(app, "GET", &rest("notes"), key, None, Value::Null)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    for t in [
        "open_table",
        "pg_class",
        "notes%22%3B%20DROP%20TABLE%20notes",
        "yok",
    ] {
        assert_eq!(
            call(app, "GET", &rest(t), key, None, Value::Null).await.0,
            StatusCode::NOT_FOUND,
            "{t}"
        );
    }

    // Geçersiz sorgular: 400, tablo adı / kolon değeri SQL'e girmez
    for q in ["notes?nope=eq.1", "notes?body=like.a", "notes?limit=x"] {
        assert_eq!(
            call(app, "GET", &rest(q), key, Some(t_ali), Value::Null)
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{q}"
        );
    }
    let bad = [
        json!({"nope": 1}),
        json!({}),
        json!([1]),
        json!({"body": "x", "id": "uuid değil"}),
    ];
    for b in bad {
        assert_eq!(
            call(app, "POST", &rest("notes"), key, Some(t_ali), b.clone())
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{b}"
        );
    }
    // geçersiz token anon'a düşmez
    assert_eq!(
        call(app, "GET", &rest("notes"), key, Some("x.y.z"), Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    sqlx::Connection::close(db).await.unwrap();
    st.cleanup().await;
}
