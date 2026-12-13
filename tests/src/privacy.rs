//! Personal data rights: a user exports their data and deletes themselves; the secret key does
//! the same for a given user. Deletion only touches that user's rows and is atomic.

use axum::http::StatusCode;
use qala_auth::apikey::KeyKind;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

async fn signup(st: &Stack, key: &str, email: &str) -> (Uuid, String) {
    let p = st.projects[0];
    let (s, v) = call(
        &st.app,
        "POST",
        &format!("/p/{}/v1/auth/signup", p.get()),
        key,
        None,
        json!({ "email": email, "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["access_token"].as_str().unwrap().to_owned();
    let (_, u) = call(
        &st.app,
        "GET",
        &format!("/p/{}/v1/auth/user", p.get()),
        key,
        Some(&token),
        Value::Null,
    )
    .await;
    (u["id"].as_str().unwrap().parse().unwrap(), token)
}

#[tokio::test]
async fn users_can_export_and_forget_their_data() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let url = |s: &str| format!("/p/{}/v1/auth/{s}", p.get());
    // `b_comments` depends on `a_notes`: deletion must clear the child table first.
    st.prov
        .run_user_sql(
            p,
            "CREATE TABLE a_notes (id int PRIMARY KEY, owner uuid NOT NULL REFERENCES auth.users (id), body text);
             CREATE TABLE b_comments (id int PRIMARY KEY, note int NOT NULL REFERENCES a_notes (id),
                                      author uuid REFERENCES auth.users (id) ON DELETE SET NULL, body text);
             ALTER TABLE a_notes ENABLE ROW LEVEL SECURITY;
             CREATE TABLE c_tags (owner uuid DEFAULT auth.uid(), tag text);
             COMMENT ON COLUMN c_tags.owner IS 'qala:user';",
        )
        .await
        .unwrap();
    let key = st.key(p).await;
    let (alice, alice_t) = signup(&st, &key, "alice@example.com").await;
    let (bob, bob_t) = signup(&st, &key, "bob@example.com").await;
    let mut db = st.db(p).await;
    for sql in [
        "INSERT INTO a_notes VALUES (1, $1, 'alice note'), (2, $2, 'bob note')",
        "INSERT INTO b_comments VALUES (1, 1, $1, 'alice comment'), (2, 2, $2, 'bob comment')",
        "INSERT INTO c_tags VALUES ($1, 'alice tag'), ($2, 'bob tag')",
        "INSERT INTO storage.buckets (id) VALUES ('docs')",
    ] {
        let q = sqlx::query(sqlx::AssertSqlSafe(sql));
        let q = if sql.contains("$1") {
            q.bind(alice).bind(bob)
        } else {
            q
        };
        q.execute(&mut db).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO storage.objects (bucket, name, owner, size, content_type, sha256)
         VALUES ('docs', 'alice.txt', $1, 3, 'text/plain', '\\x00'),
                ('docs', 'bob.txt', $2, 4, 'text/plain', '\\x00')",
    )
    .bind(alice)
    .bind(bob)
    .execute(&mut db)
    .await
    .unwrap();

    // Export: only the user's own data; once per day.
    let (s, v) = call(
        &st.app,
        "POST",
        &url("user/export"),
        &key,
        Some(&alice_t),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["user"]["email"], "alice@example.com");
    assert_eq!(v["tables"]["public.a_notes.owner"][0]["body"], "alice note");
    assert_eq!(
        v["tables"]["public.b_comments.author"][0]["body"],
        "alice comment"
    );
    assert_eq!(
        v["tables"]["public.a_notes.owner"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(v["storage"][0]["name"], "alice.txt");
    assert_eq!(v["storage"].as_array().unwrap().len(), 1);
    assert_eq!(v["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(v["mfa"]["totp"], false);
    let (s, _) = call(
        &st.app,
        "POST",
        &url("user/export"),
        &key,
        Some(&alice_t),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

    // Deletion requires the password.
    let (s, _) = call(
        &st.app,
        "POST",
        &url("user/forget"),
        &key,
        Some(&alice_t),
        json!({ "password": "wrong-password-123" }),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) = call(
        &st.app,
        "POST",
        &url("user/forget"),
        &key,
        Some(&alice_t),
        json!({ "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["tables"]["public.a_notes.owner"], 1);
    assert_eq!(v["tables"]["public.b_comments.author"], 1);
    assert_eq!(v["tables"]["public.c_tags.owner"], 1);
    assert_eq!(v["objects"].as_array().unwrap().len(), 1);

    let left: Vec<String> = sqlx::query_scalar(
        "SELECT body FROM a_notes UNION ALL SELECT body FROM b_comments
         UNION ALL SELECT tag FROM c_tags ORDER BY 1",
    )
    .fetch_all(&mut db)
    .await
    .unwrap();
    assert_eq!(left, ["bob comment", "bob note", "bob tag"]);
    let users: Vec<String> = sqlx::query_scalar("SELECT email FROM auth.users")
        .fetch_all(&mut db)
        .await
        .unwrap();
    assert_eq!(users, ["bob@example.com"]);
    let objs: Vec<String> = sqlx::query_scalar("SELECT name FROM storage.objects")
        .fetch_all(&mut db)
        .await
        .unwrap();
    assert_eq!(objs, ["bob.txt"]);
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM qala.events")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(pending, 0, "no webhook: events were moved and deleted");
    assert!(st.meta.db.was_forgotten(p, alice).await.unwrap());
    assert!(!st.meta.db.was_forgotten(p, bob).await.unwrap());

    // The old token and password no longer work.
    let (s, _) = call(
        &st.app,
        "GET",
        &url("user"),
        &key,
        Some(&alice_t),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(
        &st.app,
        "POST",
        &url("token?grant_type=password"),
        &key,
        None,
        json!({ "email": "alice@example.com", "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Server (secret key) for a user: the publishable key and a Bearer are rejected.
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let admin = |u: Uuid| format!("admin/users/{u}");
    let (s, _) = call(
        &st.app,
        "GET",
        &url(&format!("{}/export", admin(bob))),
        &key,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(
        &st.app,
        "DELETE",
        &url(&admin(bob)),
        &sk,
        Some(&bob_t),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &st.app,
        "GET",
        &url(&format!("{}/export", admin(bob))),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["user"]["email"], "bob@example.com");
    let (s, _) = call(
        &st.app,
        "GET",
        &url(&format!("{}/export", admin(alice))),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = call(&st.app, "DELETE", &url(&admin(bob)), &sk, None, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&st.app, "DELETE", &url(&admin(bob)), &sk, None, Value::Null).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let n: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM a_notes) + (SELECT count(*) FROM auth.users)",
    )
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert_eq!(n, 0);

    drop(db);
    st.cleanup().await;
}

/// If someone else's row depends on the user's row, the deletion is fully rolled back: the user is
/// never half deleted.
#[tokio::test]
async fn forget_is_all_or_nothing() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    st.prov
        .run_user_sql(
            p,
            "CREATE TABLE posts (id int PRIMARY KEY, owner uuid NOT NULL REFERENCES auth.users (id));
             CREATE TABLE replies (id int PRIMARY KEY, post int NOT NULL REFERENCES posts (id));",
        )
        .await
        .unwrap();
    let key = st.key(p).await;
    let (alice, _) = signup(&st, &key, "alice@example.com").await;
    let mut db = st.db(p).await;
    sqlx::query("INSERT INTO posts VALUES (1, $1)")
        .bind(alice)
        .execute(&mut db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO replies VALUES (1, 1)")
        .execute(&mut db)
        .await
        .unwrap();
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let (s, v) = call(
        &st.app,
        "DELETE",
        &format!("/p/{}/v1/auth/admin/users/{alice}", p.get()),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let n: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM posts) + (SELECT count(*) FROM auth.users)",
    )
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert_eq!(n, 2, "nothing was deleted");
    assert!(!st.meta.db.was_forgotten(p, alice).await.unwrap());

    drop(db);
    st.cleanup().await;
}
