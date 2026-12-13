//! Data API end to end: user SQL through the migrator, two users under RLS, unexposed tables
//! and an attempt to escape the migration.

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
                 -- table without RLS: not exposed to the API even with a grant
                 CREATE TABLE open_table (id int);
                 GRANT SELECT ON open_table TO p_{n}_anon;"
            ),
        )
        .await
        .unwrap();

    // Escaping the migration: RESET ROLE only returns to the unprivileged migrator; the role is
    // disabled again afterwards.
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
    // The migration session opens with a time and lock limit.
    st.prov
        .run_user_sql(
            p,
            "DO $$ BEGIN
               IF current_setting('transaction_timeout') <> '4min'
                  OR current_setting('lock_timeout') <> '30s' THEN
                 RAISE EXCEPTION 'migration has no time limit';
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
    let (_, alice) = signup("alice@example.com").await;
    let (_, bob) = signup("bob@example.com").await;
    let t_alice = alice["access_token"].as_str().unwrap();
    let t_bob = bob["access_token"].as_str().unwrap();
    let rest = |path: &str| format!("/p/{n}/v1/rest/{path}");

    // Insert: the owner defaults to the token's user; writing on behalf of someone else fails
    // WITH CHECK.
    let (s, note) = call(
        app,
        "POST",
        &rest("notes"),
        key,
        Some(t_alice),
        json!({"body": "alice note"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{note}");
    assert_eq!(note["owner"], alice["user"]["id"]);
    let forged = json!({"body": "forged", "owner": bob["user"]["id"]});
    assert_eq!(
        call(app, "POST", &rest("notes"), key, Some(t_alice), forged)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Read: everyone sees only their own rows
    let (s, rows) = call(app, "GET", &rest("notes"), key, Some(t_alice), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    let (_, rows) = call(app, "GET", &rest("notes"), key, Some(t_bob), Value::Null).await;
    assert_eq!(rows, json!([]));
    let (_, rows) = call(
        app,
        "GET",
        &rest("notes?body=eq.alice%20note&limit=5"),
        key,
        Some(t_alice),
        Value::Null,
    )
    .await;
    assert_eq!(rows[0]["id"], note["id"]);
    let (_, rows) = call(
        app,
        "GET",
        &rest("notes?body=eq.missing"),
        key,
        Some(t_alice),
        Value::Null,
    )
    .await;
    assert_eq!(rows, json!([]));

    // Ordering and paging; the column name is checked against the catalog, direction is asc/desc.
    for b in ["c", "a", "b"] {
        let (s, _) = call(
            app,
            "POST",
            &rest("notes"),
            key,
            Some(t_alice),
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
        async move { call(app, "GET", &path, key, Some(t_alice), Value::Null).await }
    };
    assert_eq!(bodies(&get("order=body.asc&body=eq.a").await.1), ["a"]);
    let asc = bodies(&get("order=body.asc").await.1);
    assert_eq!(asc, ["a", "alice note", "b", "c"].map(String::from));
    assert_eq!(
        bodies(&get("order=body.desc&limit=1&offset=1").await.1),
        ["b"]
    );
    assert_eq!(get("order=body.desc&limit=2&offset=100").await.1, json!([]));
    // Keyset: continue from the last seen value
    assert_eq!(
        bodies(&get("order=body.asc&body=gt.alice%20note&limit=1").await.1),
        ["b"]
    );
    assert_eq!(
        bodies(&get("order=body.desc&body=lt.b").await.1),
        ["alice note", "a"].map(String::from)
    );
    assert_eq!(
        bodies(&get("order=body&body=gte.b&body=lte.c").await.1),
        ["b", "c"].map(String::from)
    );
    assert_eq!(
        bodies(&get("order=body&body=neq.a&body=neq.c").await.1),
        ["alice note", "b"].map(String::from)
    );
    assert_eq!(get("body=is.null").await.1, json!([]));
    assert_eq!(get("body=not.is.null").await.1.as_array().unwrap().len(), 4);
    // a value that cannot be cast is 400 (it never enters the SQL text)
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
    // write endpoints reject limit / order / offset (they are not silently ignored)
    let (s, _) = call(
        app,
        "DELETE",
        &rest("notes?body=eq.a&limit=1"),
        key,
        Some(t_alice),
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
            Some(t_alice),
            Value::Null,
        )
        .await;
        assert_eq!((s, out.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    }

    // Update / delete: only one's own rows; another's is "not found" due to RLS (empty array).
    let id = note["id"].as_str().unwrap();
    let target = rest(&format!("notes?id=eq.{id}"));
    let (s, out) = call(
        app,
        "PATCH",
        &target,
        key,
        Some(t_alice),
        json!({"body": "new"}),
    )
    .await;
    assert_eq!(
        (s, out[0]["body"].as_str()),
        (StatusCode::OK, Some("new")),
        "{out}"
    );
    let steal = json!({"body": "stolen"});
    let (_, out) = call(app, "PATCH", &target, key, Some(t_bob), steal).await;
    assert_eq!(out, json!([]));
    let (_, out) = call(app, "DELETE", &target, key, Some(t_bob), Value::Null).await;
    assert_eq!(out, json!([]));
    // changing the owner to someone else fails WITH CHECK
    let give = json!({"owner": bob["user"]["id"]});
    let (s, _) = call(app, "PATCH", &target, key, Some(t_alice), give).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // a bulk operation without filters is rejected
    let all = rest("notes");
    let (s, _) = call(app, "PATCH", &all, key, Some(t_alice), json!({"body": "x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(app, "DELETE", &all, key, Some(t_alice), Value::Null).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        call(app, "PATCH", &target, key, None, json!({"body": "x"}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, out) = call(app, "DELETE", &target, key, Some(t_alice), Value::Null).await;
    assert_eq!((s, out.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
    let (_, rows) = call(app, "GET", &rest("notes"), key, Some(t_alice), Value::Null).await;
    assert_eq!(rows, json!([]));

    // Allow list: while empty the RLS rule suffices; once a table is listed, only listed ones open.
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
            call(app, "GET", &path, key, Some(t_alice), Value::Null)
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
    // the list cannot be changed from the user role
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

    // anon has no grant: 403. Tables without RLS, system and made-up tables: 404.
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
        "missing",
    ] {
        assert_eq!(
            call(app, "GET", &rest(t), key, None, Value::Null).await.0,
            StatusCode::NOT_FOUND,
            "{t}"
        );
    }

    // Invalid queries: 400, table names / column values never enter the SQL
    for q in ["notes?nope=eq.1", "notes?body=like.a", "notes?limit=x"] {
        assert_eq!(
            call(app, "GET", &rest(q), key, Some(t_alice), Value::Null)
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
        json!({"body": "x", "id": "not a uuid"}),
    ];
    for b in bad {
        assert_eq!(
            call(app, "POST", &rest("notes"), key, Some(t_alice), b.clone())
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{b}"
        );
    }
    // an invalid token does not fall back to anon
    assert_eq!(
        call(app, "GET", &rest("notes"), key, Some("x.y.z"), Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    sqlx::Connection::close(db).await.unwrap();
    st.cleanup().await;
}
