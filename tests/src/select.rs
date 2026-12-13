//! Data API `select=`: chosen columns, related tables through foreign keys (both directions,
//! nested, self-referencing) under each table's RLS, and aggregates behind the table comment.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

#[tokio::test]
async fn select_embeds_and_aggregates() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let key = st.key(p).await;
    let key = key.as_str();
    let app = &st.app;
    let n = p.get();

    let mut sql = String::from(
        "CREATE TABLE authors (id int PRIMARY KEY, name text NOT NULL);
         CREATE TABLE posts (
             id int PRIMARY KEY,
             author_id int NOT NULL REFERENCES authors,
             reviewer_id int REFERENCES authors,
             title text NOT NULL,
             status text NOT NULL,
             amount int NOT NULL
         );
         CREATE TABLE comments (id int PRIMARY KEY, post_id int NOT NULL REFERENCES posts, body text);
         CREATE TABLE categories (id int PRIMARY KEY, parent_id int REFERENCES categories, name text);
         CREATE TABLE open_table (id int);
         INSERT INTO authors VALUES (1, 'Ann'), (2, 'Bo');
         INSERT INTO posts VALUES
             (1, 1, 2, 'first', 'draft', 10),
             (2, 1, NULL, 'second', 'live', 20),
             (3, 2, 1, 'third', 'live', 5),
             (4, 2, NULL, 'secret', 'hidden', 1000);
         INSERT INTO comments VALUES (1, 1, 'nice'), (2, 1, 'ok'), (3, 4, 'hidden post comment');
         INSERT INTO categories VALUES (1, NULL, 'root'), (2, 1, 'child');
         GRANT SELECT ON open_table TO p_{n}_user;",
    );
    // More columns than one json_build_object call takes.
    let cols: Vec<String> = (0..60).map(|i| format!("c{i} int DEFAULT {i}")).collect();
    sql.push_str(&format!(
        "CREATE TABLE wide (id int PRIMARY KEY, {});
         INSERT INTO wide (id) VALUES (1);
         CREATE POLICY r ON wide FOR SELECT TO p_{{n}}_user USING (true);",
        cols.join(", ")
    ));
    for t in ["authors", "posts", "comments", "categories", "wide"] {
        sql.push_str(&format!(
            "ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
             ALTER TABLE {t} FORCE ROW LEVEL SECURITY;
             GRANT SELECT ON {t} TO p_{{n}}_user;"
        ));
    }
    sql.push_str(
        "CREATE POLICY r ON authors FOR SELECT TO p_{n}_user USING (true);
         CREATE POLICY r ON posts FOR SELECT TO p_{n}_user USING (status <> 'hidden');
         CREATE POLICY r ON comments FOR SELECT TO p_{n}_user USING (true);
         CREATE POLICY r ON categories FOR SELECT TO p_{n}_user USING (true);",
    );
    st.prov
        .run_user_sql(p, &sql.replace("{n}", &n.to_string()))
        .await
        .unwrap();

    let (_, user) = call(
        app,
        "POST",
        &format!("/p/{n}/v1/auth/signup"),
        key,
        None,
        json!({"email": "reader@example.com", "password": PW}),
    )
    .await;
    let token = user["access_token"].as_str().unwrap();
    let get = |path: String| async move {
        call(
            app,
            "GET",
            &format!("/p/{n}/v1/rest/{path}"),
            key,
            Some(token),
            Value::Null,
        )
        .await
    };
    let ok = |path: &'static str| async move {
        let (s, v) = get(path.to_owned()).await;
        assert_eq!(s, StatusCode::OK, "{path}: {v}");
        v
    };
    let bad = |path: &'static str| async move {
        let (s, v) = get(path.to_owned()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{path}: {v}");
        v
    };

    // Columns and aliases; many-to-one embeds an object (null when the key is null).
    assert_eq!(
        ok(
            "posts?select=id,t:title,author:authors!posts_author_id_fkey(name),\
            reviewer:authors!posts_reviewer_id_fkey(name)&order=id"
        )
        .await,
        json!([
            {"id": 1, "t": "first", "author": {"name": "Ann"}, "reviewer": {"name": "Bo"}},
            {"id": 2, "t": "second", "author": {"name": "Ann"}, "reviewer": null},
            {"id": 3, "t": "third", "author": {"name": "Bo"}, "reviewer": {"name": "Ann"}},
        ])
    );
    // Two foreign keys to the same table: the constraint has to be named.
    let e = bad("posts?select=id,authors(name)").await;
    assert!(e.to_string().contains("more than one foreign key"), "{e}");

    // One-to-many embeds an array; the embedded table's RLS hides the hidden post.
    let rows = ok("authors?select=name,posts!posts_author_id_fkey(title)&order=id").await;
    let mut bo = rows[1]["posts"].as_array().unwrap().clone();
    bo.sort_by_key(|v| v["title"].to_string());
    assert_eq!(rows[0]["name"], "Ann");
    assert_eq!(rows[0]["posts"].as_array().unwrap().len(), 2);
    assert_eq!(bo, vec![json!({"title": "third"})]);

    // Nested both ways, and `*`.
    let rows = ok(
        "comments?select=body,post:posts(title,author:authors!posts_author_id_fkey(*))\
                   &order=id",
    )
    .await;
    assert_eq!(
        rows,
        json!([
            {"body": "nice", "post": {"title": "first", "author": {"id": 1, "name": "Ann"}}},
            {"body": "ok", "post": {"title": "first", "author": {"id": 1, "name": "Ann"}}},
            {"body": "hidden post comment", "post": null},
        ])
    );
    let rows = ok("posts?select=title,comments(body)&id=eq.1").await;
    assert_eq!(rows[0]["comments"].as_array().unwrap().len(), 2);
    let rows = ok("posts?select=*&id=eq.3").await;
    assert_eq!(rows[0]["amount"], 5);

    let rows = ok("wide?select=*").await;
    assert_eq!(rows[0].as_object().unwrap().len(), 61);
    assert_eq!(rows[0]["c59"], 59);

    // A self-reference embeds the row it points at.
    assert_eq!(
        ok("categories?select=name,parent:categories(name)&order=id").await,
        json!([{"name": "root", "parent": null}, {"name": "child", "parent": {"name": "root"}}])
    );

    // Errors: unknown column or relation, no foreign key, a table outside the API.
    bad("posts?select=nope").await;
    bad("posts?select=id,nope(id)").await;
    bad("authors?select=id,categories(id)").await;
    let e = bad("posts?select=id,open_table(id)").await;
    assert!(e.to_string().contains("unknown relation"), "{e}");
    bad("posts?select=id,comments(nope)").await;

    // Aggregates are off until the table's comment turns them on.
    let e = bad("posts?select=status,count()").await;
    assert!(e.to_string().contains("qala:aggregates"), "{e}");
    st.prov
        .run_user_sql(p, "COMMENT ON TABLE posts IS 'qala:aggregates'")
        .await
        .unwrap();
    // Plain columns become the groups; RLS applies before grouping (no hidden row counted).
    assert_eq!(
        ok("posts?select=status,n:count(),total:amount.sum(),amount.max()&order=status").await,
        json!([
            {"status": "draft", "n": 1, "total": 10, "max": 10},
            {"status": "live", "n": 2, "total": 25, "max": 20},
        ])
    );
    assert_eq!(
        ok("posts?select=count()&status=eq.live").await,
        json!([{"count": 2}])
    );
    // Order only by a group; a sum of text is a bad request, not a server error.
    bad("posts?select=status,count()&order=amount").await;
    bad("posts?select=title.sum()").await;
    // Aggregates still need the comment on the table they read.
    bad("authors?select=count()").await;
}
