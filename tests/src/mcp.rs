//! MCP server end to end: handshake, tools, resources; RLS and key rules match the Data API.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use qala_auth::apikey::KeyKind;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

fn rpc(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

#[tokio::test]
async fn mcp_tools_and_resources_follow_rls() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let n = p.get();
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let app = &st.app;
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
                 GRANT USAGE ON SEQUENCE notes_id_seq TO p_{n}_user;
                 CREATE TABLE secret_stuff (id int);
                 ALTER TABLE secret_stuff ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE secret_stuff FORCE ROW LEVEL SECURITY;"
            ),
        )
        .await
        .unwrap();
    let (_, alice) = call(
        app,
        "POST",
        &format!("/p/{n}/v1/auth/signup"),
        &pk,
        None,
        json!({"email": "alice@example.com", "password": PW}),
    )
    .await;
    let t = alice["access_token"].as_str().unwrap();
    let rest = format!("/p/{n}/v1/rest/notes");
    for body in ["alice note", "second"] {
        call(app, "POST", &rest, &pk, Some(t), json!({"body": body})).await;
    }
    call(app, "POST", &rest, &sk, None, json!({"body": "system"})).await;
    let mcp = format!("/p/{n}/mcp");

    // Handshake and notification
    let (s, v) = call(app, "POST", &mcp, &pk, None, rpc("initialize", json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["result"]["protocolVersion"], "2025-11-25");
    let (s, _) = call(
        app,
        "POST",
        &mcp,
        &pk,
        None,
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (_, v) = call(app, "POST", &mcp, &pk, None, rpc("tools/list", json!({}))).await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["list_tables", "select_rows"]);

    // anon: no table with privileges; user: notes is visible, the unprivileged table is not
    let list = |key: &str, bearer: Option<&str>| {
        let (app, key, mcp) = (app.clone(), key.to_owned(), mcp.clone());
        let bearer = bearer.map(str::to_owned);
        async move {
            let (_, v) = call(
                &app,
                "POST",
                &mcp,
                &key,
                bearer.as_deref(),
                rpc(
                    "tools/call",
                    json!({"name": "list_tables", "arguments": {}}),
                ),
            )
            .await;
            assert_eq!(v["result"]["isError"], false, "{v}");
            serde_json::from_str::<Value>(v["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap()
        }
    };
    assert_eq!(list(&pk, None).await, json!([]));
    let tables = list(&pk, Some(t)).await;
    assert_eq!(tables.as_array().unwrap().len(), 1);
    assert_eq!(tables[0]["name"], "notes");
    assert_eq!(tables[0]["privileges"], json!(["select", "insert"]));
    assert_eq!(tables[0]["columns"][2]["type"], "text");
    assert_eq!(list(&sk, None).await.as_array().unwrap().len(), 2);

    // select_rows: RLS applies, sk sees everything; a bad argument returns isError
    let select = |key: &str, bearer: Option<&str>, args: Value| {
        let (app, key, mcp) = (app.clone(), key.to_owned(), mcp.clone());
        let bearer = bearer.map(str::to_owned);
        async move {
            let (_, v) = call(
                &app,
                "POST",
                &mcp,
                &key,
                bearer.as_deref(),
                rpc(
                    "tools/call",
                    json!({"name": "select_rows", "arguments": args}),
                ),
            )
            .await;
            v["result"].clone()
        }
    };
    let r = select(
        &pk,
        Some(t),
        json!({"table": "notes", "order": "id.desc", "limit": 1}),
    )
    .await;
    let rows: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["body"], "second");
    let r = select(
        &sk,
        None,
        json!({"table": "notes", "filters": {"owner": "is.null"}}),
    )
    .await;
    let rows: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rows[0]["body"], "system");
    assert_eq!(
        select(&pk, Some(t), json!({"table": "notes", "limit": 500})).await["isError"],
        true
    );
    assert_eq!(
        select(&pk, Some(t), json!({"table": "missing"})).await["isError"],
        true
    );
    assert_eq!(
        select(&pk, None, json!({"table": "notes"})).await["isError"],
        true
    );

    // Resources
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &pk,
        Some(t),
        rpc("resources/list", json!({})),
    )
    .await;
    assert_eq!(v["result"]["resources"][0]["uri"], "qala://schema/notes");
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &pk,
        Some(t),
        rpc("resources/read", json!({"uri": "qala://schema/notes"})),
    )
    .await;
    assert!(
        v["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"body\"")
    );
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &pk,
        Some(t),
        rpc(
            "resources/read",
            json!({"uri": "qala://schema/secret_stuff"}),
        ),
    )
    .await;
    assert_eq!(v["error"]["code"], -32002);

    // Protocol errors
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &pk,
        None,
        rpc("missing/method", json!({})),
    )
    .await;
    assert_eq!(v["error"]["code"], -32601);
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &pk,
        None,
        json!([rpc("ping", json!({}))]),
    )
    .await;
    assert_eq!(v["error"]["code"], -32600);
    // No key: 401; from a browser (Origin): 403; unsupported version: 400
    let (s, _) = call(
        app,
        "POST",
        &mcp,
        "qala_pk_v1_1_x_y",
        None,
        rpc("ping", json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    for (h, v, want) in [
        ("origin", "https://evil.example", StatusCode::FORBIDDEN),
        (
            "mcp-protocol-version",
            "2020-01-01",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let req = Request::post(&mcp)
            .header("apikey", &pk)
            .header("content-type", "application/json")
            .header(h, v)
            .body(Body::from(rpc("ping", json!({})).to_string()))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), want);
    }
    st.cleanup().await;
}

fn tool(name: &str, args: Value) -> Value {
    rpc("tools/call", json!({"name": name, "arguments": args}))
}

fn text(v: &Value) -> (Value, bool) {
    let r = &v["result"];
    let t = r["content"][0]["text"].as_str().unwrap_or_default();
    (
        serde_json::from_str(t).unwrap_or(Value::String(t.into())),
        r["isError"] == true,
    )
}

#[tokio::test]
async fn mcp_writes_need_opt_in_preview_and_single_use_confirmation() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let n = p.get();
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let app = &st.app;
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
                 GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO p_{n}_user, p_{n}_service;
                 GRANT USAGE ON SEQUENCE notes_id_seq TO p_{n}_user, p_{n}_service;"
            ),
        )
        .await
        .unwrap();
    let mcp = format!("/p/{n}/mcp");

    // While disabled, write tools are not listed and cannot be called.
    let (_, v) = call(app, "POST", &mcp, &sk, None, rpc("tools/list", json!({}))).await;
    assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 2);
    let ins = json!({"table": "notes", "rows": [{"body": "a"}, {"body": "b"}]});
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("insert_rows", ins.clone()),
    )
    .await;
    assert_eq!(v["error"]["code"], -32602);

    assert!(st.meta.db.set_project_mcp_writes(p, true).await.unwrap());
    let (_, v) = call(app, "POST", &mcp, &sk, None, rpc("tools/list", json!({}))).await;
    assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 5);

    // An anonymous caller cannot write.
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &pk,
        None,
        tool("insert_rows", ins.clone()),
    )
    .await;
    assert!(text(&v).1);

    // A preview writes nothing.
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("insert_rows", ins.clone()),
    )
    .await;
    let (out, err) = text(&v);
    assert!(!err, "{out}");
    assert_eq!(out["status"], "preview");
    assert_eq!(out["would_affect"], 2);
    let token = out["confirm"].as_str().unwrap().to_owned();
    let mut db = st.db(p).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM notes")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(rows, 0);

    // A confirmation with other arguments fails (and the ID is used up).
    let mut other = ins.clone();
    other["rows"] = json!([{"body": "changed"}]);
    other["confirm"] = json!(token);
    let (_, v) = call(app, "POST", &mcp, &sk, None, tool("insert_rows", other)).await;
    assert!(text(&v).1);
    let mut ok = ins.clone();
    ok["confirm"] = json!(token);
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("insert_rows", ok.clone()),
    )
    .await;
    let (out, err) = text(&v);
    assert!(
        err && out.as_str().unwrap().starts_with("the confirmation ID"),
        "{out}"
    );

    // A new preview + the right confirmation applies; the same confirmation does not work twice.
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("insert_rows", ins.clone()),
    )
    .await;
    let token = text(&v).0["confirm"].as_str().unwrap().to_owned();
    ok["confirm"] = json!(token);
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("insert_rows", ok.clone()),
    )
    .await;
    let (out, err) = text(&v);
    assert!(!err, "{out}");
    assert_eq!(out["status"], "applied");
    assert_eq!(out["affected"], 2);
    let (_, v) = call(app, "POST", &mcp, &sk, None, tool("insert_rows", ok)).await;
    assert!(text(&v).1);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM notes")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(rows, 2);

    // A delete without filters is rejected; a filtered delete goes via preview + confirmation.
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("delete_rows", json!({"table": "notes", "filters": {}})),
    )
    .await;
    assert!(text(&v).1);
    let del = json!({"table": "notes", "filters": {"body": "eq.a"}});
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("delete_rows", del.clone()),
    )
    .await;
    let (out, _) = text(&v);
    assert_eq!(out["would_affect"], 1);
    let mut d = del.clone();
    d["confirm"] = out["confirm"].clone();
    let (_, v) = call(app, "POST", &mcp, &sk, None, tool("delete_rows", d)).await;
    assert_eq!(text(&v).0["affected"], 1);

    // A user only changes the rows RLS shows them.
    let (_, alice) = call(
        app,
        "POST",
        &format!("/p/{n}/v1/auth/signup"),
        &pk,
        None,
        json!({"email": "alice@example.com", "password": PW}),
    )
    .await;
    let t = alice["access_token"].as_str().unwrap();
    let upd = json!({"table": "notes", "filters": {"body": "eq.b"}, "set": {"body": "x"}});
    let (_, v) = call(app, "POST", &mcp, &pk, Some(t), tool("update_rows", upd)).await;
    assert_eq!(
        text(&v).0["would_affect"],
        0,
        "another user's row is not visible"
    );
    // A user's confirmation does not mix with the service's: the digest is bound to the caller.
    let upd = json!({"table": "notes", "filters": {"body": "eq.b"}, "set": {"body": "y"}});
    let (_, v) = call(
        app,
        "POST",
        &mcp,
        &sk,
        None,
        tool("update_rows", upd.clone()),
    )
    .await;
    let mut u = upd.clone();
    u["confirm"] = text(&v).0["confirm"].clone();
    let (_, v) = call(app, "POST", &mcp, &pk, Some(t), tool("update_rows", u)).await;
    assert!(text(&v).1);

    // Applied writes are in the audit log, previews are not.
    let audit: Vec<(String, String, i32)> =
        sqlx::query_as("SELECT tool, target, rows FROM qala.mcp_audit ORDER BY id")
            .fetch_all(&mut db)
            .await
            .unwrap();
    assert_eq!(
        audit,
        [
            ("insert_rows".into(), "notes".into(), 2),
            ("delete_rows".into(), "notes".into(), 1)
        ]
    );
    drop(db);
    st.cleanup().await;
}
