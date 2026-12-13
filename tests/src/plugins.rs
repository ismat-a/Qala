//! WASM plugins end to end: endpoints (input envelope, role, envelope response), hooks that
//! change a row with `before_insert` and reject with `before_update`, the fuel limit (504),
//! disabling and deleting. Modules are compiled from WAT; sandbox details are in the
//! `qala-plugins` unit tests.

use axum::http::StatusCode;
use qala_db::plugins::NewPlugin;
use qala_plugins::Manifest;
use qala_types::ProjectId;
use serde_json::{Value, json};

use crate::auth::{Stack, call};
use crate::support::admin_or_skip;

const PW: &str = "plugin-test-long-password-42";

/// `qala_alloc` + `qala_handle` skeleton; the `handle` body leaves the i64 result on the stack.
fn module(data: &str, handle: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
            (memory (export "memory") 1)
            {data}
            (global $next (mut i32) (i32.const 4096))
            (func (export "qala_alloc") (param $n i32) (result i32)
              (local $p i32)
              global.get $next local.set $p
              global.get $next local.get $n i32.add global.set $next
              local.get $p)
            (func (export "qala_handle") (param $p i32) (param $n i32) (result i64)
              {handle}))"#
    ))
    .unwrap()
}

/// Returns the input unchanged.
fn echo() -> Vec<u8> {
    module(
        "",
        "local.get $p i64.extend_i32_u i64.const 32 i64.shl local.get $n i64.extend_i32_u i64.or",
    )
}

/// Always returns the same JSON.
fn constant(json: &str) -> Vec<u8> {
    let escaped: String = json.bytes().map(|b| format!("\\{b:02x}")).collect();
    module(
        &format!(r#"(data (i32.const 0) "{escaped}")"#),
        &format!("i64.const {}", json.len()),
    )
}

async fn install(st: &Stack, p: ProjectId, manifest: &str, wasm: &[u8]) {
    let m = Manifest::parse(manifest).unwrap();
    qala_plugins::Runtime::new()
        .unwrap()
        .validate(wasm, &m.limits())
        .unwrap();
    st.meta
        .db
        .put_plugin(
            p,
            &NewPlugin {
                name: &m.name,
                kind: m.kind.as_str(),
                events: &m.events,
                version: &m.version,
                manifest: &serde_json::to_value(&m).unwrap(),
                wasm,
                sha256: &qala_plugins::digest(wasm),
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn plugins_end_to_end() {
    let admin = admin_or_skip!();
    let st = Stack::new(admin, 1).await;
    let p = st.projects[0];
    let n = p.get();
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, qala_auth::apikey::KeyKind::Secret, None).await;

    let (s, v) = call(
        &st.app,
        "POST",
        &format!("/p/{n}/v1/auth/signup"),
        &pk,
        None,
        json!({"email": "plugin@example.com", "password": PW}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["access_token"].as_str().unwrap().to_owned();
    let user = v["user"]["id"].as_str().unwrap().to_owned();

    // Endpoint: the input envelope and the caller's role reach the plugin.
    install(
        &st,
        p,
        "name = 'echo'\nversion = '1'\nkind = 'endpoint'",
        &echo(),
    )
    .await;
    let url = format!("/p/{n}/v1/fn/echo");
    let (s, v) = call(&st.app, "POST", &url, &pk, Some(&token), json!({"x": 1})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["kind"], "endpoint");
    assert_eq!(v["name"], "echo");
    assert_eq!(v["body"], json!({"x": 1}));
    assert_eq!(v["auth"], json!({"role": "user", "user": user}));
    let (_, v) = call(&st.app, "POST", &url, &pk, None, json!(null)).await;
    assert_eq!(v["auth"], json!({"role": "anon", "user": null}));
    assert_eq!(v["body"], Value::Null);
    let (_, v) = call(&st.app, "POST", &url, &sk, None, json!([1])).await;
    assert_eq!(v["auth"]["role"], "service");

    // Envelope response: the status code comes from the plugin.
    install(
        &st,
        p,
        "name = 'created'\nversion = '1'\nkind = 'endpoint'",
        &constant(r#"{"status":201,"body":{"ok":true}}"#),
    )
    .await;
    let (s, v) = call(
        &st.app,
        "POST",
        &format!("/p/{n}/v1/fn/created"),
        &pk,
        None,
        json!({}),
    )
    .await;
    assert_eq!((s, v), (StatusCode::CREATED, json!({"ok": true})));

    // Fuel limit: an infinite loop stops with 504.
    install(
        &st,
        p,
        "name = 'spin'\nversion = '1'\nkind = 'endpoint'\n[permissions]\nmax_fuel = 100000",
        &module("", "(loop $l br $l) i64.const 0"),
    )
    .await;
    let (s, _) = call(
        &st.app,
        "POST",
        &format!("/p/{n}/v1/fn/spin"),
        &pk,
        None,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT);

    // Missing, disabled and deleted plugins: 404.
    let (s, _) = call(
        &st.app,
        "POST",
        &format!("/p/{n}/v1/fn/missing"),
        &pk,
        None,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        st.meta
            .db
            .set_plugin_enabled(p, "echo", false)
            .await
            .unwrap()
    );
    let (s, _) = call(&st.app, "POST", &url, &pk, None, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        st.meta
            .db
            .set_plugin_enabled(p, "echo", true)
            .await
            .unwrap()
    );
    let (s, _) = call(&st.app, "POST", &url, &pk, None, json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(st.meta.db.delete_plugin(p, "echo").await.unwrap());
    let (s, _) = call(&st.app, "POST", &url, &pk, None, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Hooks: before the Data API write.
    st.prov
        .run_user_sql(
            p,
            &format!(
                "CREATE TABLE notes (id int PRIMARY KEY, title text NOT NULL);
                 ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE notes FORCE ROW LEVEL SECURITY;
                 CREATE POLICY all_rows ON notes FOR ALL TO p_{n}_user USING (true) WITH CHECK (true);
                 GRANT SELECT, INSERT, UPDATE ON notes TO p_{n}_user, p_{n}_service;"
            ),
        )
        .await
        .unwrap();
    install(
        &st,
        p,
        "name = 'stamp'\nversion = '1'\nkind = 'hook'\nevents = ['before_insert:notes']",
        &constant(r#"{"row":{"id":7,"title":"stamped"}}"#),
    )
    .await;
    install(
        &st,
        p,
        "name = 'guard'\nversion = '1'\nkind = 'hook'\nevents = ['before_update:notes']",
        &constant(r#"{"reject":"updates are disabled"}"#),
    )
    .await;
    let rest = format!("/p/{n}/v1/rest/notes");
    let (s, v) = call(
        &st.app,
        "POST",
        &rest,
        &pk,
        Some(&token),
        json!({"id": 1, "title": "raw"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, v) = call(&st.app, "GET", &rest, &sk, None, json!(null)).await;
    assert_eq!(v, json!([{"id": 7, "title": "stamped"}]));
    let (s, v) = call(
        &st.app,
        "PATCH",
        &format!("{rest}?id=eq.7"),
        &pk,
        Some(&token),
        json!({"title": "new"}),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["message"], "updates are disabled");
    // A disabled hook does not run.
    assert!(
        st.meta
            .db
            .set_plugin_enabled(p, "guard", false)
            .await
            .unwrap()
    );
    let (s, v) = call(
        &st.app,
        "PATCH",
        &format!("{rest}?id=eq.7"),
        &pk,
        Some(&token),
        json!({"title": "new"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let names: Vec<String> = st
        .meta
        .db
        .list_plugins(p)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(names, ["created", "guard", "spin", "stamp"]);
    st.cleanup().await;
}
