//! Realtime end to end: the SSE stream, filtering with RLS, resuming from a cursor, and delete
//! events going only to `service`.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures_util::StreamExt;
use qala_auth::apikey::KeyKind;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

#[derive(Debug)]
struct Ev {
    id: i64,
    kind: String,
    data: Value,
}

/// Opens the stream; reads until `n` events arrive (at most 10 s). `then` runs once it is open.
async fn collect(
    app: &axum::Router,
    uri: &str,
    key: &str,
    bearer: Option<&str>,
    last: Option<&str>,
    n: usize,
    then: impl Future<Output = ()>,
) -> Vec<Ev> {
    let mut r = Request::builder().uri(uri).header("apikey", key);
    if let Some(t) = bearer {
        r = r.header("authorization", format!("Bearer {t}"));
    }
    if let Some(l) = last {
        r = r.header("last-event-id", l);
    }
    let res = app
        .clone()
        .oneshot(r.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    then.await;
    let mut body = res.into_body().into_data_stream();
    let mut text = String::new();
    let mut out = Vec::new();
    let read = async {
        while out.len() < n {
            let Some(chunk) = body.next().await else {
                break;
            };
            text.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
            while let Some(end) = text.find("\n\n") {
                let block: String = text.drain(..end + 2).collect();
                let (mut id, mut kind, mut data) = (None, None, None);
                for line in block.lines() {
                    if let Some(v) = line.strip_prefix("id: ") {
                        id = v.parse().ok();
                    } else if let Some(v) = line.strip_prefix("event: ") {
                        kind = Some(v.to_owned());
                    } else if let Some(v) = line.strip_prefix("data: ") {
                        data = serde_json::from_str(v).ok();
                    }
                }
                if let (Some(id), Some(kind), Some(data)) = (id, kind, data) {
                    out.push(Ev { id, kind, data });
                }
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
    out
}

#[tokio::test]
async fn realtime_streams_visible_changes_only() {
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
                 GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO p_{n}_user;
                 GRANT USAGE ON SEQUENCE notes_id_seq TO p_{n}_user;
                 CREATE TRIGGER notes_realtime AFTER INSERT OR UPDATE OR DELETE ON notes
                     FOR EACH ROW EXECUTE FUNCTION qala.capture_change();
                 CREATE TABLE nokey (a int, b int);
                 ALTER TABLE nokey ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE nokey FORCE ROW LEVEL SECURITY;"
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
            v["access_token"].as_str().unwrap().to_owned()
        }
    };
    let alice = signup("alice@example.com").await;
    let bob = signup("bob@example.com").await;
    let rest = format!("/p/{n}/v1/rest/notes");
    let add = |t: String, body: &'static str| {
        let (app, pk, rest) = (app.clone(), pk.clone(), rest.clone());
        async move {
            let (s, v) = call(&app, "POST", &rest, &pk, Some(&t), json!({"body": body})).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["id"].as_i64().unwrap()
        }
    };
    let a = add(alice.clone(), "a").await; // event 1
    let b = add(bob.clone(), "b").await; // event 2
    let (s, _) = call(
        app,
        "PATCH",
        &format!("{rest}?id=eq.{a}"),
        &pk,
        Some(&alice),
        json!({"body": "a2"}),
    )
    .await; // 3
    assert_eq!(s, StatusCode::OK);
    let c = add(alice.clone(), "c").await; // 4
    let (s, _) = call(
        app,
        "DELETE",
        &format!("{rest}?id=eq.{c}"),
        &pk,
        Some(&alice),
        json!({}),
    )
    .await; // 5
    assert_eq!(s, StatusCode::OK);

    let rt = format!("/p/{n}/v1/realtime/notes");
    // Alice: read from the start; Bob's row, the later deleted c and the delete event are not
    // visible. A row added while the stream is open arrives too.
    let alice2 = alice.clone();
    let evs = collect(
        app,
        &format!("{rt}?after=0"),
        &pk,
        Some(&alice),
        None,
        3,
        async {
            add(alice2, "live").await;
        },
    )
    .await;
    let seen: Vec<(String, Value)> = evs
        .iter()
        .map(|e| (e.kind.clone(), e.data["record"]["body"].clone()))
        .collect();
    assert_eq!(
        seen,
        [
            ("insert".into(), json!("a2")),
            ("update".into(), json!("a2")),
            ("insert".into(), json!("live")),
        ]
    );
    assert_eq!(evs[0].data["pk"], a.to_string());

    // Bob: everything after 1 via Last-Event-ID; only their own row.
    let evs = collect(
        app,
        &rt,
        &pk,
        Some(&bob),
        Some(&evs[0].id.to_string()),
        1,
        async {},
    )
    .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].data["pk"], b.to_string());

    // service (secret key): everything, including the delete event (which has no record).
    let evs = collect(app, &format!("{rt}?after=0"), &sk, None, None, 5, async {}).await;
    let kinds: Vec<&str> = evs.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["insert", "insert", "update", "delete", "insert"]);
    assert_eq!(evs[3].data, json!({"pk": c.to_string(), "record": null}));

    // anon: no privileges on the table, 403 like the Data API.
    let (s, _) = call(app, "GET", &format!("{rt}?after=0"), &pk, None, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Errors before the stream starts: a missing table is 404, a table without a primary key 400.
    let (s, _) = call(
        app,
        "GET",
        &format!("/p/{n}/v1/realtime/missing"),
        &sk,
        None,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        app,
        "GET",
        &format!("/p/{n}/v1/realtime/nokey"),
        &sk,
        None,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
