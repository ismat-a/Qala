//! Public forms end to end: definition (sk), challenge + submission (pk), spam box, event.

use std::time::Duration;

use axum::http::StatusCode;
use qala_auth::apikey::KeyKind;
use qala_db::envelope::seal_project_secret;
use qala_db::{MasterKey, MasterKeys, SecretPurpose};
use qala_webhooks::WebhookSecret;
use serde_json::{Value, json};

use crate::auth::{Stack, call};
use crate::support::admin_or_skip;

async fn task(st: &Stack, pk: &str, form: &str) -> (StatusCode, Value) {
    call(
        &st.app,
        "GET",
        &format!("/p/{}/v1/forms/{form}/challenge", st.projects[0].get()),
        pk,
        None,
        Value::Null,
    )
    .await
}

/// Fetches and solves the challenge: (token, number).
async fn solved(st: &Stack, pk: &str) -> (String, u64) {
    let (s, v) = task(st, pk, "contact").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["algorithm"], "SHA-256");
    let n = qala_forms::solve(
        v["salt"].as_str().unwrap(),
        v["challenge"].as_str().unwrap(),
        u32::try_from(v["maxnumber"].as_u64().unwrap()).unwrap(),
    )
    .unwrap();
    (v["token"].as_str().unwrap().to_owned(), n)
}

async fn send(st: &Stack, pk: &str, token: &str, number: u64, data: Value) -> (StatusCode, Value) {
    call(
        &st.app,
        "POST",
        &format!("/p/{}/v1/forms/contact", st.projects[0].get()),
        pk,
        None,
        json!({ "token": token, "number": number, "data": data }),
    )
    .await
}

#[tokio::test]
async fn public_forms_take_submissions_and_catch_spam() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let pk = st.key(p).await;
    let (_, sk) = st.key_of(p, KeyKind::Secret, None).await;
    let url = |s: &str| format!("/p/{}/v1/forms{s}", p.get());
    let spec = json!({
        "fields": [
            {"name": "name", "type": "text", "required": true},
            {"name": "email", "type": "email", "required": true},
            {"name": "message", "type": "long"}
        ],
        "honeypot": "website",
        "pow_max": 2000
    });

    // Notification: non-spam submissions land in the webhook queue.
    let master = MasterKeys::single(MasterKey::from_bytes(1, &[9; 32]));
    let secret = WebhookSecret::generate().unwrap();
    let sealed =
        seal_project_secret(&master, p, SecretPurpose::WebhookSecret, secret.as_bytes()).unwrap();
    st.meta
        .db
        .create_webhook(
            p,
            "https://example.com/hook",
            &["form.submitted".into()],
            &sealed,
        )
        .await
        .unwrap();

    // Definition only with the secret key.
    let (s, _) = call(&st.app, "PUT", &url("/contact"), &pk, None, spec.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &st.app,
        "PUT",
        &url("/contact"),
        &sk,
        None,
        json!({"fields": []}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let create = url("/contact?create_only=true");
    let (s, v) = call(&st.app, "PUT", &create, &sk, None, spec.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(
        &st.app,
        "PUT",
        &create,
        &sk,
        None,
        json!({"fields":[{"name":"other","type":"text"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, definitions) = call(&st.app, "GET", &url(""), &sk, None, Value::Null).await;
    assert_eq!(definitions[0]["fields"][0]["name"], "name");
    let (s, v) = call(&st.app, "PUT", &url("/contact"), &sk, None, spec.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(task(&st, &pk, "missing").await.0, StatusCode::NOT_FOUND);

    // A fast submission is accepted but lands in the spam box.
    let (t, n) = solved(&st, &pk).await;
    let good = json!({"name": "Alice", "email": "alice@example.com", "message": "Hello"});
    let (s, v) = send(
        &st,
        &pk,
        &t,
        n,
        json!({"name": "Fast", "email": "f@example.com"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    let mut tasks = Vec::new();
    for _ in 0..5 {
        tasks.push(solved(&st, &pk).await);
    }
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let [a, b, c, d, e] = &tasks[..] else {
        unreachable!()
    };

    let (s, v) = send(&st, &pk, &a.0, a.1, good.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // A challenge is single use.
    let (s, _) = send(
        &st,
        &pk,
        &a.0,
        a.1,
        json!({"name": "x", "email": "x@example.com"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // A wrong solution uses up the challenge.
    let (s, v) = send(&st, &pk, &b.0, b.1 + 1, good.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(
        send(&st, &pk, &b.0, b.1, good.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    // Honeypot and duplicate: accepted, spam box.
    let (s, _) = send(
        &st,
        &pk,
        &c.0,
        c.1,
        json!({"name": "Bot", "email": "b@example.com", "website": "http://x"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(
        send(&st, &pk, &d.0, d.1, good.clone()).await.0,
        StatusCode::CREATED
    );
    // Invalid data does not use up the challenge.
    let (s, v) = send(&st, &pk, &e.0, e.1, json!({"name": "Missing"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("email is required"), "{v}");
    let (s, _) = send(
        &st,
        &pk,
        &e.0,
        e.1,
        json!({"name": "Bob", "email": "bob@example.com", "message": "Second"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // Inbox and spam box only with the secret key.
    let (s, _) = call(
        &st.app,
        "GET",
        &url("/contact/submissions"),
        &pk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, inbox) = call(
        &st.app,
        "GET",
        &url("/contact/submissions"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    let names: Vec<_> = inbox
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["data"]["name"].clone())
        .collect();
    assert_eq!(names, [json!("Bob"), json!("Alice")]);
    assert_eq!(inbox[1]["data"], good);
    let (_, spam) = call(
        &st.app,
        "GET",
        &url("/contact/submissions?spam=true"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    let reasons: Vec<_> = spam
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["reasons"].clone())
        .collect();
    assert_eq!(
        reasons,
        [
            json!(["duplicate"]),
            json!(["honeypot"]),
            json!(["too_fast"])
        ]
    );
    // The honeypot field is not stored.
    assert_eq!(
        spam[1]["data"],
        json!({"name": "Bot", "email": "b@example.com"})
    );

    // Only non-spam submissions are notified.
    let ds = st
        .meta
        .db
        .list_webhook_deliveries(p, None, 10)
        .await
        .unwrap();
    assert_eq!(ds.len(), 2);
    assert!(ds.iter().all(|d| d.event == "form.submitted"));
    let mut db = st.db(p).await;

    // Moving from the spam box to the inbox, deleting.
    let sid = spam[2]["id"].as_str().unwrap();
    let (s, _) = call(
        &st.app,
        "PATCH",
        &url(&format!("/contact/submissions/{sid}")),
        &sk,
        None,
        json!({"spam": false}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, inbox) = call(
        &st.app,
        "GET",
        &url("/contact/submissions?limit=10"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(inbox.as_array().unwrap().len(), 3);
    let (_, page) = call(
        &st.app,
        "GET",
        &url(&format!(
            "/contact/submissions?limit=1&before={}",
            inbox[0]["id"].as_str().unwrap()
        )),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(page[0]["id"], inbox[1]["id"]);
    let (s, _) = call(
        &st.app,
        "DELETE",
        &url(&format!("/contact/submissions/{sid}")),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // A disabled form issues no challenge; a deleted form takes its submissions with it.
    let mut off = spec.clone();
    off["enabled"] = json!(false);
    assert_eq!(
        call(&st.app, "PUT", &url("/contact"), &sk, None, off)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(task(&st, &pk, "contact").await.0, StatusCode::NOT_FOUND);
    let (_, list) = call(&st.app, "GET", &url(""), &sk, None, Value::Null).await;
    assert_eq!(list[0]["enabled"], false);
    assert_eq!(
        call(&st.app, "DELETE", &url("/contact"), &sk, None, Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM qala.form_submissions")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}
