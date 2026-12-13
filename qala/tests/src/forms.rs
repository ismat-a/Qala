//! Herkese açık formlar uçtan uca: tanım (sk), görev + gönderim (pk), spam kutusu, olay.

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

/// Görevi alır ve çözer: (token, number).
async fn solved(st: &Stack, pk: &str) -> (String, u64) {
    let (s, v) = task(st, pk, "iletisim").await;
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
        &format!("/p/{}/v1/forms/iletisim", st.projects[0].get()),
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
            {"name": "ad", "type": "text", "required": true},
            {"name": "eposta", "type": "email", "required": true},
            {"name": "mesaj", "type": "long"}
        ],
        "honeypot": "website",
        "pow_max": 2000
    });

    // Bildirim: spam olmayan gönderimler web kancası kuyruğuna düşer.
    let master = MasterKeys::single(MasterKey::from_bytes(1, &[9; 32]));
    let secret = WebhookSecret::generate().unwrap();
    let sealed =
        seal_project_secret(&master, p, SecretPurpose::WebhookSecret, secret.as_bytes()).unwrap();
    st.meta
        .db
        .create_webhook(
            p,
            "https://ornek.com/kanca",
            &["form.submitted".into()],
            &sealed,
        )
        .await
        .unwrap();

    // Tanım yalnızca gizli anahtarla.
    let (s, _) = call(&st.app, "PUT", &url("/iletisim"), &pk, None, spec.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &st.app,
        "PUT",
        &url("/iletisim"),
        &sk,
        None,
        json!({"fields": []}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = call(&st.app, "PUT", &url("/iletisim"), &sk, None, spec.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(task(&st, &pk, "yok").await.0, StatusCode::NOT_FOUND);

    // Hızlı gönderim kabul edilir ama spam kutusuna düşer.
    let (t, n) = solved(&st, &pk).await;
    let good = json!({"ad": "Ayşe", "eposta": "ayse@ornek.com", "mesaj": "Merhaba"});
    let (s, v) = send(
        &st,
        &pk,
        &t,
        n,
        json!({"ad": "Hızlı", "eposta": "h@ornek.com"}),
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
    // Görev tek kullanımlık.
    let (s, _) = send(
        &st,
        &pk,
        &a.0,
        a.1,
        json!({"ad": "x", "eposta": "x@ornek.com"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Yanlış çözüm görevi harcar.
    let (s, v) = send(&st, &pk, &b.0, b.1 + 1, good.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(
        send(&st, &pk, &b.0, b.1, good.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    // Bal küpü ve tekrar: kabul, spam kutusu.
    let (s, _) = send(
        &st,
        &pk,
        &c.0,
        c.1,
        json!({"ad": "Bot", "eposta": "b@ornek.com", "website": "http://x"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(
        send(&st, &pk, &d.0, d.1, good.clone()).await.0,
        StatusCode::CREATED
    );
    // Hatalı veri görevi harcamaz.
    let (s, v) = send(&st, &pk, &e.0, e.1, json!({"ad": "Eksik"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("eposta gerekli"), "{v}");
    let (s, _) = send(
        &st,
        &pk,
        &e.0,
        e.1,
        json!({"ad": "Veli", "eposta": "veli@ornek.com", "mesaj": "İkinci"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // Gelen kutusu ve spam kutusu yalnızca gizli anahtarla.
    let (s, _) = call(
        &st.app,
        "GET",
        &url("/iletisim/submissions"),
        &pk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, inbox) = call(
        &st.app,
        "GET",
        &url("/iletisim/submissions"),
        &sk,
        None,
        Value::Null,
    )
    .await;
    let names: Vec<_> = inbox
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["data"]["ad"].clone())
        .collect();
    assert_eq!(names, [json!("Veli"), json!("Ayşe")]);
    assert_eq!(inbox[1]["data"], good);
    let (_, spam) = call(
        &st.app,
        "GET",
        &url("/iletisim/submissions?spam=true"),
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
    // Bal küpü alanı saklanmaz.
    assert_eq!(
        spam[1]["data"],
        json!({"ad": "Bot", "eposta": "b@ornek.com"})
    );

    // Yalnızca spam olmayanlar bildirilir.
    let ds = st
        .meta
        .db
        .list_webhook_deliveries(p, None, 10)
        .await
        .unwrap();
    assert_eq!(ds.len(), 2);
    assert!(ds.iter().all(|d| d.event == "form.submitted"));
    let mut db = st.db(p).await;

    // Spam kutusundan gelen kutusuna taşıma, silme.
    let sid = spam[2]["id"].as_str().unwrap();
    let (s, _) = call(
        &st.app,
        "PATCH",
        &url(&format!("/iletisim/submissions/{sid}")),
        &sk,
        None,
        json!({"spam": false}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, inbox) = call(
        &st.app,
        "GET",
        &url("/iletisim/submissions?limit=10"),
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
            "/iletisim/submissions?limit=1&before={}",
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
        &url(&format!("/iletisim/submissions/{sid}")),
        &sk,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Kapalı form görev vermez; silinen form gönderimleriyle gider.
    let mut off = spec.clone();
    off["enabled"] = json!(false);
    assert_eq!(
        call(&st.app, "PUT", &url("/iletisim"), &sk, None, off)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(task(&st, &pk, "iletisim").await.0, StatusCode::NOT_FOUND);
    let (_, list) = call(&st.app, "GET", &url(""), &sk, None, Value::Null).await;
    assert_eq!(list[0]["enabled"], false);
    assert_eq!(
        call(&st.app, "DELETE", &url("/iletisim"), &sk, None, Value::Null)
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
