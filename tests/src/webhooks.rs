//! Giden webhook'lar uçtan uca: olay kuyruğa yazılır, işçi imzalı gönderir, başarısızlıkta
//! geri çekilir, tekrar oynatma aynı kimliği korur, devre kesici uç noktayı askıya alır.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use qala_db::envelope::seal_project_secret;
use qala_db::{MasterKey, MasterKeys, SecretPurpose};
use qala_webhooks::{Client, Dispatcher, SendError, UrlError, WebhookSecret, sign};
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

type Received = Arc<Mutex<Vec<(HeaderMap, String)>>>;

/// Yerel alıcı: gelenleri kaydeder, `status` ile yanıt verir.
async fn receiver() -> (String, Arc<AtomicU16>, Received) {
    let status = Arc::new(AtomicU16::new(204));
    let got: Received = Arc::default();
    let app = Router::new().route(
        "/hook",
        post({
            let (status, got) = (status.clone(), got.clone());
            move |headers: HeaderMap, body: String| async move {
                got.lock().unwrap().push((headers, body));
                StatusCode::from_u16(status.load(Ordering::SeqCst)).unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, status, got)
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name).unwrap().to_str().unwrap()
}

#[tokio::test]
async fn webhooks_are_signed_retried_and_replayed() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let meta = &st.meta.db;
    // Stack ile aynı ana anahtar.
    let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[9; 32])));
    let (url, status, got) = receiver().await;

    let secret = WebhookSecret::generate().unwrap();
    let sealed =
        seal_project_secret(&master, p, SecretPurpose::WebhookSecret, secret.as_bytes()).unwrap();
    let hook = meta
        .create_webhook(p, &url, &["user.created".into()], &sealed)
        .await
        .unwrap();
    // Yalnızca storage olaylarına abone: kayıt olayı ona gitmez.
    let other = meta
        .create_webhook(p, &url, &["storage.object.created".into()], &sealed)
        .await
        .unwrap();

    let key = st.key(p).await;
    let (s, _) = call(
        &st.app,
        "POST",
        &format!("/p/{}/v1/auth/signup", p.get()),
        &key,
        None,
        json!({ "email": "kanca@ornek.com", "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "kayıt");

    let disp = Dispatcher::new(meta.clone(), master.clone(), Client::new(true));
    assert_eq!(disp.run_once().await.unwrap(), 1);
    assert_eq!(disp.run_once().await.unwrap(), 0, "kuyruk boş");

    let (h, body) = got.lock().unwrap()[0].clone();
    let id = header(&h, "webhook-id").to_owned();
    let ts: i64 = header(&h, "webhook-timestamp").parse().unwrap();
    assert!(id.starts_with("msg_"));
    assert_eq!(
        header(&h, "webhook-signature"),
        sign(&secret, &id, ts, &body)
    );
    assert_eq!(header(&h, "content-type"), "application/json");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["type"], "user.created");
    assert_eq!(v["data"]["email"], "kanca@ornek.com");
    assert!(v["timestamp"].as_str().unwrap().ends_with('Z'));

    let ds = meta.list_webhook_deliveries(p, None, 10).await.unwrap();
    assert_eq!(ds.len(), 1);
    assert_eq!((ds[0].status.as_str(), ds[0].attempts), ("delivered", 1));
    assert_eq!(ds[0].webhook_id, hook);
    assert!(
        meta.list_webhook_deliveries(p, Some(other), 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Alıcı hata dönerse teslim beklemede kalır, sonraki deneme ileri atılır.
    status.store(500, Ordering::SeqCst);
    assert!(meta.replay_webhook_delivery(p, &id).await.unwrap());
    assert_eq!(disp.run_once().await.unwrap(), 1);
    let d = &meta.list_webhook_deliveries(p, None, 10).await.unwrap()[0];
    assert_eq!(
        (d.status.as_str(), d.attempts, d.last_status),
        ("pending", 1, Some(500))
    );
    assert!(d.next_attempt_at > d.created_at);
    assert_eq!(
        disp.run_once().await.unwrap(),
        0,
        "geri çekilme süresi dolmadı"
    );
    let w = meta.list_webhooks(p).await.unwrap();
    assert_eq!(w.iter().find(|w| w.id == hook).unwrap().failures, 1);

    // Tekrar oynatma: aynı kimlik ve gövde, başarıda hata sayacı sıfırlanır.
    status.store(200, Ordering::SeqCst);
    assert!(meta.replay_webhook_delivery(p, &id).await.unwrap());
    assert_eq!(disp.run_once().await.unwrap(), 1);
    let (h2, body2) = got.lock().unwrap().last().unwrap().clone();
    assert_eq!(header(&h2, "webhook-id"), id);
    assert_eq!(body2, body);
    let d = &meta.list_webhook_deliveries(p, None, 10).await.unwrap()[0];
    assert_eq!(d.status, "delivered");
    let w = meta.list_webhooks(p).await.unwrap();
    assert_eq!(w.iter().find(|w| w.id == hook).unwrap().failures, 0);

    // Başka projenin kimliğiyle tekrar oynatılamaz.
    let stranger = qala_types::ProjectId::new(p.get() + 1_000_000).unwrap();
    assert!(!meta.replay_webhook_delivery(stranger, &id).await.unwrap());

    // Devre kesici: eşikte uç nokta askıya alınır, yeni olaylar ona yazılmaz.
    sqlx::query("UPDATE webhooks SET failures = 19 WHERE id = $1")
        .bind(hook)
        .execute(&mut st.meta.conn().await)
        .await
        .unwrap();
    status.store(503, Ordering::SeqCst);
    let test = json!({ "webhook_id": hook });
    assert_eq!(
        meta.enqueue_webhook_event(p, "webhook.test", &test, Some(hook))
            .await
            .unwrap(),
        1
    );
    assert_eq!(disp.run_once().await.unwrap(), 1);
    let w = meta.list_webhooks(p).await.unwrap();
    assert!(
        w.iter()
            .find(|w| w.id == hook)
            .unwrap()
            .disabled_at
            .is_some()
    );
    assert_eq!(
        meta.enqueue_webhook_event(p, "webhook.test", &test, Some(hook))
            .await
            .unwrap(),
        0
    );
    assert!(meta.enable_webhook(p, hook).await.unwrap());
    assert!(meta.delete_webhook(p, other).await.unwrap());
    assert!(!meta.delete_webhook(p, other).await.unwrap());

    st.cleanup().await;
}

#[tokio::test]
async fn client_refuses_local_targets_in_production_mode() {
    let c = Client::new(false);
    let err = |r: Result<u16, SendError>| match r {
        Err(SendError::Url(e)) => e,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        err(c.post("http://127.0.0.1:9/", &[], "{}".into()).await),
        UrlError::NotHttps
    );
    assert_eq!(
        err(c.post("https://127.0.0.1:9/", &[], "{}".into()).await),
        UrlError::NotGlobal
    );
    assert_eq!(
        err(c
            .post("https://[::ffff:169.254.169.254]/", &[], "{}".into())
            .await),
        UrlError::NotGlobal
    );
}

/// Olay işle aynı transaction'da yazılır: geri alınan işin olayı yoktur; taşıma yarıda kalıp
/// tekrarlanırsa aynı teslim ikinci kez açılmaz; sahip hazır olay adlarını taklit edemez.
#[tokio::test]
async fn events_are_written_with_the_work_and_relayed_once() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let meta = &st.meta.db;
    let master = MasterKeys::single(MasterKey::from_bytes(1, &[9; 32]));
    let secret = WebhookSecret::generate().unwrap();
    let sealed =
        seal_project_secret(&master, p, SecretPurpose::WebhookSecret, secret.as_bytes()).unwrap();
    let mut db = st.db(p).await;
    let pending = "SELECT count(*) FROM qala.events";

    // Web kancası yokken de olaylar birikmez: taşıyıcı onları onaylayıp siler.
    let (s, _) = call(
        &st.app,
        "POST",
        &format!("/p/{}/v1/auth/signup", p.get()),
        &st.key(p).await,
        None,
        json!({"email": "once@ornek.com", "password": PW}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(st.auth.relay_events(p).await.unwrap(), 0);
    let n: i64 = sqlx::query_scalar(pending)
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(n, 0, "kayıt hemen taşındı");
    assert!(meta.projects_with_webhooks().await.unwrap().is_empty());

    let hook = meta
        .create_webhook(p, "https://ornek.com/hook", &["*".into()], &sealed)
        .await
        .unwrap();

    // Geri alınan iş: olay da yok.
    let mut tx = sqlx::Connection::begin(&mut db).await.unwrap();
    sqlx::query("INSERT INTO auth.users (email, password_hash) VALUES ('geri@ornek.com', 'x')")
        .execute(&mut *tx)
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar(pending)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(n, 1, "iş ile birlikte yazıldı");
    tx.rollback().await.unwrap();
    let n: i64 = sqlx::query_scalar(pending)
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(n, 0, "iş geri alındı, olay da");

    // Sahibin kendi olayı; hazır olay adı reddedilir.
    let mut tx = sqlx::Connection::begin(&mut db).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE p_{}_owner", p.get())))
        .execute(&mut *tx)
        .await
        .unwrap();
    let forged = sqlx::query("SELECT qala.emit('user.created', '{}')")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        forged.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("22023"),
        "hazır olay taklit edilemez"
    );
    tx.rollback().await.unwrap();
    let mut tx = sqlx::Connection::begin(&mut db).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE p_{}_owner", p.get())))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT qala.emit('app.order.paid', '{\"order\": 7}')")
        .execute(&mut *tx)
        .await
        .unwrap();
    let direct = sqlx::query("SELECT count(*) FROM qala.events")
        .execute(&mut *tx)
        .await;
    assert!(direct.is_err(), "kuyruk tablosu sahibe kapalı");
    tx.rollback().await.unwrap();
    let mut tx = sqlx::Connection::begin(&mut db).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE p_{}_owner", p.get())))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT qala.emit('app.order.paid', '{\"order\": 7}')")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM qala.events")
        .fetch_one(&mut db)
        .await
        .unwrap();

    assert_eq!(st.auth.relay_events(p).await.unwrap(), 1);
    let n: i64 = sqlx::query_scalar(pending)
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(n, 0, "taşınan olay silindi");
    let list = meta
        .list_webhook_deliveries(p, Some(hook), 10)
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].event, "app.order.paid");

    // Taşıma silmeden önce kesildi: aynı olay yeniden görünür, teslim ikinci kez açılmaz.
    sqlx::query(
        "INSERT INTO qala.events (id, event, data) VALUES ($1, 'app.order.paid', '{\"order\": 7}')",
    )
    .bind(id)
    .execute(&mut db)
    .await
    .unwrap();
    assert_eq!(st.auth.relay_events(p).await.unwrap(), 1);
    let list = meta
        .list_webhook_deliveries(p, Some(hook), 10)
        .await
        .unwrap();
    assert_eq!(list.len(), 1, "aynı olay tek teslim");
    assert_eq!(st.auth.relay_events(p).await.unwrap(), 0, "kuyruk boş");
    assert_eq!(meta.projects_with_webhooks().await.unwrap(), vec![p]);

    drop(db);
    st.cleanup().await;
}
