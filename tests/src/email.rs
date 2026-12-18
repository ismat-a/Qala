//! No external mail. A loopback SMTP sink records only the one-time code.
use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;
use axum::http::StatusCode as S;
use qala_auth::totp::TotpSecret;
use serde_json::{Value, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

async fn receive(listener: &TcpListener) -> String {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut smtp = BufReader::new(stream);
        smtp.get_mut()
            .write_all(b"220 localhost\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        for cmd in [
            "HELO localhost",
            "MAIL FROM:<test@example.org>",
            "RCPT TO:<user@example.org>",
            "DATA",
        ] {
            line.clear();
            smtp.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim(), cmd);
            let reply = if cmd == "DATA" {
                "354 continue\r\n"
            } else {
                "250 ok\r\n"
            };
            smtp.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
        let mut token = None;
        loop {
            line.clear();
            assert!(smtp.read_line(&mut line).await.unwrap() > 0);
            if line == ".\r\n" {
                break;
            }
            if line.trim().len() == 43 && !line.contains(' ') {
                token = Some(line.trim().to_owned());
            }
        }
        smtp.get_mut().write_all(b"250 queued\r\n").await.unwrap();
        token.unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn verification_and_recovery() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let key = st.key(p).await;
    let root = format!("/p/{}/v1/auth", p.get());
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = qala_server::with_email(
        st.app.clone(),
        qala_server::EmailRelay::new(sink.local_addr().unwrap(), "test@example.org".into())
            .unwrap(),
    );
    // A separate auth service models a replica with an independent token cache.
    let replica = std::sync::Arc::new(
        qala_auth::Auth::new(
            st.meta.db.clone(),
            std::sync::Arc::new(qala_db::MasterKeys::single(qala_db::MasterKey::from_bytes(
                1, &[9; 32],
            ))),
            st.registry.clone(),
            1,
        )
        .unwrap()
        .with_tv_ttl(Duration::from_millis(100)),
    );
    let app = qala_server::with_email(
        qala_server::router(replica),
        qala_server::EmailRelay::new(sink.local_addr().unwrap(), "test@example.org".into())
            .unwrap(),
    );
    let email = "user@example.org";
    let (s, v) = call(
        &app,
        "POST",
        &format!("{root}/signup"),
        &key,
        None,
        json!({"email":email,"password":PW}),
    )
    .await;
    assert_eq!(s, S::CREATED);
    let bearer = v["access_token"].as_str();
    let post = |path: &'static str, body: Value| {
        let (app, key, root) = (&app, &key, &root);
        async move {
            call(
                app,
                "POST",
                &format!("{root}/{path}"),
                key,
                if path.starts_with("email/recovery") {
                    None
                } else {
                    bearer
                },
                body,
            )
            .await
        }
    };
    let verify = "email/verification";
    let recover = "email/recovery";
    let status = format!("{root}/{verify}");
    assert_eq!(
        call(&st.app, "GET", &status, &key, bearer, Value::Null)
            .await
            .0,
        S::NOT_FOUND
    );
    assert_eq!(
        call(&app, "GET", &status, &key, bearer, Value::Null)
            .await
            .1["verified"],
        false
    );
    for addr in [email, "unknown@example.org"] {
        assert_eq!(
            post("email/recovery/request", json!({"email":addr}))
                .await
                .0,
            S::ACCEPTED
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sink.accept())
            .await
            .is_err()
    );
    let request = "email/verification/request";
    assert_eq!(post(request, Value::Null).await.0, S::ACCEPTED);
    // Simulate a temporary relay failure. No delivery is claimed, and the user can request a
    // replacement after the normal cooldown even if the first delivery fails.
    let (mut failed, _) = tokio::time::timeout(Duration::from_secs(5), sink.accept())
        .await
        .unwrap()
        .unwrap();
    failed
        .write_all(b"421 temporarily unavailable\r\n")
        .await
        .unwrap();
    drop(failed);
    let mut db = st.meta.conn().await;
    sqlx::query("UPDATE email_actions SET issued_at=now()-interval '61 seconds'")
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(post(request, Value::Null).await.0, S::ACCEPTED);
    let expired = receive(&sink).await;
    assert_eq!(post(request, Value::Null).await.0, S::ACCEPTED);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sink.accept())
            .await
            .is_err()
    );
    sqlx::query("UPDATE email_actions SET issued_at=now()-interval '16 minutes'")
        .execute(&mut db)
        .await
        .unwrap();
    assert_eq!(
        post(verify, json!({"code":expired})).await.0,
        S::UNAUTHORIZED
    );
    assert_eq!(post(request, Value::Null).await.0, S::ACCEPTED);
    let code = receive(&sink).await;
    let (a, b) = tokio::join!(
        post(verify, json!({"code":code})),
        call(&second, "POST", &status, &key, bearer, json!({"code":code}))
    );
    assert!(matches!(
        (a.0, b.0),
        (S::NO_CONTENT, S::UNAUTHORIZED) | (S::UNAUTHORIZED, S::NO_CONTENT)
    ));
    assert_eq!(
        call(&app, "GET", &status, &key, bearer, Value::Null)
            .await
            .1["verified"],
        true
    );
    let (_, enroll) = post("mfa/totp", Value::Null).await;
    let secret = TotpSecret::from_base32(enroll["secret"].as_str().unwrap()).unwrap();
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let (_, mfa) = post("mfa/totp/confirm", json!({"code":secret.code(now)})).await;
    assert_eq!(
        post("email/recovery/request", json!({"email":email}))
            .await
            .0,
        S::ACCEPTED
    );
    let code = receive(&sink).await;
    let password = "a completely different memorable password";
    let mut body = json!({"email":email,"code":code,"password":password});
    assert_eq!(post(recover, body.clone()).await.0, S::UNPROCESSABLE_ENTITY);
    body["mfa"] = mfa["recovery_codes"][0].clone();
    let mut policy = st.meta.db.password_policy(p).await.unwrap();
    policy.min_chars = 35;
    assert!(st.meta.db.set_password_policy(p, policy).await.unwrap());
    let recovery = format!("{root}/{recover}");
    let mut short = body.clone();
    short["password"] = json!("shorter than project minimum");
    assert_eq!(
        call(&second, "POST", &recovery, &key, None, short).await.0,
        S::UNPROCESSABLE_ENTITY
    );
    // Policy failure must not consume the email code or the second factor.
    assert_eq!(
        call(&second, "POST", &recovery, &key, None, body.clone())
            .await
            .0,
        S::NO_CONTENT
    );
    assert_eq!(
        call(&second, "GET", &status, &key, bearer, Value::Null)
            .await
            .0,
        S::UNAUTHORIZED
    );
    // Without a cluster listener even a previously cached session is rejected after the TTL.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(post(recover, body).await.0, S::UNAUTHORIZED);
    assert_eq!(
        call(&app, "GET", &status, &key, bearer, Value::Null)
            .await
            .0,
        S::UNAUTHORIZED
    );
    assert_eq!(
        post(
            "token?grant_type=refresh_token",
            json!({"refresh_token":v["refresh_token"]})
        )
        .await
        .0,
        S::UNAUTHORIZED
    );
    let login = "token?grant_type=password";
    assert_eq!(
        post(login, json!({"email":email,"password":PW})).await.0,
        S::UNAUTHORIZED
    );
    assert_eq!(
        post(login, json!({"email":email,"password":password}))
            .await
            .1["mfa_required"],
        true
    );
    drop(db);
    drop(second);
    drop(app);
    st.cleanup().await;
}
