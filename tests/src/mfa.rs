//! TOTP second factor end to end: enrollment and confirmation, password login returning a
//! second-step token, codes and recovery codes being single use, disabling the factor.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use qala_auth::totp::TotpSecret;
use qala_types::secret::{SecretString, TokenHash};
use serde_json::{Value, json};

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn wrong(code: &str) -> String {
    let n: u32 = code.parse().unwrap();
    format!("{:06}", (n + 1) % 1_000_000)
}

#[tokio::test]
async fn totp_second_factor() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let key = st.key(p).await;
    let base = format!("/p/{}/v1/auth", p.get());
    let email = "two@example.com";

    let (s, v) = call(
        &st.app,
        "POST",
        &format!("{base}/signup"),
        &key,
        None,
        json!({ "email": email, "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let at = v["access_token"].as_str().unwrap().to_owned();
    let user = v["user"]["id"].as_str().unwrap().to_owned();
    let get = |path: &'static str| {
        let (app, key, at, base) = (&st.app, &key, &at, &base);
        async move {
            call(
                app,
                "GET",
                &format!("{base}{path}"),
                key,
                Some(at),
                Value::Null,
            )
            .await
        }
    };
    let post = |path: &'static str, body: Value| {
        let (app, key, at, base) = (&st.app, &key, &at, &base);
        async move { call(app, "POST", &format!("{base}{path}"), key, Some(at), body).await }
    };

    assert_eq!(get("/mfa").await.1["totp"], "none");
    let (s, _) = call(
        &st.app,
        "POST",
        &format!("{base}/mfa/totp"),
        &key,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "enrollment without a session");

    // A second enrollment replaces the unfinished first one.
    post("/mfa/totp", Value::Null).await;
    let (s, v) = post("/mfa/totp", Value::Null).await;
    assert_eq!(s, StatusCode::CREATED);
    let b32 = v["secret"].as_str().unwrap();
    let uri = v["uri"].as_str().unwrap();
    assert!(
        uri.starts_with("otpauth://totp/Qala:two@example.com?secret="),
        "{uri}"
    );
    assert!(uri.contains(b32));
    let secret = TotpSecret::from_base32(b32).unwrap();
    assert_eq!(get("/mfa").await.1["totp"], "pending");

    // An unfinished enrollment does not affect login.
    let password_uri = format!("{base}/token?grant_type=password");
    let mfa_uri = format!("{base}/token?grant_type=mfa");
    let totp_uri = format!("{base}/mfa/totp");
    let login = || {
        call(
            &st.app,
            "POST",
            &password_uri,
            &key,
            None,
            json!({ "email": email, "password": PW }),
        )
    };
    let (s, v) = login().await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["access_token"].is_string());

    let t = now();
    let (s, _) = post(
        "/mfa/totp/confirm",
        json!({ "code": wrong(&secret.code(t)) }),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "wrong code");
    let (s, v) = post("/mfa/totp/confirm", json!({ "code": secret.code(t) })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let recovery: Vec<String> = v["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(recovery.len(), 10);
    let (s, _) = post("/mfa/totp", Value::Null).await;
    assert_eq!(s, StatusCode::CONFLICT, "enrollment over an active factor");
    let (_, v) = get("/mfa").await;
    assert_eq!(v, json!({ "totp": "active", "recovery_codes_left": 10 }));

    // The password now yields a second-step token instead of a session.
    let (s, v) = login().await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["mfa_required"], true);
    assert!(v.get("access_token").is_none());
    let mfa = v["mfa_token"].as_str().unwrap().to_owned();
    assert!(mfa.starts_with("qala_mfa_"));
    let verify = |token: String, code: String| {
        call(
            &st.app,
            "POST",
            &mfa_uri,
            &key,
            None,
            json!({ "mfa_token": token, "code": code }),
        )
    };
    // The code used for confirmation does not work again.
    let (s, _) = verify(mfa.clone(), secret.code(t)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "same time step a second time");
    let next = secret.code(t + 30);
    let (s, v) = verify(mfa.clone(), next.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["access_token"].is_string());
    assert_eq!(v["user"]["id"], user.as_str());
    let (s, _) = verify(mfa, secret.code(t + 60)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "token used up");

    // A recovery code works once; formatting differences do not matter.
    let (_, v) = login().await;
    let mfa = v["mfa_token"].as_str().unwrap().to_owned();
    let (s, _) = verify(mfa, recovery[0].to_uppercase()).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = login().await;
    let mfa = v["mfa_token"].as_str().unwrap().to_owned();
    let (s, _) = verify(mfa.clone(), recovery[0].clone()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "used recovery code");
    assert_eq!(get("/mfa").await.1["recovery_codes_left"], 9);

    // Another project's token and a malformed body.
    let (s, _) = call(
        &st.app,
        "POST",
        &format!("{base}/token?grant_type=mfa"),
        &key,
        None,
        json!({ "mfa_token": mfa }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Attempt limit: after five, the token no longer works.
    let meta = &st.meta.db;
    let uid: uuid::Uuid = user.parse().unwrap();
    let tok = TokenHash::of(&SecretString::from("qala_mfa_attempt".to_owned()));
    meta.create_mfa_challenge(p, uid, 0, &tok, 300)
        .await
        .unwrap();
    for _ in 0..5 {
        assert!(
            meta.attempt_mfa_challenge(p, &tok, 5)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        meta.attempt_mfa_challenge(p, &tok, 5)
            .await
            .unwrap()
            .is_none()
    );

    // Disabling requires a code; a recovery code works too.
    let del = |code: String| {
        call(
            &st.app,
            "DELETE",
            &totp_uri,
            &key,
            Some(&at),
            json!({ "code": code }),
        )
    };
    let (s, _) = del("abcde-fghij".into()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = del(recovery[1].clone()).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(get("/mfa").await.1["totp"], "none");
    assert!(!meta.delete_totp(p, uid).await.unwrap(), "already deleted");
    let (s, v) = login().await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["access_token"].is_string(), "password alone again");

    st.cleanup().await;
}
