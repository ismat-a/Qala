//! Passkeys end to end: disabled without project settings, registration, email-less login,
//! single-use challenges, rejecting a counter / other origin / non-UV response, deletion, and
//! passkeys going away when the user is forgotten. `qala-webauthn`'s software authenticator stands
//! in for a browser.

use axum::http::StatusCode;
use qala_webauthn::soft::SoftAuthenticator;
use serde_json::{Value, json};

use crate::auth::{PW, Stack, call};
use crate::support::admin_or_skip;

const RP: &str = "app.example.com";
const ORIGIN: &str = "https://app.example.com";

#[tokio::test]
async fn passkey_register_login_and_forget() {
    let st = Stack::new(admin_or_skip!(), 1).await;
    let p = st.projects[0];
    let key = st.key(p).await;
    let base = format!("/p/{}/v1/auth", p.get());
    let url = |s: &str| format!("{base}/{s}");

    let (s, v) = call(
        &st.app,
        "POST",
        &url("signup"),
        &key,
        None,
        json!({ "email": "pk@example.com", "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let at = v["access_token"].as_str().unwrap().to_owned();
    let user = v["user"]["id"].as_str().unwrap().to_owned();

    // Disabled without settings.
    let (s, _) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    st.meta
        .db
        .set_project_webauthn(p, Some((RP, &[ORIGIN.to_owned()])))
        .await
        .unwrap();

    // Registration requires a session.
    let (s, _) = call(
        &st.app,
        "POST",
        &url("passkeys/register/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let mut dev = SoftAuthenticator::new(RP, ORIGIN);
    let (s, opts) = call(
        &st.app,
        "POST",
        &url("passkeys/register/options"),
        &key,
        Some(&at),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{opts}");
    assert_eq!(opts["options"]["rp"]["id"], RP);
    assert_eq!(
        opts["options"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    let cred = dev.create(&opts["options"]);
    let body =
        json!({ "challenge_id": opts["challenge_id"], "credential": cred, "name": "laptop" });
    let (s, v) = call(
        &st.app,
        "POST",
        &url("passkeys/register"),
        &key,
        Some(&at),
        body.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let pk_id = v["id"].as_str().unwrap().to_owned();

    // A challenge is single use.
    let (s, _) = call(
        &st.app,
        "POST",
        &url("passkeys/register"),
        &key,
        Some(&at),
        body,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // The same device cannot register twice (excludeCredentials + uniqueness).
    let (_, opts2) = call(
        &st.app,
        "POST",
        &url("passkeys/register/options"),
        &key,
        Some(&at),
        Value::Null,
    )
    .await;
    let excluded = opts2["options"]["excludeCredentials"].as_array().unwrap();
    assert_eq!(excluded.len(), 1);
    let again = dev.create(&opts2["options"]);
    let (s, _) = call(
        &st.app,
        "POST",
        &url("passkeys/register"),
        &key,
        Some(&at),
        json!({ "challenge_id": opts2["challenge_id"], "credential": again }),
    )
    .await;
    // The software authenticator reproduces the same credential; the server rejects the conflict.
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, list) = call(
        &st.app,
        "GET",
        &url("passkeys"),
        &key,
        Some(&at),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "laptop");
    assert!(list[0]["last_used_at"].is_null());

    // Email-less login.
    let login = |dev: &mut SoftAuthenticator, opts: &Value| json!({ "challenge_id": opts["challenge_id"], "credential": dev.get(&opts["options"]) });
    let (s, lo) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{lo}");
    assert_eq!(lo["options"]["rpId"], RP);
    let body = login(&mut dev, &lo);
    let (s, v) = call(
        &st.app,
        "POST",
        &url("passkeys/login"),
        &key,
        None,
        body.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["user"]["id"], user.as_str());
    let at2 = v["access_token"].as_str().unwrap().to_owned();
    let (s, me) = call(&st.app, "GET", &url("user"), &key, Some(&at2), Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["email"], "pk@example.com");

    // The same response does not work twice.
    let (s, _) = call(&st.app, "POST", &url("passkeys/login"), &key, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // A counter going backwards (a cloned key) is rejected.
    let (_, lo) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    dev.counter = 0;
    let body = login(&mut dev, &lo);
    let (s, _) = call(&st.app, "POST", &url("passkeys/login"), &key, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    dev.counter = 100;

    // Another origin is rejected.
    let (_, lo) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    let mut phish = SoftAuthenticator::new(RP, "https://app.example.com.evil.net");
    phish.credential_id = dev.credential_id.clone();
    phish.user_handle = dev.user_handle.clone();
    let body = login(&mut phish, &lo);
    let (s, _) = call(&st.app, "POST", &url("passkeys/login"), &key, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // A response without UV is rejected.
    let (_, lo) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    dev.uv = false;
    let body = login(&mut dev, &lo);
    let (s, _) = call(&st.app, "POST", &url("passkeys/login"), &key, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    dev.uv = true;

    // A proper login still works; the list shows the last use.
    let (_, lo) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    let body = login(&mut dev, &lo);
    let (s, v) = call(&st.app, "POST", &url("passkeys/login"), &key, None, body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, list) = call(
        &st.app,
        "GET",
        &url("passkeys"),
        &key,
        Some(&at),
        Value::Null,
    )
    .await;
    assert!(list[0]["last_used_at"].is_string());

    // Deletion; 404 with someone else's ID.
    let other = uuid::Uuid::now_v7();
    let (s, _) = call(
        &st.app,
        "DELETE",
        &url(&format!("passkeys/{other}")),
        &key,
        Some(&at),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &st.app,
        "DELETE",
        &url(&format!("passkeys/{pk_id}")),
        &key,
        Some(&at),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, lo) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    let body = login(&mut dev, &lo);
    let (s, _) = call(&st.app, "POST", &url("passkeys/login"), &key, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Register again, then forget the user: the passkey goes too.
    let mut dev2 = SoftAuthenticator::new(RP, ORIGIN);
    let (_, opts) = call(
        &st.app,
        "POST",
        &url("passkeys/register/options"),
        &key,
        Some(&at),
        Value::Null,
    )
    .await;
    let cred = dev2.create(&opts["options"]);
    let (s, _) = call(
        &st.app,
        "POST",
        &url("passkeys/register"),
        &key,
        Some(&at),
        json!({ "challenge_id": opts["challenge_id"], "credential": cred }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v) = call(
        &st.app,
        "POST",
        &url("user/forget"),
        &key,
        Some(&at),
        json!({ "password": PW }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let uid: uuid::Uuid = user.parse().unwrap();
    assert!(st.meta.db.list_passkeys(p, uid).await.unwrap().is_empty());
    let (_, lo) = call(
        &st.app,
        "POST",
        &url("passkeys/login/options"),
        &key,
        None,
        Value::Null,
    )
    .await;
    let body = login(&mut dev2, &lo);
    let (s, _) = call(&st.app, "POST", &url("passkeys/login"), &key, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    st.cleanup().await;
}
