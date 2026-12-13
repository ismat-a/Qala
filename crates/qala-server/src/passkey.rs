//! Passkey endpoints (Phase 7): `POST /auth/passkeys/register/options` → in the browser
//! `navigator.credentials.create()` → `POST /auth/passkeys/register`; for sign-in
//! `POST /auth/passkeys/login/options` → `navigator.credentials.get()` → `POST
//! /auth/passkeys/login` (returns a session). `GET /auth/passkeys` lists, `DELETE
//! /auth/passkeys/{id}` deletes. 422 if the project was not set up with `qala project passkeys`.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use qala_auth::{Auth, PasskeyOptions, Session};
use qala_types::ApiError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{ApiResult, Peer, bearer, limited_project, project};

#[derive(Deserialize)]
struct Verify {
    challenge_id: Uuid,
    credential: Value,
    #[serde(default)]
    name: Option<String>,
}

fn verify_body(body: &Bytes) -> ApiResult<Verify> {
    if body.len() > 64 * 1024 {
        return Err(ApiError::InvalidInput("body too large".into()).into());
    }
    serde_json::from_slice(body).map_err(|_| {
        ApiError::InvalidInput("body must be {\"challenge_id\", \"credential\"}".into()).into()
    })
}

#[derive(Serialize)]
pub(crate) struct PasskeyItem {
    id: Uuid,
    name: String,
    backed_up: bool,
    created_at: String,
    last_used_at: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct Created {
    id: Uuid,
}

pub(crate) async fn register_options(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
) -> ApiResult<Json<PasskeyOptions>> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    Ok(Json(auth.passkey_register_options(&ctx).await?))
}

pub(crate) async fn register(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Created>)> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    let v = verify_body(&body)?;
    let id = auth
        .passkey_register_verify(&ctx, v.challenge_id, &v.credential, v.name.as_deref())
        .await?;
    Ok((StatusCode::CREATED, Json(Created { id })))
}

pub(crate) async fn list(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<PasskeyItem>>> {
    let project = project(&auth, id, &headers).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    Ok(Json(
        auth.passkeys(&ctx)
            .await?
            .into_iter()
            .map(|p| PasskeyItem {
                id: p.id,
                name: p.name,
                backed_up: p.backed_up,
                created_at: p.created_at,
                last_used_at: p.last_used_at,
            })
            .collect(),
    ))
}

pub(crate) async fn delete(
    State(auth): State<Arc<Auth>>,
    Path((id, passkey)): Path<(i64, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let project = project(&auth, id, &headers).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    auth.delete_passkey(&ctx, passkey).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn login_options(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
) -> ApiResult<Json<PasskeyOptions>> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    Ok(Json(auth.passkey_login_options(project).await?))
}

pub(crate) async fn login(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Session>> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let v = verify_body(&body)?;
    Ok(Json(
        auth.passkey_login(project, v.challenge_id, &v.credential)
            .await?,
    ))
}
