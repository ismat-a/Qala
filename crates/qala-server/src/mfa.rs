//! TOTP endpoints (Phase 6): `GET /auth/mfa`, `POST /auth/mfa/totp` (enrollment), `POST
//! /auth/mfa/totp/confirm`, `DELETE /auth/mfa/totp`. The second step itself is done with
//! `POST /auth/token?grant_type=mfa` (`lib.rs`).
//!
//! All of them require a session; endpoints that try codes go through the IP limit, like the
//! password endpoints.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use qala_auth::{Auth, MfaStatus, TotpEnrollment};
use qala_types::ApiError;
use serde::{Deserialize, Serialize};

use crate::{ApiResult, Peer, bearer, limited_project, project};

#[derive(Deserialize)]
struct Code {
    code: String,
}

fn code(body: &Bytes) -> ApiResult<Code> {
    serde_json::from_slice(body)
        .map_err(|_| ApiError::InvalidInput("body must be {\"code\"}".into()).into())
}

#[derive(Serialize)]
pub(crate) struct RecoveryCodes {
    recovery_codes: Vec<String>,
}

pub(crate) async fn status(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Json<MfaStatus>> {
    let project = project(&auth, id, &headers).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    Ok(Json(auth.mfa_status(&ctx).await?))
}

pub(crate) async fn enroll(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
) -> ApiResult<(StatusCode, Json<TotpEnrollment>)> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    Ok((StatusCode::CREATED, Json(auth.totp_enroll(&ctx).await?)))
}

pub(crate) async fn confirm(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<RecoveryCodes>> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    let c = code(&body)?;
    Ok(Json(RecoveryCodes {
        recovery_codes: auth.totp_confirm(&ctx, &c.code).await?,
    }))
}

pub(crate) async fn disable(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    let c = code(&body)?;
    auth.totp_disable(&ctx, &c.code).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MfaGrant {
    mfa_token: String,
    code: String,
}

/// `grant_type=mfa` body.
pub(crate) fn grant(body: &Bytes) -> ApiResult<(String, String)> {
    let g: MfaGrant = serde_json::from_slice(body)
        .map_err(|_| ApiError::InvalidInput("body must be {\"mfa_token\", \"code\"}".into()))?;
    Ok((g.mfa_token, g.code))
}
