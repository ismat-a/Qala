//! Public forms.
//!
//! Visitor (the publishable `pk` key is enough; rate limited per IP):
//! - `GET  /p/{id}/v1/forms/{form}/challenge`: single-use proof-of-work challenge
//! - `POST /p/{id}/v1/forms/{form}`: submission `{"token", "number", "data": {...}}`
//!
//! Admin (secret `sk` key, no Bearer token):
//! - `GET    /p/{id}/v1/forms`: definitions
//! - `PUT    /p/{id}/v1/forms/{form}`: writes the definition (`qala_forms::FormSpec`)
//! - `DELETE /p/{id}/v1/forms/{form}`: deletes the form and its submissions
//! - `GET    /p/{id}/v1/forms/{form}/submissions?spam=&limit=&before=`: inbox / spam box
//! - `PATCH  /p/{id}/v1/forms/{form}/submissions/{sid}` `{"spam": bool}`: moves between boxes
//! - `DELETE /p/{id}/v1/forms/{form}/submissions/{sid}`
//!
//! A submission with spam signals is not rejected; it is silently written to the spam box, so a
//! bot does not learn what was caught. Bad data (missing field, invalid email) gets 400.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use qala_auth::Auth;
use qala_db::{Ctx, forms};
use qala_forms::{FormError, FormSpec, check_submission, new_pow, valid_form_name};
use qala_types::ApiError;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::privacy::service_ctx;
use crate::{ApiResult, Peer, current_request_id, limited_project};

fn form_name(form: &str) -> ApiResult<()> {
    if valid_form_name(form) {
        Ok(())
    } else {
        Err(ApiError::NotFound.into())
    }
}

/// The definition the visitor sees; the stored format is the same as `FormSpec`.
fn stored_spec(v: Value) -> ApiResult<FormSpec> {
    serde_json::from_value(v)
        .map_err(|e| ApiError::internal(format!("could not read form definition: {e}")).into())
}

pub(crate) async fn challenge(
    State(auth): State<Arc<Auth>>,
    Path((id, form)): Path<(i64, String)>,
    peer: Peer,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    form_name(&form)?;
    let pool = auth.registry().get(project).await?;
    let ctx = Ctx::anon(project).with_request_id(current_request_id());
    let spec = forms::public_spec(&pool, &ctx, &form)
        .await?
        .ok_or(ApiError::NotFound)?;
    let spec = stored_spec(spec)?;
    let pow = new_pow(spec.pow_max).map_err(|e| ApiError::internal(e.to_string()))?;
    let token = forms::challenge(&pool, &ctx, &form, &pow.salt, &pow.challenge)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(json!({
        "token": token,
        "algorithm": "SHA-256",
        "salt": pow.salt,
        "challenge": pow.challenge,
        "maxnumber": pow.max,
        "min_wait_ms": 3000,
        "fields": spec.fields,
        "honeypot": spec.honeypot,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitBody {
    token: Uuid,
    number: i64,
    data: Value,
}

pub(crate) async fn submit(
    State(auth): State<Arc<Auth>>,
    Path((id, form)): Path<(i64, String)>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    form_name(&form)?;
    let b: SubmitBody = serde_json::from_slice(&body).map_err(|_| {
        ApiError::InvalidInput("body must be {\"token\", \"number\", \"data\"}".into())
    })?;
    let pool = auth.registry().get(project).await?;
    let ctx = Ctx::anon(project).with_request_id(current_request_id());
    let spec = forms::public_spec(&pool, &ctx, &form)
        .await?
        .ok_or(ApiError::NotFound)?;
    let spec = stored_spec(spec)?;
    let checked = check_submission(&spec, &b.data).map_err(|e| match e {
        FormError::Invalid(m) | FormError::Spec(m) => ApiError::InvalidInput(m.into()),
    })?;
    let res = forms::submit(
        &pool,
        &ctx,
        &form,
        b.token,
        b.number,
        &checked.data,
        &checked.reasons,
    )
    .await?;
    match res {
        forms::Submitted::Ok { id, .. } => {
            auth.relay_events_now(project).await;
            Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
        }
        forms::Submitted::BadToken => Err(ApiError::InvalidInput(
            "form challenge is invalid or expired; get a new challenge".into(),
        )
        .into()),
        forms::Submitted::BadPow => {
            Err(ApiError::InvalidInput("invalid proof of work; get a new challenge".into()).into())
        }
    }
}

pub(crate) async fn list(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let pool = auth.registry().get(ctx.project()).await?;
    Ok(Json(forms::list(&pool, &ctx).await?))
}

#[derive(Deserialize)]
pub(crate) struct DefineQuery {
    #[serde(default)]
    create_only: bool,
}

pub(crate) async fn define(
    Query(query): Query<DefineQuery>,
    State(auth): State<Arc<Auth>>,
    Path((id, form)): Path<(i64, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    if !valid_form_name(&form) {
        return Err(ApiError::InvalidInput(
            "form name starts with a lowercase letter / digit; a-z 0-9 _ -, at most 63".into(),
        )
        .into());
    }
    let spec: FormSpec = serde_json::from_slice(&body)
        .map_err(|e| ApiError::InvalidInput(format!("form definition: {e}").into()))?;
    spec.check()
        .map_err(|e| ApiError::InvalidInput(e.to_string().into()))?;
    let fields =
        serde_json::to_value(&spec.fields).map_err(|e| ApiError::internal(e.to_string()))?;
    let pow_max =
        i32::try_from(spec.pow_max).map_err(|_| ApiError::InvalidInput("pow_max".into()))?;
    let pool = auth.registry().get(ctx.project()).await?;
    let saved = forms::define(
        &pool,
        &ctx,
        &form,
        forms::Definition {
            fields: &fields,
            honeypot: spec.honeypot.as_deref(),
            pow_max,
            enabled: spec.enabled,
        },
        query.create_only,
    )
    .await?;
    if !saved {
        return Err(ApiError::Conflict.into());
    }
    Ok(Json(json!({ "name": form, "spec": spec })))
}

pub(crate) async fn remove(
    State(auth): State<Arc<Auth>>,
    Path((id, form)): Path<(i64, String)>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let pool = auth.registry().get(ctx.project()).await?;
    if forms::drop(&pool, &ctx, &form).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound.into())
    }
}

#[derive(Deserialize)]
pub(crate) struct Inbox {
    spam: Option<bool>,
    limit: Option<i64>,
    before: Option<Uuid>,
}

pub(crate) async fn submissions(
    State(auth): State<Arc<Auth>>,
    Path((id, form)): Path<(i64, String)>,
    Query(q): Query<Inbox>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let pool = auth.registry().get(ctx.project()).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    Ok(Json(
        forms::submissions(&pool, &ctx, &form, q.spam.unwrap_or(false), limit, q.before).await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkBody {
    spam: bool,
}

pub(crate) async fn mark(
    State(auth): State<Arc<Auth>>,
    Path((id, form, sid)): Path<(i64, String, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let b: MarkBody = serde_json::from_slice(&body)
        .map_err(|_| ApiError::InvalidInput("body must be {\"spam\": true|false}".into()))?;
    let pool = auth.registry().get(ctx.project()).await?;
    if forms::mark(&pool, &ctx, &form, sid, b.spam).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound.into())
    }
}

pub(crate) async fn delete_submission(
    State(auth): State<Arc<Auth>>,
    Path((id, form, sid)): Path<(i64, String, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let pool = auth.registry().get(ctx.project()).await?;
    if forms::delete(&pool, &ctx, &form, sid).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound.into())
    }
}
