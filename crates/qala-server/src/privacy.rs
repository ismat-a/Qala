//! Kişisel veri hakları (KVKK / GDPR):
//!
//! - `POST   /p/{id}/v1/auth/user/export`: oturumdaki kullanıcının verisi (JSON; günde bir kez)
//! - `POST   /p/{id}/v1/auth/user/forget`: kullanıcı kendini siler; gövde `{"password", "code"?}`
//! - `GET    /p/{id}/v1/auth/admin/users/{user}/export`: gizli (`sk`) anahtarla, bir kullanıcının verisi
//! - `DELETE /p/{id}/v1/auth/admin/users/{user}`: gizli anahtarla, bir kullanıcıyı siler
//!
//! Silinen Storage nesnelerinin dosyaları diskten burada kaldırılır.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::{Extension, Json};
use qala_auth::{Auth, Forgotten};
use qala_db::Ctx;
use qala_types::{ApiError, ProjectId};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::storage::Storage;
use crate::{ApiResult, Peer, bearer, current_request_id, limited_project, project, verified_key};

#[derive(Deserialize)]
struct ForgetBody {
    password: String,
    code: Option<String>,
}

pub(crate) async fn export_me(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: axum::http::HeaderMap,
) -> ApiResult<Json<Value>> {
    let project = project(&auth, id, &headers).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    Ok(Json(auth.export_me(&ctx).await?))
}

pub(crate) async fn forget_me(
    State(auth): State<Arc<Auth>>,
    Extension(st): Extension<Option<Arc<Storage>>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Forgotten>> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    let b: ForgetBody = serde_json::from_slice(&body)
        .map_err(|_| ApiError::InvalidInput("gövde {\"password\", \"code\"?} olmalı".into()))?;
    let gone = auth.forget_me(&ctx, &b.password, b.code.as_deref()).await?;
    remove_files(st.as_deref(), project, &gone.objects).await;
    Ok(Json(gone))
}

/// Gizli anahtar ister; Bearer token'la (kullanıcı adına) çağrılamaz.
pub(crate) async fn service_ctx(
    auth: &Auth,
    id: i64,
    headers: &axum::http::HeaderMap,
) -> ApiResult<Ctx<qala_db::Service>> {
    let key = verified_key(auth, id, headers).await?;
    if bearer(headers)?.is_some() {
        return Err(ApiError::Forbidden.into());
    }
    let svc = key.service().ok_or(ApiError::Forbidden)?;
    Ok(Ctx::service(key.project, svc)?.with_request_id(current_request_id()))
}

pub(crate) async fn export_user(
    State(auth): State<Arc<Auth>>,
    Path((id, user)): Path<(i64, Uuid)>,
    headers: axum::http::HeaderMap,
) -> ApiResult<Json<Value>> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    Ok(Json(auth.export_user(&ctx, user).await?))
}

pub(crate) async fn forget_user(
    State(auth): State<Arc<Auth>>,
    Extension(st): Extension<Option<Arc<Storage>>>,
    Path((id, user)): Path<(i64, Uuid)>,
    headers: axum::http::HeaderMap,
) -> ApiResult<Json<Forgotten>> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let gone = auth.forget_user(&ctx, user).await?;
    remove_files(st.as_deref(), ctx.project(), &gone.objects).await;
    Ok(Json(gone))
}

async fn remove_files(st: Option<&Storage>, project: ProjectId, objects: &[Uuid]) {
    let Some(st) = st else { return };
    for obj in objects {
        if let Err(e) = tokio::fs::remove_file(st.object_path(project, *obj)).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(object = %obj, error = %e, "silinen kullanıcının dosyası kaldırılamadı");
        }
    }
}
