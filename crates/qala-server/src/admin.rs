//! Admin panel (Phase 7): `GET /p/{id}/admin` is a single-page UI. The secret key (`sk`) is kept
//! only in the page's memory (never in browser storage; dropped on reload and after 15 minutes
//! idle) and is added to every request as `apikey`. The page contains no secrets, is locked to its own origin (CSP) and cannot be framed.
//!
//! The panel's own endpoints: `GET /p/{id}/v1/admin/overview` (project, user count, tables, usage
//! for the last 7 days, webhooks) and `GET /p/{id}/v1/admin/users`. Table, user and form
//! operations use the existing endpoints.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use qala_auth::Auth;
use qala_db::admin;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ApiResult;
use crate::privacy::service_ctx;

const INDEX: &str = include_str!("../admin/index.html");
const APP_JS: &str = include_str!("../admin/app.js");
const APP_CSS: &str = include_str!("../admin/app.css");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn asset(body: &'static str, content_type: &'static str) -> Response {
    let mut r = body.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub(crate) async fn index() -> Response {
    asset(INDEX, "text/html; charset=utf-8")
}

pub(crate) async fn app_js() -> Response {
    asset(APP_JS, "text/javascript; charset=utf-8")
}

pub(crate) async fn app_css() -> Response {
    asset(APP_CSS, "text/css; charset=utf-8")
}

pub(crate) async fn overview(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let project = ctx.project();
    let pool = auth.registry().get(project).await?;
    let mut v = admin::overview(&pool, &ctx).await?;
    let meta = auth.meta();
    let webauthn = meta.project_webauthn(project).await?;
    let password = meta.password_policy(project).await?;
    v["project"] = json!({
        "password_policy": {
            "version":password.version,
            "editable":password.editable,
            "signup":password.signup,
            "min_chars":password.min_chars,
        },
        "id": project.get(),
        "slug": meta.project_slug(project).await?,
        "mcp_writes": meta.project_mcp_writes(project).await?,
        "passkeys": webauthn.map(|(rp, origins)| json!({"rp_id": rp, "origins": origins})),
    });
    v["usage"] = meta
        .usage(project, 7)
        .await?
        .into_iter()
        .map(|(day, metric, count)| json!({"day": day, "metric": metric, "count": count}))
        .collect();
    v["webhooks"] = meta
        .list_webhooks(project)
        .await?
        .into_iter()
        .map(|w| {
            json!({
                "id": w.id,
                "url": w.url,
                "events": w.events,
                "failures": w.failures,
                "enabled": w.disabled_at.is_none(),
            })
        })
        .collect();
    Ok(Json(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserQuery {
    search: Option<String>,
    limit: Option<i32>,
    offset: Option<i32>,
}

pub(crate) async fn users(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    Query(q): Query<UserQuery>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let ctx = service_ctx(&auth, id, &headers).await?;
    let pool = auth.registry().get(ctx.project()).await?;
    let search = q
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(254).collect::<String>());
    Ok(Json(
        admin::users(
            &pool,
            &ctx,
            search.as_deref(),
            q.limit.unwrap_or(50).clamp(1, 200),
            q.offset.unwrap_or(0).clamp(0, 1_000_000),
        )
        .await?,
    ))
}

pub(crate) async fn account() -> Response {
    asset(
        include_str!("../admin/account.html"),
        "text/html; charset=utf-8",
    )
}

pub(crate) async fn account_js() -> Response {
    asset(
        include_str!("../admin/account.js"),
        "text/javascript; charset=utf-8",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyUpdate {
    version: i64,
    signup: bool,
    min_chars: i32,
}

pub(crate) async fn update_policy(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<axum::http::StatusCode> {
    use qala_types::ApiError;
    let ctx = service_ctx(&auth, id, &headers).await?;
    let update: PolicyUpdate = serde_json::from_slice(&body)
        .map_err(|_| ApiError::InvalidInput("expected version, signup and min_chars".into()))?;
    if update.version < 0 || !(15..=128).contains(&update.min_chars) {
        return Err(ApiError::InvalidInput(
            "version must be nonnegative and min_chars must be 15-128".into(),
        )
        .into());
    }
    let meta = auth.meta();
    if !meta.password_policy(ctx.project()).await?.editable {
        return Err(ApiError::Forbidden.into());
    }
    if !meta
        .edit_password_policy(&ctx, update.version, update.signup, update.min_chars)
        .await?
    {
        return Err(ApiError::Conflict.into());
    }
    Ok(axum::http::StatusCode::NO_CONTENT)
}
