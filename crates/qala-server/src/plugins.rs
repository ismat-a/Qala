//! WASM plugins: `POST /p/{id}/v1/fn/{name}` endpoints and hooks that run before Data API writes
//! (`docs/plugins.md`). The sandbox lives in `qala-plugins`; this module only does loading and
//! HTTP.

use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use qala_auth::Auth;
use qala_db::plugins::PluginRef;
use qala_plugins::protocol::{endpoint_input, hook_input};
use qala_plugins::{EndpointReply, Event, HookReply, Manifest, PluginError, Runtime};
use qala_types::{ApiError, ProjectId};
use serde_json::{Map, Value};

use crate::{ApiResult, Caller, json_text, rest_key};

/// One engine per process (epoch thread and compiled module cache).
fn runtime() -> Result<&'static Runtime, ApiError> {
    static RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| Runtime::new().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(ApiError::internal)
}

fn auth_info(caller: &Caller) -> qala_plugins::Auth {
    match caller {
        Caller::User(ctx) => qala_plugins::Auth {
            role: "user",
            user: Some(ctx.user().to_string()),
        },
        Caller::Service(_) => qala_plugins::Auth {
            role: "service",
            user: None,
        },
        Caller::Anon(_) => qala_plugins::Auth {
            role: "anon",
            user: None,
        },
    }
}

/// Runs the plugin once; reads the module from meta if it is not cached.
async fn run(auth: &Auth, project: ProjectId, p: &PluginRef, input: Vec<u8>) -> ApiResult<Vec<u8>> {
    let manifest: Manifest = serde_json::from_value(p.manifest.clone())
        .map_err(|e| ApiError::internal(format!("plugin {} manifest: {e}", p.name)))?;
    let limits = manifest.limits();
    let key: [u8; 32] = p
        .sha256
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::internal("plugin digest"))?;
    let rt = runtime()?;
    let input = Arc::new(input);
    let call = |wasm: Option<Vec<u8>>| {
        let input = input.clone();
        tokio::task::spawn_blocking(move || rt.call_with(&key, wasm.as_deref(), &limits, &input))
    };
    let mut res = call(None).await.map_err(ApiError::internal)?;
    if matches!(res, Err(PluginError::NotCached)) {
        let wasm = auth
            .meta()
            .plugin_wasm(project, &p.name)
            .await?
            .ok_or(ApiError::NotFound)?;
        res = call(Some(wasm)).await.map_err(ApiError::internal)?;
    }
    match res {
        Ok(out) => {
            for line in &out.logs {
                tracing::info!(%project, plugin = %p.name, "{line}");
            }
            Ok(out.bytes)
        }
        Err(e) => {
            tracing::warn!(%project, plugin = %p.name, error = %e, "plugin failed");
            Err(match e {
                PluginError::Fuel | PluginError::Timeout => ApiError::Timeout,
                PluginError::Input => ApiError::PayloadTooLarge,
                e => ApiError::internal(format!("plugin {}: {e}", p.name)),
            }
            .into())
        }
    }
}

/// `POST /p/{id}/v1/fn/{name}`: the body (JSON or empty) is passed to the plugin as `body`.
pub(crate) async fn call_endpoint(
    State(auth): State<Arc<Auth>>,
    Path((id, name)): Path<(i64, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let key = rest_key(&auth, id, &headers).await?;
    if !qala_plugins::manifest::valid_name(&name) {
        return Err(ApiError::NotFound.into());
    }
    let body: Value = if body.iter().all(u8::is_ascii_whitespace) {
        Value::Null
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::InvalidInput("body must be JSON".into()))?
    };
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let plugin = auth
        .meta()
        .endpoint_plugin(key.project, &name)
        .await?
        .ok_or(ApiError::NotFound)?;
    let out = run(
        &auth,
        key.project,
        &plugin,
        endpoint_input(&name, &body, &auth_info(&caller)),
    )
    .await?;
    let reply = EndpointReply::parse(&out)
        .map_err(|e| ApiError::internal(format!("plugin {name}: {e}")))?;
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::OK);
    Ok(match reply.body {
        None => StatusCode::NO_CONTENT.into_response(),
        Some(b) => json_text(status, b.to_string()),
    })
}

/// Before a write, runs the hooks bound to that event in name order; each may change the row or
/// reject the request with 422. A plugin error stops the write (fail closed).
pub(crate) async fn before_write(
    auth: &Auth,
    project: ProjectId,
    caller: &Caller,
    event: Event,
    table: &str,
    mut row: Map<String, Value>,
) -> ApiResult<Map<String, Value>> {
    let hooks = auth.meta().hook_plugins(project, &event.key(table)).await?;
    if hooks.is_empty() {
        return Ok(row);
    }
    let info = auth_info(caller);
    for h in &hooks {
        let out = run(auth, project, h, hook_input(event, table, &row, &info)).await?;
        match HookReply::parse(&out)
            .map_err(|e| ApiError::internal(format!("plugin {}: {e}", h.name)))?
        {
            HookReply::Continue => {}
            HookReply::Replace(r) => row = r,
            HookReply::Reject(msg) => return Err(ApiError::Unprocessable(msg.into()).into()),
        }
    }
    Ok(row)
}
