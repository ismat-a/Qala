//! WASM eklentileri: `POST /p/{id}/v1/fn/{ad}` uç noktaları ve Data API yazımlarından önce çalışan
//! hook'lar (`docs/plugins.md`). Kum havuzu `qala-plugins`'te; burada yalnızca yükleme ve HTTP vardır.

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

/// Süreç başına tek motor (epoch iş parçacığı ve derlenmiş modül önbelleği).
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

/// Eklentiyi bir kez çalıştırır; modül önbellekte yoksa meta'dan okur.
async fn run(auth: &Auth, project: ProjectId, p: &PluginRef, input: Vec<u8>) -> ApiResult<Vec<u8>> {
    let manifest: Manifest = serde_json::from_value(p.manifest.clone())
        .map_err(|e| ApiError::internal(format!("eklenti {} manifesti: {e}", p.name)))?;
    let limits = manifest.limits();
    let key: [u8; 32] = p
        .sha256
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::internal("eklenti özeti"))?;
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
            tracing::warn!(%project, plugin = %p.name, error = %e, "eklenti başarısız");
            Err(match e {
                PluginError::Fuel | PluginError::Timeout => ApiError::Timeout,
                PluginError::Input => ApiError::PayloadTooLarge,
                e => ApiError::internal(format!("eklenti {}: {e}", p.name)),
            }
            .into())
        }
    }
}

/// `POST /p/{id}/v1/fn/{ad}`: gövde (JSON ya da boş) eklentiye `body` olarak gider.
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
            .map_err(|_| ApiError::InvalidInput("gövde JSON olmalı".into()))?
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
        .map_err(|e| ApiError::internal(format!("eklenti {name}: {e}")))?;
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::OK);
    Ok(match reply.body {
        None => StatusCode::NO_CONTENT.into_response(),
        Some(b) => json_text(status, b.to_string()),
    })
}

/// Bir yazımdan önce o olaya bağlı hook'ları ad sırasıyla çalıştırır; her biri satırı değiştirebilir
/// ya da isteği 422 ile reddedebilir. Eklenti hatası yazımı durdurur (kapalı başarısızlık).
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
            .map_err(|e| ApiError::internal(format!("eklenti {}: {e}", h.name)))?
        {
            HookReply::Continue => {}
            HookReply::Replace(r) => row = r,
            HookReply::Reject(msg) => return Err(ApiError::Unprocessable(msg.into()).into()),
        }
    }
    Ok(row)
}
