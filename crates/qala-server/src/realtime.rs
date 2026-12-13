//! Realtime (Phase 5, first slice): `GET /p/{id}/v1/realtime/{table}`, Server-Sent Events.
//!
//! Auth is the same as the Data API (`apikey` + optional Bearer); rows are read with the listener's
//! role, under RLS (`qala_db::realtime`). Event: `id` is the log ID, `event` is `insert` /
//! `update` / `delete`, `data` is `{"pk", "record"}`. A disconnected client resumes where it left
//! off with the `Last-Event-ID` header (or `?after=`); without either, only new changes arrive.
//!
//! shortcut: one short query per listener per second (polling). Fan-out via NOTIFY and channel
//! authorization come in a later slice. A stream lasts at most `MAX_STREAM`; token revocation takes
//! effect by then at the latest, and the client reconnects.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use qala_auth::Auth;
use qala_db::realtime;
use qala_types::ApiError;
use serde::Deserialize;
use tokio::time::Instant;

use crate::{ApiResult, Caller, rest_key};

const POLL: Duration = Duration::from_secs(1);
const MAX_STREAM: Duration = Duration::from_secs(5 * 60);
const BATCH: i64 = 100;

#[derive(Debug, Deserialize)]
pub(crate) struct Params {
    after: Option<i64>,
}

pub(crate) async fn subscribe(
    State(auth): State<Arc<Auth>>,
    Path((id, table)): Path<(i64, String)>,
    Query(q): Query<Params>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let key = rest_key(&auth, id, &headers).await?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let deletes = matches!(caller, Caller::Service(_));
    let last = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.parse::<i64>()
                .map_err(|_| ApiError::InvalidInput("Last-Event-ID must be a number".into()))
        })
        .transpose()?;
    // The table check (404 / 400) runs before the stream starts.
    let head = with_caller!(&caller, |ctx| realtime::head(&pool, ctx, &table).await?);
    with_caller!(&caller, |ctx| realtime::changes(
        &pool, ctx, &table, head, 0, deletes
    )
    .await?);
    let cursor = last.or(q.after).unwrap_or(head).max(0);

    let deadline = Instant::now() + MAX_STREAM;
    let state = (caller, pool, table, cursor, Vec::<Event>::new());
    let stream = futures_util::stream::unfold(state, move |s| async move {
        let (caller, pool, table, mut cursor, mut queue) = s;
        loop {
            if let Some(ev) = queue.pop() {
                return Some((
                    Ok::<_, std::convert::Infallible>(ev),
                    (caller, pool, table, cursor, queue),
                ));
            }
            if Instant::now() >= deadline {
                return None;
            }
            let res = with_caller!(&caller, |ctx| realtime::changes(
                &pool, ctx, &table, cursor, BATCH, deletes
            )
            .await);
            match res {
                Ok(batch) => {
                    let more = batch.cursor > cursor;
                    cursor = batch.cursor;
                    // The queue is consumed from the end, so it is filled in reverse order.
                    queue = batch.changes.iter().rev().map(event).collect();
                    if !more {
                        tokio::time::sleep(POLL).await;
                    }
                }
                Err(e) => {
                    // Table dropped, grant revoked, etc.: the stream ends and the client retries.
                    tracing::info!(error = %e, "realtime stream closed");
                    return None;
                }
            }
        }
    });
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response())
}

fn event(c: &realtime::Change) -> Event {
    let pk = serde_json::Value::String(c.pk.clone());
    let data = match &c.record {
        Some(r) => format!("{{\"pk\":{pk},\"record\":{r}}}"),
        None => format!("{{\"pk\":{pk},\"record\":null}}"),
    };
    Event::default()
        .id(c.id.to_string())
        .event(c.op.to_ascii_lowercase())
        .data(data)
}
