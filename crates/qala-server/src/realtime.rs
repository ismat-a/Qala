//! Realtime (Faz 5, ilk dilim): `GET /p/{id}/v1/realtime/{tablo}`, Server-Sent Events.
//!
//! Kimlik Data API ile aynı (`apikey` + isteğe bağlı Bearer); satırlar dinleyicinin rolüyle,
//! RLS altında okunur (`qala_db::realtime`). Olay: `id` günlük kimliği, `event` `insert` /
//! `update` / `delete`, `data` `{"pk", "record"}`. Kopan istemci `Last-Event-ID` başlığıyla (veya
//! `?after=`) kaldığı yerden devam eder; ikisi de yoksa yalnızca yeni değişiklikler gelir.
//!
//! shortcut: dinleyici başına saniyede bir kısa sorgu (yoklama). NOTIFY ile yayma ve
//! kanal yetkilendirmesi sonraki dilimde. Akış en çok `MAX_STREAM` sürer; token iptali en geç
//! o zaman etkili olur, istemci yeniden bağlanır.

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
                .map_err(|_| ApiError::InvalidInput("Last-Event-ID sayı olmalı".into()))
        })
        .transpose()?;
    // Tablo denetimi (404 / 400) akış başlamadan yapılır.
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
                    // Kuyruk sondan tüketilir: ters sırada doldurulur.
                    queue = batch.changes.iter().rev().map(event).collect();
                    if !more {
                        tokio::time::sleep(POLL).await;
                    }
                }
                Err(e) => {
                    // Tablo kaldırıldı, yetki geri alındı vb.: akış biter, istemci yeniden dener.
                    tracing::info!(error = %e, "realtime akışı kapandı");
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
