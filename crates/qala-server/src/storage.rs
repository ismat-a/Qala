//! Storage (Phase 5, first slice): files in buckets, on local disk.
//!
//! - `PUT    /p/{id}/v1/storage/{bucket}/{*name}`: upload (409 if it exists; no overwrite)
//! - `GET    /p/{id}/v1/storage/{bucket}/{*name}`: download
//! - `DELETE /p/{id}/v1/storage/{bucket}/{*name}`: delete
//! - `GET    /p/{id}/v1/storage/{bucket}?prefix=&limit=&offset=`: list
//!
//! Access is the same as the Data API: `apikey` + optional Bearer (`Caller`); the rules are the
//! RLS policies on `storage.objects`. The file lives at `QALA_STORAGE_DIR/<project>/<object id>`;
//! the name is never written to disk (no path injection). An upload first streams to a temporary
//! file (size limit and sha256 happen here), the record is inserted with the caller's role, the
//! file is moved into place, then commit. If a scanner is attached (`Storage::with_scanner`), the
//! file is scanned before the record (`crate::scan`). Single node only; S3 and multi-node
//! storage come in a later slice.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use qala_auth::Auth;
use qala_db::storage::{self, NewObject};
use qala_types::{ApiError, ProjectId};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use crate::scan::{Verdict, VirusScanner};
use crate::{ApiResult, Caller, json_text, rest_key};

/// Maximum size of a single file when the bucket sets no limit.
pub const DEFAULT_MAX_BYTES: u64 = 50 * 1024 * 1024;
const MAX_NAME_BYTES: usize = 1024;
const MAX_LIST: i64 = 1000;
const READ_CHUNK: usize = 64 * 1024;

/// Disk storage.
#[derive(Debug, Clone)]
pub struct Storage {
    dir: PathBuf,
    max_bytes: u64,
    scanner: Option<Arc<dyn VirusScanner>>,
}

impl Storage {
    /// `dir` is created on the first upload if it does not exist.
    pub fn new(dir: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self {
            dir: dir.into(),
            max_bytes,
            scanner: None,
        }
    }

    /// Scans every upload before the record is written; `422` if malicious, `503` if the scanner
    /// is unreachable.
    pub fn with_scanner(mut self, scanner: Arc<dyn VirusScanner>) -> Self {
        self.scanner = Some(scanner);
        self
    }

    async fn scan(&self, project: ProjectId, bucket: &str, file: &FsPath) -> ApiResult<()> {
        let Some(s) = &self.scanner else {
            return Ok(());
        };
        match s.scan(file).await {
            Ok(Verdict::Clean) => Ok(()),
            Ok(Verdict::Infected(sig)) => {
                // Audit: project, bucket and signature; the object name comes from the client,
                // so it is not logged.
                tracing::warn!(
                    target: "qala::audit",
                    project = project.get(),
                    bucket,
                    scanner = s.name(),
                    signature = %sig,
                    "rejected malicious file upload"
                );
                Err(ApiError::Unprocessable("file contains malicious content".into()).into())
            }
            Err(e) => {
                tracing::error!(project = project.get(), scanner = s.name(), error = %e, "scan failed");
                Err(ApiError::Unavailable {
                    retry_after_secs: 30,
                }
                .into())
            }
        }
    }

    fn project_dir(&self, project: ProjectId) -> PathBuf {
        self.dir.join(project.get().to_string())
    }

    pub(crate) fn object_path(&self, project: ProjectId, id: Uuid) -> PathBuf {
        self.project_dir(project).join(id.to_string())
    }
}

/// Object name: `/`-separated with no empty, `.` or `..` segment, NFC, at most 1024 bytes;
/// no NUL, backslash or control characters.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && !name.chars().any(|c| c.is_control() || c == '\\')
        && name
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
        && name.nfc().eq(name.chars())
}

/// Types that could run scripts in the browser are not shown inline; they are downloaded.
fn inline_safe(content_type: &str) -> bool {
    let base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    !(base.contains("html")
        || base.contains("xml")
        || base.contains("javascript")
        || base.contains("ecmascript")
        || base.is_empty())
}

fn content_type(headers: &HeaderMap) -> ApiResult<String> {
    let Some(v) = headers.get(header::CONTENT_TYPE) else {
        return Ok("application/octet-stream".into());
    };
    let s = v
        .to_str()
        .ok()
        .filter(|s| !s.is_empty() && s.len() <= 255 && s.contains('/'))
        .ok_or_else(|| ApiError::InvalidInput("invalid content-type".into()))?;
    Ok(s.to_owned())
}

fn storage_of(st: &Option<Arc<Storage>>) -> ApiResult<&Storage> {
    // If storage is not configured, the endpoint does not exist.
    Ok(st.as_deref().ok_or(ApiError::NotFound)?)
}

fn check(bucket: &str, name: &str) -> ApiResult<()> {
    let bucket_ok = !bucket.is_empty()
        && bucket.len() <= 63
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    if !bucket_ok || !valid_name(name) {
        return Err(ApiError::InvalidInput("invalid bucket or object name".into()).into());
    }
    Ok(())
}

/// Temporary file; deleted on drop (on success it has been moved, so the delete quietly fails).
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Streams the body to a temporary file; returns (size, sha256). 413 if the limit is exceeded.
async fn spool(body: Body, tmp: &FsPath, limit: u64) -> ApiResult<(u64, Vec<u8>)> {
    let io = |e: std::io::Error| ApiError::internal(format!("could not write to storage: {e}"));
    let mut file = tokio::fs::File::create(tmp).await.map_err(io)?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut size: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ApiError::InvalidInput("cannot read request body".into()))?;
        size += chunk.len() as u64;
        if size > limit {
            return Err(ApiError::PayloadTooLarge.into());
        }
        hash.update(&chunk);
        file.write_all(&chunk).await.map_err(io)?;
    }
    file.sync_all().await.map_err(io)?;
    Ok((size, hash.finish().as_ref().to_vec()))
}

pub(crate) async fn upload(
    State(auth): State<Arc<Auth>>,
    axum::Extension(st): axum::Extension<Option<Arc<Storage>>>,
    Path((id, bucket, name)): Path<(i64, String, String)>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    let st = storage_of(&st)?;
    let key = rest_key(&auth, id, &headers).await?;
    check(&bucket, &name)?;
    let ctype = content_type(&headers)?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let b = with_caller!(&caller, |ctx| storage::bucket(&pool, ctx, &bucket).await?);
    let limit = b
        .max_bytes
        .and_then(|m| u64::try_from(m).ok())
        .map_or(st.max_bytes, |m| m.min(st.max_bytes));
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Err(ApiError::PayloadTooLarge.into());
    }

    let dir = st.project_dir(key.project);
    let io = |e: std::io::Error| ApiError::internal(format!("could not prepare storage: {e}"));
    tokio::fs::create_dir_all(dir.join(".tmp"))
        .await
        .map_err(io)?;
    let object = Uuid::now_v7();
    let tmp = TempFile(dir.join(".tmp").join(object.to_string()));
    let (size, sha256) = spool(body, &tmp.0, limit).await?;
    st.scan(key.project, &bucket, &tmp.0).await?;
    let dest = st.object_path(key.project, object);
    let new = NewObject {
        id: object,
        bucket: &bucket,
        name: &name,
        size: i64::try_from(size).map_err(|_| ApiError::PayloadTooLarge)?,
        content_type: &ctype,
        sha256: &sha256,
    };
    let place = || std::fs::rename(&tmp.0, &dest);
    let res = with_caller!(&caller, |ctx| storage::insert(&pool, ctx, &new, place)
        .await);
    match res {
        Ok(row) => {
            auth.relay_events_now(key.project).await;
            Ok(json_text(StatusCode::CREATED, row))
        }
        Err(e) => {
            // If the file was moved but the commit failed, do not leave it without a record.
            let _ = tokio::fs::remove_file(&dest).await;
            Err(e.into())
        }
    }
}

pub(crate) async fn download(
    State(auth): State<Arc<Auth>>,
    axum::Extension(st): axum::Extension<Option<Arc<Storage>>>,
    Path((id, bucket, name)): Path<(i64, String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let st = storage_of(&st)?;
    let key = rest_key(&auth, id, &headers).await?;
    check(&bucket, &name)?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let obj = with_caller!(&caller, |ctx| storage::get(&pool, ctx, &bucket, &name)
        .await?);
    let file = match tokio::fs::File::open(st.object_path(key.project, obj.id)).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!(object = %obj.id, "file with a record is missing on disk");
            return Err(ApiError::NotFound.into());
        }
        Err(e) => return Err(ApiError::internal(format!("could not open file: {e}")).into()),
    };
    let stream = futures_util::stream::try_unfold(file, |mut f| async move {
        let mut buf = vec![0; READ_CHUNK];
        let n = f.read(&mut buf).await?;
        if n == 0 {
            return Ok::<_, std::io::Error>(None);
        }
        buf.truncate(n);
        Ok(Some((axum::body::Bytes::from(buf), f)))
    });
    let mut res = Body::from_stream(stream).into_response();
    let h = res.headers_mut();
    let ctype = HeaderValue::from_str(&obj.content_type)
        .unwrap_or(HeaderValue::from_static("application/octet-stream"));
    if !inline_safe(&obj.content_type) {
        h.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment"),
        );
    }
    h.insert(header::CONTENT_TYPE, ctype);
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(obj.size));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if obj.public {
            "public, max-age=60"
        } else {
            "private, no-store"
        }),
    );
    Ok(res)
}

pub(crate) async fn remove(
    State(auth): State<Arc<Auth>>,
    axum::Extension(st): axum::Extension<Option<Arc<Storage>>>,
    Path((id, bucket, name)): Path<(i64, String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let st = storage_of(&st)?;
    let key = rest_key(&auth, id, &headers).await?;
    check(&bucket, &name)?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let obj = with_caller!(&caller, |ctx| storage::delete(&pool, ctx, &bucket, &name)
        .await?);
    if let Err(e) = tokio::fs::remove_file(st.object_path(key.project, obj)).await
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(object = %obj, error = %e, "could not remove a deleted object's file");
    }
    auth.relay_events_now(key.project).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListQuery {
    #[serde(default)]
    prefix: String,
    limit: Option<i64>,
    offset: Option<i64>,
}

pub(crate) async fn list(
    State(auth): State<Arc<Auth>>,
    axum::Extension(st): axum::Extension<Option<Arc<Storage>>>,
    Path((id, bucket)): Path<(i64, String)>,
    Query(q): Query<ListQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    storage_of(&st)?;
    let key = rest_key(&auth, id, &headers).await?;
    check(&bucket, "x")?;
    let limit = q.limit.unwrap_or(100).clamp(1, MAX_LIST);
    let offset = q.offset.unwrap_or(0).max(0);
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let rows = with_caller!(&caller, |ctx| storage::list(
        &pool, ctx, &bucket, &q.prefix, limit, offset
    )
    .await?);
    Ok(json_text(StatusCode::OK, rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        for ok in ["a", "avatars/u1.png", "çay/ünlü.txt", "a.b/c..d"] {
            assert!(valid_name(ok), "{ok}");
        }
        let long = "a".repeat(1025);
        let nfd = "c\u{0327}ay";
        for bad in [
            "", "/a", "a/", "a//b", "../x", "a/../b", "./a", "a\\b", "a\0b", "a\nb", nfd, &long,
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn scriptable_types_download_as_attachment() {
        for t in [
            "text/html",
            "image/svg+xml",
            "application/javascript",
            "TEXT/HTML; charset=utf-8",
        ] {
            assert!(!inline_safe(t), "{t}");
        }
        for t in ["image/png", "text/plain", "application/pdf"] {
            assert!(inline_safe(t), "{t}");
        }
    }
}
