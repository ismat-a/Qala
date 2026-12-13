//! Storage: files in buckets, on local disk or in an S3-compatible bucket.
//!
//! - `PUT    /p/{id}/v1/storage/{bucket}/{*name}`: upload (409 if it exists; no overwrite)
//! - `GET    /p/{id}/v1/storage/{bucket}/{*name}`: download
//! - `DELETE /p/{id}/v1/storage/{bucket}/{*name}`: delete
//! - `GET    /p/{id}/v1/storage/{bucket}?prefix=&limit=&offset=`: list
//! - `POST   /p/{id}/v1/storage-url/{bucket}/{*name}`: signed download link (`{"expires_in"}`)
//! - `GET    /p/{id}/v1/storage-url/{bucket}/{*name}?t=&kid=&sig=`: download with a signed link,
//!   no key needed
//!
//! Access is the same as the Data API: `apikey` + optional Bearer (`Caller`); the rules are the
//! RLS policies on `storage.objects`. The file is kept under the key `<project>/<object id>`
//! ([`qala_storage::Blobs`]); the name is never part of a path or key. An upload first streams to
//! a temporary file (size limit and sha256 happen here); if a scanner is attached
//! (`Storage::with_scanner`), the file is scanned; then the file is stored, and the record is
//! inserted with the caller's role. If the insert fails, the stored file is deleted.
//!
//! A signed link carries the object id, type, size and expiry, signed with a key derived from
//! the active master key (per project). It names one version of the object: after a delete or
//! replace the link stops working. Rotating the master key ends all links.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::StreamExt;
use qala_auth::Auth;
use qala_db::storage::{self, NewObject};
use qala_storage::{Blobs, object_key};
use qala_types::{ApiError, ProjectId};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use crate::scan::{Verdict, VirusScanner};
use crate::{ApiResult, Caller, json_text, rest_key};

/// Maximum size of a single file when the bucket sets no limit.
pub const DEFAULT_MAX_BYTES: u64 = 50 * 1024 * 1024;
const MAX_NAME_BYTES: usize = 1024;
const MAX_LIST: i64 = 1000;
/// Signed link lifetime: default and maximum (seconds).
const URL_DEFAULT_SECS: u64 = 3600;
const URL_MAX_SECS: u64 = 7 * 24 * 3600;

/// Storage settings and backend.
#[derive(Debug, Clone)]
pub struct Storage {
    blobs: Blobs,
    max_bytes: u64,
    scanner: Option<Arc<dyn VirusScanner>>,
}

impl Storage {
    /// Files on local disk under `dir` (created on the first upload if it does not exist).
    pub fn new(dir: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self::with_blobs(Blobs::Disk(dir.into()), max_bytes)
    }

    /// Any backend (disk or S3).
    pub fn with_blobs(blobs: Blobs, max_bytes: u64) -> Self {
        Self {
            blobs,
            max_bytes,
            scanner: None,
        }
    }

    pub fn blobs(&self) -> &Blobs {
        &self.blobs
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

    /// Deletes stored files of objects whose records are gone; errors are only logged.
    pub(crate) async fn remove_files(&self, project: ProjectId, objects: &[Uuid]) {
        for obj in objects {
            if let Err(e) = self.blobs.delete(&object_key(project.get(), obj)).await {
                tracing::warn!(object = %obj, error = %e, "could not remove a deleted object's file");
            }
        }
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

    let spool_dir = st
        .blobs
        .spool_dir()
        .await
        .map_err(|e| ApiError::internal(format!("could not prepare storage: {e}")))?;
    let object = Uuid::now_v7();
    let tmp = TempFile(spool_dir.join(format!("{}-{object}", key.project.get())));
    let (size, sha256) = spool(body, &tmp.0, limit).await?;
    st.scan(key.project, &bucket, &tmp.0).await?;
    let blob = object_key(key.project.get(), object);
    let new = NewObject {
        id: object,
        bucket: &bucket,
        name: &name,
        size: i64::try_from(size).map_err(|_| ApiError::PayloadTooLarge)?,
        content_type: &ctype,
        sha256: &sha256,
    };
    st.blobs.put_file(&blob, &tmp.0).await.map_err(|e| {
        tracing::error!(object = %object, error = %e, "could not store file");
        ApiError::Unavailable {
            retry_after_secs: 5,
        }
    })?;
    let res = with_caller!(&caller, |ctx| storage::insert(&pool, ctx, &new, || Ok(()))
        .await);
    match res {
        Ok(row) => {
            auth.relay_events_now(key.project).await;
            Ok(json_text(StatusCode::CREATED, row))
        }
        Err(e) => {
            // No record (RLS, name taken...): do not leave the file behind.
            if let Err(e) = st.blobs.delete(&blob).await {
                tracing::warn!(object = %object, error = %e, "could not remove an unrecorded file");
            }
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
    let cache = if obj.public {
        "public, max-age=60"
    } else {
        "private, no-store"
    };
    serve(
        st,
        key.project,
        obj.id,
        &obj.content_type,
        Some(obj.size),
        cache,
    )
    .await
}

/// Streams a stored file with headers that keep a browser from running it.
async fn serve(
    st: &Storage,
    project: ProjectId,
    object: Uuid,
    content_type: &str,
    size: Option<i64>,
    cache: &'static str,
) -> ApiResult<Response> {
    let stream = match st.blobs.get(&object_key(project.get(), object)).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            tracing::warn!(object = %object, "file with a record is missing from storage");
            return Err(ApiError::NotFound.into());
        }
        Err(e) => {
            tracing::error!(object = %object, error = %e, "could not read file");
            return Err(ApiError::Unavailable {
                retry_after_secs: 5,
            }
            .into());
        }
    };
    let mut res = Body::from_stream(stream).into_response();
    let h = res.headers_mut();
    let ctype = HeaderValue::from_str(content_type)
        .unwrap_or(HeaderValue::from_static("application/octet-stream"));
    if !inline_safe(content_type) {
        h.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment"),
        );
    }
    h.insert(header::CONTENT_TYPE, ctype);
    if let Some(n) = size {
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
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
    st.remove_files(key.project, &[obj]).await;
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

/// The signed part of a link.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct UrlToken {
    /// Object id.
    o: Uuid,
    /// Content type.
    ct: String,
    /// Size in bytes.
    n: i64,
    /// Expiry, Unix seconds.
    exp: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn url_mac_key(key: &qala_db::MasterKey, project: ProjectId) -> ring::hmac::Key {
    key.mac_key(format!("storage-url\n{}", project.get()).as_bytes())
}

fn url_message(bucket: &str, name: &str, token: &str) -> Vec<u8> {
    format!("{bucket}\n{name}\n{token}").into_bytes()
}

/// `(t, sig)` for a link.
fn sign_url(
    key: &qala_db::MasterKey,
    project: ProjectId,
    bucket: &str,
    name: &str,
    token: &UrlToken,
) -> (String, String) {
    let t = URL_SAFE_NO_PAD.encode(serde_json::to_vec(token).unwrap_or_default());
    let sig = ring::hmac::sign(&url_mac_key(key, project), &url_message(bucket, name, &t));
    (t, URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

/// The token if the signature is valid and the link has not expired.
fn verify_url(
    keys: &qala_db::MasterKeys,
    project: ProjectId,
    bucket: &str,
    name: &str,
    q: &SignedQuery,
    now: u64,
) -> Option<UrlToken> {
    let key = keys.get(q.kid)?;
    let sig = URL_SAFE_NO_PAD.decode(&q.sig).ok()?;
    ring::hmac::verify(
        &url_mac_key(key, project),
        &url_message(bucket, name, &q.t),
        &sig,
    )
    .ok()?;
    let token: UrlToken = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&q.t).ok()?).ok()?;
    (token.exp > now).then_some(token)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UrlRequest {
    expires_in: Option<u64>,
}

#[derive(Debug, Serialize)]
struct SignedUrl {
    /// Relative to the server address.
    url: String,
    expires_at: u64,
}

pub(crate) async fn create_url(
    State(auth): State<Arc<Auth>>,
    axum::Extension(st): axum::Extension<Option<Arc<Storage>>>,
    Path((id, bucket, name)): Path<(i64, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    storage_of(&st)?;
    let key = rest_key(&auth, id, &headers).await?;
    check(&bucket, &name)?;
    let req: UrlRequest = if body.iter().all(u8::is_ascii_whitespace) {
        UrlRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::InvalidInput("body must be {\"expires_in\"?}".into()))?
    };
    let secs = req.expires_in.unwrap_or(URL_DEFAULT_SECS);
    if !(1..=URL_MAX_SECS).contains(&secs) {
        return Err(ApiError::InvalidInput(
            "expires_in must be between 1 and 604800 seconds (7 days)".into(),
        )
        .into());
    }
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    // Only a caller who can read the object can share it.
    let obj = with_caller!(&caller, |ctx| storage::get(&pool, ctx, &bucket, &name)
        .await?);
    let exp = now_secs() + secs;
    let token = UrlToken {
        o: obj.id,
        ct: obj.content_type,
        n: obj.size,
        exp,
    };
    let mk = auth.master_keys().active();
    let (t, sig) = sign_url(mk, key.project, &bucket, &name, &token);
    let url = format!(
        "/p/{}/v1/storage-url/{bucket}{}?t={t}&kid={}&sig={sig}",
        key.project.get(),
        qala_storage::sigv4::encode_path(&name),
        mk.id()
    );
    let out = serde_json::to_string(&SignedUrl {
        url,
        expires_at: exp,
    })
    .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(json_text(StatusCode::OK, out))
}

#[derive(Debug, Deserialize)]
pub(crate) struct SignedQuery {
    t: String,
    kid: i16,
    sig: String,
}

pub(crate) async fn signed_download(
    State(auth): State<Arc<Auth>>,
    axum::Extension(st): axum::Extension<Option<Arc<Storage>>>,
    Path((id, bucket, name)): Path<(i64, String, String)>,
    Query(q): Query<SignedQuery>,
) -> ApiResult<Response> {
    let st = storage_of(&st)?;
    let project = ProjectId::new(id).ok_or(ApiError::NotFound)?;
    check(&bucket, &name)?;
    let token = verify_url(auth.master_keys(), project, &bucket, &name, &q, now_secs())
        .ok_or(ApiError::Forbidden)?;
    auth.admit_rest(project)?;
    serve(
        st,
        project,
        token.o,
        &token.ct,
        Some(token.n),
        "private, no-store",
    )
    .await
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
    fn signed_links_check_signature_scope_and_expiry() {
        let mk = qala_db::MasterKey::from_bytes(1, &[7; 32]);
        let other = qala_db::MasterKey::from_bytes(2, &[9; 32]);
        let keys = qala_db::MasterKeys::new(vec![
            qala_db::MasterKey::from_bytes(1, &[7; 32]),
            qala_db::MasterKey::from_bytes(2, &[9; 32]),
        ])
        .unwrap();
        let p = ProjectId::new(5).unwrap();
        let token = UrlToken {
            o: Uuid::now_v7(),
            ct: "image/png".into(),
            n: 10,
            exp: 1000,
        };
        let (t, sig) = sign_url(&mk, p, "b", "a/x.png", &token);
        let q = |t: &str, kid: i16, sig: &str| SignedQuery {
            t: t.into(),
            kid,
            sig: sig.into(),
        };
        assert_eq!(
            verify_url(&keys, p, "b", "a/x.png", &q(&t, 1, &sig), 999),
            Some(token)
        );
        // Expired, another project / bucket / name, wrong key id, changed token.
        assert!(verify_url(&keys, p, "b", "a/x.png", &q(&t, 1, &sig), 1000).is_none());
        let p6 = ProjectId::new(6).unwrap();
        assert!(verify_url(&keys, p6, "b", "a/x.png", &q(&t, 1, &sig), 0).is_none());
        assert!(verify_url(&keys, p, "c", "a/x.png", &q(&t, 1, &sig), 0).is_none());
        assert!(verify_url(&keys, p, "b", "a/y.png", &q(&t, 1, &sig), 0).is_none());
        assert!(verify_url(&keys, p, "b", "a/x.png", &q(&t, 2, &sig), 0).is_none());
        assert!(verify_url(&keys, p, "b", "a/x.png", &q(&t, 3, &sig), 0).is_none());
        let (t2, _) = sign_url(
            &other,
            p,
            "b",
            "a/x.png",
            &UrlToken {
                exp: 5000,
                ..verify_url(&keys, p, "b", "a/x.png", &q(&t, 1, &sig), 0).unwrap()
            },
        );
        assert!(verify_url(&keys, p, "b", "a/x.png", &q(&t2, 1, &sig), 0).is_none());
        assert!(verify_url(&keys, p, "b", "a/x.png", &q("%%", 1, "%%"), 0).is_none());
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
