//! A small S3 client: enough for Storage files and backups (put, get, delete, copy, list).
//! Works with AWS S3 and S3-compatible servers (MinIO, Cloudflare R2, Backblaze B2, Garage...).
//! Requests are signed with SigV4; bodies are streamed and not hashed (`UNSIGNED-PAYLOAD`).

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::io::AsyncReadExt;

use crate::sigv4::{self, Credentials, Signable};
use crate::{ByteStream, Error, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time limit for a request without a large body (until the response headers for a download).
const SHORT_TIMEOUT: Duration = Duration::from_secs(60);
/// Time limit for an upload.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const READ_CHUNK: usize = 64 * 1024;

type Body = BoxBody<Bytes, std::io::Error>;

/// Connection settings.
#[derive(Debug, Clone)]
pub struct S3Config {
    /// `https://s3.eu-central-1.amazonaws.com`, `http://localhost:9000`...
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Prepended to every key (`qala/` style; may be empty).
    pub prefix: String,
    pub credentials: Credentials,
    /// `true`: `endpoint/bucket/key` (MinIO and most compatible servers); `false`:
    /// `bucket.endpoint/key` (AWS virtual-hosted style).
    pub path_style: bool,
}

/// S3 client for one bucket.
pub struct S3 {
    cfg: S3Config,
    scheme: String,
    /// `host[:port]` of the requests (with the bucket for virtual-hosted style).
    authority: String,
    /// Path before the key: `/bucket` (path style) or empty.
    base_path: String,
    client: Client<HttpsConnector<HttpConnector>, Body>,
}

impl std::fmt::Debug for S3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3")
            .field("endpoint", &self.cfg.endpoint)
            .field("bucket", &self.cfg.bucket)
            .field("prefix", &self.cfg.prefix)
            .finish_non_exhaustive()
    }
}

/// One entry of [`S3::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Key relative to the configured prefix.
    pub key: String,
    pub size: u64,
}

impl S3 {
    pub fn new(cfg: S3Config) -> Result<Arc<Self>> {
        let uri: Uri = cfg
            .endpoint
            .trim_end_matches('/')
            .parse()
            .map_err(|_| Error::Config("S3 endpoint is not a URL".into()))?;
        let scheme = uri.scheme_str().unwrap_or("").to_owned();
        if scheme != "https" && scheme != "http" {
            return Err(Error::Config("S3 endpoint must start with https://".into()));
        }
        let host = uri
            .authority()
            .ok_or_else(|| Error::Config("S3 endpoint has no host".into()))?
            .as_str()
            .to_owned();
        if uri.path() != "/" && !uri.path().is_empty() {
            return Err(Error::Config("S3 endpoint must not have a path".into()));
        }
        let bucket_ok = (3..=63).contains(&cfg.bucket.len())
            && cfg
                .bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b));
        if !bucket_ok {
            return Err(Error::Config("invalid S3 bucket name".into()));
        }
        if cfg.region.is_empty() {
            return Err(Error::Config("S3 region is empty".into()));
        }
        let (authority, base_path) = if cfg.path_style {
            (host, format!("/{}", cfg.bucket))
        } else {
            (format!("{}.{host}", cfg.bucket), String::new())
        };

        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Config(format!("TLS: {e}")))?
            .with_root_certificates(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8)
            .build(https);
        Ok(Arc::new(Self {
            cfg,
            scheme,
            authority,
            base_path,
            client,
        }))
    }

    pub fn config(&self) -> &S3Config {
        &self.cfg
    }

    fn full_key(&self, key: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        if p.is_empty() {
            key.to_owned()
        } else {
            format!("{p}/{key}")
        }
    }

    fn object_path(&self, key: &str) -> String {
        format!(
            "{}{}",
            self.base_path,
            sigv4::encode_path(&self.full_key(key))
        )
    }

    /// Builds and signs a request. `extra` headers are signed too.
    fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        extra: &[(&str, String)],
        body: Body,
    ) -> Result<Request<Body>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Config("system clock is before 1970".into()))?
            .as_secs();
        let date = sigv4::amz_date(now);
        let mut headers: Vec<(&str, &str)> = vec![
            ("host", &self.authority),
            ("x-amz-content-sha256", sigv4::UNSIGNED_PAYLOAD),
            ("x-amz-date", &date),
        ];
        headers.extend(extra.iter().map(|(k, v)| (*k, v.as_str())));
        let auth = sigv4::authorization(
            &self.cfg.credentials,
            &self.cfg.region,
            &date,
            &Signable {
                method: method.as_str(),
                path,
                query,
                headers: &headers,
                payload_sha256: sigv4::UNSIGNED_PAYLOAD,
            },
        );
        let mut qs = String::new();
        for (i, (k, v)) in query.iter().enumerate() {
            qs.push(if i == 0 { '?' } else { '&' });
            qs.push_str(&sigv4::encode_query(k));
            qs.push('=');
            qs.push_str(&sigv4::encode_query(v));
        }
        let uri = format!("{}://{}{path}{qs}", self.scheme, self.authority);
        let mut req = Request::builder().method(method).uri(uri);
        for (k, v) in &headers {
            if *k != "host" {
                req = req.header(*k, *v);
            }
        }
        req = req.header(http::header::AUTHORIZATION, auth);
        req.body(body)
            .map_err(|e| Error::Http(format!("could not build request: {e}")))
    }

    async fn send(
        &self,
        req: Request<Body>,
        limit: Duration,
    ) -> Result<http::Response<hyper::body::Incoming>> {
        match tokio::time::timeout(limit, self.client.request(req)).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(Error::Http(format!("S3 request failed: {e}"))),
            Err(_) => Err(Error::Http("S3 request timed out".into())),
        }
    }

    /// Reads a small response body (errors, listings) with a size limit.
    async fn text(res: http::Response<hyper::body::Incoming>) -> Result<(StatusCode, String)> {
        let status = res.status();
        let body = tokio::time::timeout(
            SHORT_TIMEOUT,
            http_body_util::Limited::new(res.into_body(), 8 << 20).collect(),
        )
        .await
        .map_err(|_| Error::Http("S3 response timed out".into()))?
        .map_err(|e| Error::Http(format!("could not read S3 response: {e}")))?
        .to_bytes();
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    async fn fail(res: http::Response<hyper::body::Incoming>) -> Error {
        match Self::text(res).await {
            Ok((status, body)) => Error::Status {
                status: status.as_u16(),
                code: xml_value(&body, "Code").unwrap_or_default(),
            },
            Err(e) => e,
        }
    }

    /// Uploads `file` as `key` (overwrites).
    pub async fn put_file(&self, key: &str, file: &Path) -> Result<()> {
        let f = tokio::fs::File::open(file).await?;
        let len = f.metadata().await?.len();
        let stream = futures_util::stream::try_unfold(f, |mut f| async move {
            let mut buf = vec![0; READ_CHUNK];
            let n = f.read(&mut buf).await?;
            if n == 0 {
                return Ok::<_, std::io::Error>(None);
            }
            buf.truncate(n);
            Ok(Some((Frame::data(Bytes::from(buf)), f)))
        });
        let body = BoxBody::new(StreamBody::new(stream));
        self.put(key, body, len, UPLOAD_TIMEOUT).await
    }

    /// Uploads a small value as `key` (overwrites).
    pub async fn put_bytes(&self, key: &str, data: Bytes) -> Result<()> {
        let len = data.len() as u64;
        let body = BoxBody::new(Full::new(data).map_err(|never| match never {}));
        self.put(key, body, len, SHORT_TIMEOUT).await
    }

    async fn put(&self, key: &str, body: Body, len: u64, limit: Duration) -> Result<()> {
        let path = self.object_path(key);
        let mut req = self.request(Method::PUT, &path, &[], &[], body)?;
        req.headers_mut()
            .insert(http::header::CONTENT_LENGTH, http::HeaderValue::from(len));
        let res = self.send(req, limit).await?;
        if res.status().is_success() {
            Ok(())
        } else {
            Err(Self::fail(res).await)
        }
    }

    /// Downloads `key`; `None` if it does not exist.
    pub async fn get(&self, key: &str) -> Result<Option<ByteStream>> {
        let path = self.object_path(key);
        let req = self.request(Method::GET, &path, &[], &[], empty())?;
        let res = self.send(req, SHORT_TIMEOUT).await?;
        match res.status() {
            s if s.is_success() => {
                let stream = res
                    .into_body()
                    .into_data_stream()
                    .map_err(|e| std::io::Error::other(format!("S3 download failed: {e}")));
                Ok(Some(stream.boxed()))
            }
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(Self::fail(res).await),
        }
    }

    /// Deletes `key`; a missing key is not an error.
    pub async fn delete(&self, key: &str) -> Result<()> {
        let path = self.object_path(key);
        let req = self.request(Method::DELETE, &path, &[], &[], empty())?;
        let res = self.send(req, SHORT_TIMEOUT).await?;
        if res.status().is_success() || res.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(Self::fail(res).await)
        }
    }

    /// Server-side copy inside the bucket (objects up to 5 GB).
    pub async fn copy(&self, from: &str, to: &str) -> Result<()> {
        let source = format!(
            "/{}{}",
            self.cfg.bucket,
            sigv4::encode_path(&self.full_key(from))
        );
        let path = self.object_path(to);
        let req = self.request(
            Method::PUT,
            &path,
            &[],
            &[("x-amz-copy-source", source)],
            empty(),
        )?;
        let res = self.send(req, UPLOAD_TIMEOUT).await?;
        // S3 can answer 200 with an error in the body when a copy fails part way.
        let (status, body) = Self::text(res).await?;
        if status.is_success() && !body.contains("<Error>") {
            Ok(())
        } else {
            Err(Error::Status {
                status: status.as_u16(),
                code: xml_value(&body, "Code").unwrap_or_default(),
            })
        }
    }

    /// Keys under `prefix` (relative to the configured prefix), in key order.
    pub async fn list(&self, prefix: &str) -> Result<Vec<Listed>> {
        let full = self.full_key(prefix);
        let strip = self.full_key("");
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2"), ("prefix", full.as_str())];
            if let Some(t) = &token {
                query.push(("continuation-token", t));
            }
            query.sort();
            let path = if self.base_path.is_empty() {
                "/".to_owned()
            } else {
                self.base_path.clone()
            };
            let req = self.request(Method::GET, &path, &query, &[], empty())?;
            let res = self.send(req, SHORT_TIMEOUT).await?;
            let (status, body) = Self::text(res).await?;
            if !status.is_success() {
                return Err(Error::Status {
                    status: status.as_u16(),
                    code: xml_value(&body, "Code").unwrap_or_default(),
                });
            }
            for item in body.split("<Contents>").skip(1) {
                let (Some(key), Some(size)) = (xml_value(item, "Key"), xml_value(item, "Size"))
                else {
                    continue;
                };
                let key = xml_unescape(&key);
                let Some(rel) = key.strip_prefix(&strip) else {
                    continue;
                };
                out.push(Listed {
                    key: rel.to_owned(),
                    size: size.parse().unwrap_or(0),
                });
            }
            if xml_value(&body, "IsTruncated").as_deref() == Some("true") {
                token = xml_value(&body, "NextContinuationToken").map(|t| xml_unescape(&t));
                if token.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(out)
    }
}

fn empty() -> Body {
    BoxBody::new(Empty::new().map_err(|never| match never {}))
}

/// The text of the first `<tag>...</tag>`.
fn xml_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].to_owned())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(endpoint: &str, path_style: bool) -> S3Config {
        S3Config {
            endpoint: endpoint.into(),
            region: "us-east-1".into(),
            bucket: "files".into(),
            prefix: "qala/".into(),
            credentials: Credentials {
                access_key_id: "id".into(),
                secret_access_key: "secret".into(),
            },
            path_style,
        }
    }

    #[test]
    fn builds_urls_for_both_styles() {
        let s = S3::new(cfg("http://localhost:9000", true)).unwrap();
        assert_eq!(s.authority, "localhost:9000");
        assert_eq!(s.object_path("1/a b"), "/files/qala/1/a%20b");
        let r = s
            .request(
                Method::GET,
                "/files",
                &[("list-type", "2"), ("prefix", "qala/1/")],
                &[],
                empty(),
            )
            .unwrap();
        assert_eq!(
            r.uri().to_string(),
            "http://localhost:9000/files?list-type=2&prefix=qala%2F1%2F"
        );
        assert!(
            r.headers()["authorization"]
                .to_str()
                .unwrap()
                .starts_with("AWS4-HMAC-SHA256 Credential=id/")
        );

        let v = S3::new(cfg("https://s3.eu-central-1.amazonaws.com/", false)).unwrap();
        assert_eq!(v.authority, "files.s3.eu-central-1.amazonaws.com");
        assert_eq!(v.object_path("1/x"), "/qala/1/x");

        for bad in ["ftp://x", "https://x/path", "nope"] {
            assert!(S3::new(cfg(bad, true)).is_err(), "{bad}");
        }
        let mut c = cfg("https://x", true);
        c.bucket = "Bad_Bucket".into();
        assert!(S3::new(c).is_err());
    }

    #[test]
    fn reads_listing_xml() {
        let body = "<ListBucketResult><IsTruncated>false</IsTruncated>\
            <Contents><Key>qala/1/a&amp;b</Key><Size>5</Size></Contents>\
            <Contents><Key>qala/2/c</Key><Size>7</Size></Contents></ListBucketResult>";
        assert_eq!(xml_value(body, "IsTruncated").as_deref(), Some("false"));
        let keys: Vec<_> = body
            .split("<Contents>")
            .skip(1)
            .map(|i| xml_unescape(&xml_value(i, "Key").unwrap()))
            .collect();
        assert_eq!(keys, ["qala/1/a&b", "qala/2/c"]);
        assert_eq!(
            xml_value("<Error><Code>NoSuchKey</Code></Error>", "Code").as_deref(),
            Some("NoSuchKey")
        );
    }

    /// Against a real S3-compatible server (RustFS in CI): set `QALA_TEST_S3_ENDPOINT`
    /// (`QALA_TEST_S3_ACCESS_KEY` / `QALA_TEST_S3_SECRET_KEY`, default `minioadmin`, MinIO's default). With
    /// `QALA_REQUIRE_S3=1` a missing endpoint fails the test instead of skipping it.
    #[tokio::test]
    async fn against_a_real_server() {
        let Ok(endpoint) = std::env::var("QALA_TEST_S3_ENDPOINT") else {
            assert!(
                std::env::var_os("QALA_REQUIRE_S3").is_none(),
                "QALA_REQUIRE_S3 is set but QALA_TEST_S3_ENDPOINT is not"
            );
            eprintln!("QALA_TEST_S3_ENDPOINT not set: skipping");
            return;
        };
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| "minioadmin".into());
        let prefix = format!("t-{}", uuid::Uuid::now_v7());
        let cfg = S3Config {
            endpoint,
            region: "us-east-1".into(),
            bucket: "qala-test".into(),
            prefix: prefix.clone(),
            credentials: Credentials {
                access_key_id: env("QALA_TEST_S3_ACCESS_KEY"),
                secret_access_key: env("QALA_TEST_S3_SECRET_KEY"),
            },
            path_style: true,
        };
        let s3 = S3::new(cfg.clone()).unwrap();
        let res = s3
            .send(
                s3.request(Method::PUT, "/qala-test", &[], &[], empty())
                    .unwrap(),
                SHORT_TIMEOUT,
            )
            .await
            .unwrap();
        let status = res.status();
        let (_, body) = S3::text(res).await.unwrap();
        assert!(
            status.is_success() || body.contains("BucketAlreadyOwnedByYou"),
            "create bucket: {status} {body}"
        );

        let spool = std::env::temp_dir().join(format!("qala-s3-{prefix}"));
        let blobs = crate::Blobs::s3(cfg, &spool).unwrap();
        let dir = blobs.spool_dir().await.unwrap();
        let tmp = dir.join("up");
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&tmp, &big).await.unwrap();
        blobs.put_file("1/a b ç", &tmp).await.unwrap();
        assert!(tmp.exists(), "S3 upload leaves the temporary file");
        blobs
            .put_bytes("1/small", Bytes::from_static(b"hi"))
            .await
            .unwrap();
        blobs.copy("1/a b ç", "2/copy").await.unwrap();

        let out = dir.join("down");
        assert_eq!(
            blobs.download_to("2/copy", &out).await.unwrap(),
            Some(300_000)
        );
        assert_eq!(tokio::fs::read(&out).await.unwrap(), big);
        let keys: Vec<_> = blobs.list("1").await.unwrap();
        assert_eq!(
            keys,
            vec![
                Listed {
                    key: "1/a b ç".into(),
                    size: 300_000
                },
                Listed {
                    key: "1/small".into(),
                    size: 2
                },
            ]
        );
        assert!(blobs.get("1/none").await.unwrap().is_none());
        assert!(
            blobs
                .copy("1/none", "1/x")
                .await
                .unwrap_err()
                .is_not_found()
        );
        for k in ["1/a b ç", "1/small", "2/copy", "2/copy"] {
            blobs.delete(k).await.unwrap();
        }
        assert!(blobs.list("1").await.unwrap().is_empty());

        // Wrong secret: refused, with S3's error code.
        let mut bad = s3.config().clone();
        bad.credentials.secret_access_key = "wrong".into();
        let err = S3::new(bad)
            .unwrap()
            .put_bytes("x", Bytes::new())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Status { status: 403, .. }), "{err}");
        let _ = std::fs::remove_dir_all(spool);
    }
}
