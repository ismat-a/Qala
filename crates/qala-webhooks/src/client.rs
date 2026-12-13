use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, header};
use http_body_util::Full;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;

use crate::net::{UrlError, is_global, validate_url};

/// The whole request (connect + response headers) must finish within this time.
pub const TIMEOUT: Duration = Duration::from_secs(10);
const USER_AGENT: &str = concat!("Qala-Webhooks/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error(transparent)]
    Url(#[from] UrlError),
    #[error("could not build request")]
    Request,
    #[error("timed out ({}s)", TIMEOUT.as_secs())]
    Timeout,
    #[error("connection: {0}")]
    Connect(String),
    #[error("response body too large or unreadable")]
    Body,
}

/// A [`Client::fetch`] request.
#[derive(Debug)]
pub struct Fetch<'a> {
    pub method: http::Method,
    pub url: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    /// (content-type, body)
    pub body: Option<(&'a str, Vec<u8>)>,
    /// Error if the body exceeds this many bytes.
    pub max_body: usize,
}

/// Name resolution: non-public addresses are filtered out; error if none are left.
/// Since we connect to the resolved address, this also protects against DNS rebinding.
#[derive(Debug, Clone)]
struct GuardedResolver {
    allow_private: bool,
}

impl tower_service::Service<Name> for GuardedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let allow_private = self.allow_private;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| allow_private || is_global(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(std::io::Error::other(
                    "name resolves only to local / private addresses",
                ));
            }
            Ok(addrs.into_iter())
        })
    }
}

/// Webhook HTTP client.
#[derive(Clone)]
pub struct Client {
    inner: HyperClient<HttpsConnector<HttpConnector<GuardedResolver>>, Full<Bytes>>,
    allow_private: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("allow_private", &self.allow_private)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// `allow_private`: allow http and local addresses (development / tests only).
    pub fn new(allow_private: bool) -> Self {
        let mut http = HttpConnector::new_with_resolver(GuardedResolver { allow_private });
        http.enforce_http(false);
        http.set_connect_timeout(Some(TIMEOUT));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocols")
            .with_root_certificates(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth();
        let builder = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls);
        let https = if allow_private {
            builder.https_or_http()
        } else {
            builder.https_only()
        }
        .enable_http1()
        .wrap_connector(http);
        let inner = HyperClient::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(4)
            .build(https);
        Self {
            inner,
            allow_private,
        }
    }

    pub fn allow_private(&self) -> bool {
        self.allow_private
    }

    /// POSTs the JSON body; returns the response status code (redirects are not followed).
    pub async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> Result<u16, SendError> {
        let uri = validate_url(url, self.allow_private)?;
        let mut req = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, USER_AGENT);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let req = req
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| SendError::Request)?;
        match tokio::time::timeout(TIMEOUT, self.inner.request(req)).await {
            Err(_) => Err(SendError::Timeout),
            Ok(Err(e)) => Err(SendError::Connect(error_chain(&e))),
            // The body is not read; the connection is dropped.
            Ok(Ok(resp)) => Ok(resp.status().as_u16()),
        }
    }
}

impl Client {
    /// Generic request: same SSRF protections and time limit; the response body is read up to
    /// `max_body`. Redirects are not followed (for OAuth token / userinfo endpoints).
    pub async fn fetch(&self, f: Fetch<'_>) -> Result<(u16, Bytes), SendError> {
        use http_body_util::BodyExt;
        let uri = validate_url(f.url, self.allow_private)?;
        let mut req = Request::builder()
            .method(f.method)
            .uri(uri)
            .header(header::USER_AGENT, USER_AGENT);
        for (k, v) in f.headers {
            req = req.header(*k, *v);
        }
        let body = match f.body {
            Some((ctype, b)) => {
                req = req.header(header::CONTENT_TYPE, ctype);
                Bytes::from(b)
            }
            None => Bytes::new(),
        };
        let req = req.body(Full::new(body)).map_err(|_| SendError::Request)?;
        let work = async {
            let resp = self
                .inner
                .request(req)
                .await
                .map_err(|e| SendError::Connect(error_chain(&e)))?;
            let status = resp.status().as_u16();
            let limited = http_body_util::Limited::new(resp.into_body(), f.max_body);
            let bytes = limited
                .collect()
                .await
                .map_err(|_| SendError::Body)?
                .to_bytes();
            Ok((status, bytes))
        };
        tokio::time::timeout(TIMEOUT, work)
            .await
            .map_err(|_| SendError::Timeout)?
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower_service::Service;

    #[tokio::test]
    async fn resolver_drops_local_addresses() {
        let name: Name = "localhost".parse().unwrap();
        let mut strict = GuardedResolver {
            allow_private: false,
        };
        assert!(strict.call(name.clone()).await.is_err());
        let mut dev = GuardedResolver {
            allow_private: true,
        };
        assert!(dev.call(name).await.unwrap().all(|a| a.ip().is_loopback()));
    }
}
