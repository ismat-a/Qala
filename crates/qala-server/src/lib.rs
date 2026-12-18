//! HTTP server: axum router and handlers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::Request;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State};
pub use axum::http::HeaderValue;
use axum::http::{HeaderMap, HeaderName, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};
use axum::{Json, Router};
use qala_auth::{Auth, Jwks, LoginResult, Metric, Session, SessionView, UserInfo, VerifiedKey};
use qala_db::rest::{self, Select};
use qala_db::vector;
use qala_db::{Anon, Authed, Ctx, Idempotency, Service};
use qala_types::{ApiError, ProjectId, RequestId};
use serde::{Deserialize, Serialize};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::timeout::TimeoutLayer;

/// Runs the router on the given listener; returns after closing connections once `shutdown`
/// completes.
pub async fn serve(
    listener: tokio::net::TcpListener,
    auth: Arc<Auth>,
    origins: Option<Vec<HeaderValue>>,
    storage: Option<Storage>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_router(listener, router_with(auth, origins, storage), shutdown).await
}

/// Runs a ready-made router (e.g. with [`with_oauth`] added) on the listener.
pub async fn serve_router(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let app = router.into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

/// Total time allowed for a request; if exceeded the request is dropped (an open transaction is
/// rolled back) and 503 is returned.
// shortcut: the response body is empty (no ApiError format) and the duration is fixed; it becomes
// configurable once the settings module lands.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Body limit for buffered request bodies (Data API, functions, MCP). Storage uploads stream and
/// have their own limit (`QALA_STORAGE_MAX_BYTES`).
pub const BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Body limit for the sign-in, sign-up and account endpoints: they only take a few short fields.
pub const AUTH_BODY_LIMIT: usize = 16 * 1024;
/// Body limit for public form submissions and form definitions.
pub const FORM_BODY_LIMIT: usize = 256 * 1024;

fn limited<S: Clone + Send + Sync + 'static>(m: MethodRouter<S>, max: usize) -> MethodRouter<S> {
    m.layer(DefaultBodyLimit::max(max))
}

fn timeout(d: Duration) -> TimeoutLayer {
    TimeoutLayer::with_status_code(StatusCode::SERVICE_UNAVAILABLE, d)
}

/// Router open to every origin (development and tests).
pub fn router(auth: Arc<Auth>) -> Router {
    router_with_origins(auth, None)
}

/// Application router; if `origins` is given, only those origins can call it from a browser.
pub fn router_with_origins(auth: Arc<Auth>, origins: Option<Vec<HeaderValue>>) -> Router {
    router_with(auth, origins, None)
}

/// Full router: without `storage`, the Storage endpoints return 404.
pub fn router_with(
    auth: Arc<Auth>,
    origins: Option<Vec<HeaderValue>>,
    storage: Option<Storage>,
) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route(
            "/p/{project}/v1/auth/email/{kind}/request",
            limited(post(email::request), AUTH_BODY_LIMIT),
        )
        .route(
            "/p/{project}/v1/auth/email/verification",
            limited(get(email::status).post(email::confirm), AUTH_BODY_LIMIT),
        )
        .route(
            "/p/{project}/v1/auth/email/recovery",
            limited(post(email::reset), AUTH_BODY_LIMIT),
        )
        .route(
            "/p/{project}/v1/auth/signup",
            limited(post(signup), AUTH_BODY_LIMIT),
        )
        .route(
            "/p/{project}/v1/auth/token",
            limited(post(token), AUTH_BODY_LIMIT),
        )
        .route(
            "/p/{project}/v1/auth/logout",
            limited(post(logout), AUTH_BODY_LIMIT),
        )
        .route(
            "/p/{project}/v1/auth/user",
            limited(get(user).put(change_password), AUTH_BODY_LIMIT),
        )
        .route("/p/{project}/v1/auth/sessions", get(sessions))
        .route("/p/{project}/v1/auth/oauth", get(oauth::list))
        .route("/p/{project}/v1/auth/oauth/{provider}", get(oauth::start))
        .route(
            "/p/{project}/v1/auth/oauth/{provider}/callback",
            get(oauth::callback),
        )
        .route("/p/{project}/v1/auth/user/export", post(privacy::export_me))
        .route("/p/{project}/v1/auth/user/forget", post(privacy::forget_me))
        .route(
            "/p/{project}/v1/auth/admin/users/{user}/export",
            get(privacy::export_user),
        )
        .route(
            "/p/{project}/v1/auth/admin/users/{user}",
            axum::routing::delete(privacy::forget_user),
        )
        .route("/p/{project}/v1/auth/mfa", get(mfa::status))
        .route(
            "/p/{project}/v1/auth/mfa/totp",
            post(mfa::enroll).delete(mfa::disable),
        )
        .route("/p/{project}/v1/auth/mfa/totp/confirm", post(mfa::confirm))
        .route("/p/{project}/v1/auth/passkeys", get(passkey::list))
        .route(
            "/p/{project}/v1/auth/passkeys/{passkey}",
            axum::routing::delete(passkey::delete),
        )
        .route(
            "/p/{project}/v1/auth/passkeys/register/options",
            post(passkey::register_options),
        )
        .route(
            "/p/{project}/v1/auth/passkeys/register",
            post(passkey::register),
        )
        .route(
            "/p/{project}/v1/auth/passkeys/login/options",
            post(passkey::login_options),
        )
        .route("/p/{project}/v1/auth/passkeys/login", post(passkey::login))
        .route(
            "/p/{project}/v1/auth/sessions/{session}",
            axum::routing::delete(revoke_session),
        )
        .route("/p/{project}/.well-known/jwks.json", get(jwks))
        .route("/p/{project}/mcp", post(mcp::handle))
        .route("/p/{project}/account", get(admin::account))
        .route("/p/{project}/account/app.js", get(admin::account_js))
        .route("/p/{project}/admin", get(admin::index))
        .route("/p/{project}/admin/app.js", get(admin::app_js))
        .route("/p/{project}/admin/app.css", get(admin::app_css))
        .route("/p/{project}/v1/admin/overview", get(admin::overview))
        .route(
            "/p/{project}/v1/admin/password-policy",
            limited(axum::routing::put(admin::update_policy), AUTH_BODY_LIMIT),
        )
        .route("/p/{project}/v1/admin/users", get(admin::users))
        .route("/p/{project}/v1/fn/{name}", post(plugins::call_endpoint))
        .route(
            "/p/{project}/v1/rest/{table}/search",
            post(rest_vector_search),
        )
        .route(
            "/p/{project}/v1/rest/{table}",
            get(rest_select)
                .post(rest_insert)
                .patch(rest_update)
                .delete(rest_delete),
        )
        .route("/p/{project}/v1/forms", get(forms::list))
        .route(
            "/p/{project}/v1/forms/{form}",
            limited(
                post(forms::submit).put(forms::define).delete(forms::remove),
                FORM_BODY_LIMIT,
            ),
        )
        .route(
            "/p/{project}/v1/forms/{form}/challenge",
            get(forms::challenge),
        )
        .route(
            "/p/{project}/v1/forms/{form}/submissions",
            get(forms::submissions),
        )
        .route(
            "/p/{project}/v1/forms/{form}/submissions/{submission}",
            axum::routing::patch(forms::mark).delete(forms::delete_submission),
        )
        .route("/p/{project}/v1/realtime/{table}", get(realtime::subscribe))
        .route("/p/{project}/v1/storage/{bucket}", get(storage::list))
        .route(
            "/p/{project}/v1/storage-url/{bucket}/{*name}",
            get(storage::signed_download).post(storage::create_url),
        )
        .route(
            "/p/{project}/v1/storage/{bucket}/{*name}",
            get(storage::download)
                .put(storage::upload)
                .delete(storage::remove),
        )
        .with_state(auth.clone())
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(Extension(storage.map(Arc::new)))
        .layer(timeout(REQUEST_TIMEOUT))
        .layer(cors(auth, origins))
        .layer(middleware::from_fn(request_id))
}

tokio::task_local! {
    static REQUEST_ID: RequestId;
}

/// This request's ID; outside a request (tests), a new ID.
fn current_request_id() -> RequestId {
    REQUEST_ID
        .try_with(|id| *id)
        .unwrap_or_else(|_| RequestId::from_uuid(uuid::Uuid::now_v7()))
}

/// A uuidv7 ID for every request: the same value appears as `x-request-id` in the response,
/// `request_id` in the error body, in the log line and in the database session's
/// `application_name`. An ID sent by the client is not used (fake IDs cannot be written to logs).
async fn request_id(req: Request, next: Next) -> Response {
    let id = RequestId::from_uuid(uuid::Uuid::now_v7());
    let span = tracing::info_span!("request", request_id = %id, method = %req.method());
    let started = std::time::Instant::now();
    let in_flight = metrics::InFlight::start();
    let mut res = tracing::Instrument::instrument(REQUEST_ID.scope(id, next.run(req)), span).await;
    // axum's own body-limit rejection is plain text; keep the one error format.
    if res.status() == StatusCode::PAYLOAD_TOO_LARGE
        && res.headers().get(header::CONTENT_TYPE)
            != Some(&HeaderValue::from_static("application/json"))
    {
        res = REQUEST_ID
            .scope(id, async {
                HttpError(ApiError::PayloadTooLarge).into_response()
            })
            .await;
    }
    drop(in_flight);
    metrics::record(res.status(), started.elapsed());
    if let Ok(v) = HeaderValue::from_str(&id.to_string()) {
        res.headers_mut().insert("x-request-id", v);
    }
    res
}

/// Calls from a browser. If the project has its own list (`qala project cors`), only that list;
/// otherwise the global list, and if there is none, every origin. Since no cookies are used
/// (credentials are in the `apikey` + `Authorization` headers), allowing every origin does not
/// enable session theft.
fn cors(auth: Arc<Auth>, origins: Option<Vec<HeaderValue>>) -> CorsLayer {
    let origins: Option<Arc<[HeaderValue]>> = origins.map(Into::into);
    let allow = AllowOrigin::async_predicate(move |origin, parts| {
        let (auth, global) = (auth.clone(), origins.clone());
        let project = path_project(parts.uri.path());
        async move {
            let list = match project {
                // If the list cannot be read, the request is not allowed.
                Some(p) => match auth.cors_origins(p).await {
                    Ok(list) => list,
                    Err(e) => {
                        tracing::warn!(error = %e, "could not read CORS list");
                        return false;
                    }
                },
                None => None,
            };
            origin_allowed(&origin, list.as_deref(), global.as_deref())
        }
    });
    CorsLayer::new()
        .allow_origin(allow)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("apikey"),
            HeaderName::from_static(IDEMPOTENCY_KEY),
            HeaderName::from_static("last-event-id"),
        ])
        .expose_headers([
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static(IDEMPOTENT_REPLAY),
            header::RETRY_AFTER,
        ])
}

fn path_project(path: &str) -> Option<ProjectId> {
    let id = path.strip_prefix("/p/")?.split('/').next()?;
    ProjectId::new(id.parse().ok()?)
}

fn origin_allowed(
    origin: &HeaderValue,
    project: Option<&[String]>,
    global: Option<&[HeaderValue]>,
) -> bool {
    match (project, global) {
        (Some(list), _) => list.iter().any(|o| o.as_bytes() == origin.as_bytes()),
        (None, Some(list)) => list.contains(origin),
        (None, None) => true,
    }
}

/// `QALA_CORS_ORIGINS`: a comma-separated list like `https://app.example.com`. The format must be
/// the `Origin` the browser sends (no path, trailing `/` or `*`); otherwise no request ever
/// matches.
pub fn parse_origins(csv: &str) -> Result<Vec<HeaderValue>, String> {
    let list = csv
        .split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(|o| {
            let ok = o
                .strip_prefix("https://")
                .or_else(|| o.strip_prefix("http://"))
                .is_some_and(|h| !h.is_empty() && !h.contains(['/', '*', ' ']));
            if !ok {
                return Err(format!(
                    "invalid origin {o:?}: http(s)://host[:port], no path and no *"
                ));
            }
            HeaderValue::from_str(o).map_err(|_| format!("invalid origin {o:?}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if list.is_empty() {
        return Err("origin list is empty".into());
    }
    Ok(list)
}

/// Health response.
#[derive(Debug, Serialize)]
struct Status {
    status: &'static str,
}

/// Whether the process is up.
async fn health() -> Json<Status> {
    Json(Status { status: "ok" })
}

/// Whether it is ready for traffic. Phase 0: a meta DB connection and migration version check
/// will be added.
async fn ready() -> Json<Status> {
    Json(Status { status: "ok" })
}

/// The HTTP response of an `ApiError`: `{"error": {"code", "message", "request_id"}}`.
#[derive(Debug)]
struct HttpError(ApiError);

impl<E: Into<ApiError>> From<E> for HttpError {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let request_id = current_request_id();
        if let ApiError::Internal(detail) = &self.0 {
            tracing::error!(%request_id, %detail, "internal error");
        }
        let status =
            StatusCode::from_u16(self.0.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut res = (status, Json(self.0.body(request_id))).into_response();
        if let Some(secs) = self.0.retry_after_secs() {
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        res
    }
}

type ApiResult<T> = Result<T, HttpError>;

/// The project in the path and the `apikey` header. First step of the auth endpoints (records
/// `auth` in the usage counter).
async fn project(auth: &Auth, id: i64, headers: &HeaderMap) -> ApiResult<ProjectId> {
    let project = verified_key(auth, id, headers).await?.project;
    auth.record_usage(project, Metric::Auth);
    Ok(project)
}

async fn verified_key(auth: &Auth, id: i64, headers: &HeaderMap) -> ApiResult<VerifiedKey> {
    let project = ProjectId::new(id).ok_or(ApiError::NotFound)?;
    let key = headers
        .get("apikey")
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::Unauthorized)?;
    Ok(auth.check_api_key(project, key).await?)
}

/// First step of the Data API: key, project rate limit (429), usage counter.
async fn rest_key(auth: &Auth, id: i64, headers: &HeaderMap) -> ApiResult<VerifiedKey> {
    let key = verified_key(auth, id, headers).await?;
    auth.admit_rest(key.project)?;
    Ok(key)
}

/// The caller of the Data API. With a Bearer token, the signed-in user (`user` role, even with
/// the secret key: a server acting for a client must not exceed the user's rights); without a
/// token, the secret (`sk`) key gets the `service` role (RLS bypassed) and the publishable key
/// gets `anon`. An invalid token does not fall back to anon; it gets 401.
enum Caller {
    User(Ctx<Authed>),
    Service(Ctx<Service>),
    Anon(Ctx<Anon>),
}

impl Caller {
    async fn resolve(auth: &Auth, key: &VerifiedKey, headers: &HeaderMap) -> ApiResult<Self> {
        let rid = current_request_id();
        Ok(match (bearer(headers)?, key.service()) {
            (Some(t), _) => Self::User(
                auth.authenticate(key.project, t)
                    .await?
                    .with_request_id(rid),
            ),
            (None, Some(svc)) => {
                Self::Service(Ctx::service(key.project, svc)?.with_request_id(rid))
            }
            (None, None) => Self::Anon(Ctx::anon(key.project).with_request_id(rid)),
        })
    }

    /// Owner of idempotency records: the user, otherwise the key.
    fn principal(&self, key: &VerifiedKey) -> String {
        match self {
            Self::User(ctx) => format!("u:{}", ctx.user()),
            _ => format!("k:{}", key.id),
        }
    }
}

/// Runs the body with the `Caller`'s context (a macro because the context types differ).
macro_rules! with_caller {
    ($caller:expr, |$ctx:ident| $body:expr) => {
        match $caller {
            Caller::User($ctx) => $body,
            Caller::Service($ctx) => $body,
            Caller::Anon($ctx) => $body,
        }
    };
}

mod admin;
mod forms;
mod mcp;
pub mod metrics;
pub mod proxy;
use proxy::client_ip;
mod email;
mod mfa;
pub use email::{EmailRelay, with_email};
mod oauth;
pub use oauth::{OAuthWeb, with_oauth};
mod passkey;
mod plugins;
mod privacy;
mod realtime;
pub mod scan;
mod storage;
pub use storage::{DEFAULT_MAX_BYTES as DEFAULT_STORAGE_MAX_BYTES, Storage};

const IDEMPOTENCY_KEY: &str = "idempotency-key";
const IDEMPOTENT_REPLAY: &str = "idempotent-replay";

/// Runs a write request once per `Idempotency-Key` header (Y16). Without the header it runs
/// directly. Same key + same request: the earlier successful response is returned with
/// `Idempotent-Replay: true`; different request: 422; first request still running: 409. Error
/// responses are not stored and can be retried with the same key. Records are kept for 24 hours.
async fn idempotent(
    auth: &Auth,
    project: ProjectId,
    principal: &str,
    req: (&Method, &Uri, &HeaderMap, &[u8]),
    run: impl Future<Output = ApiResult<(StatusCode, String)>>,
) -> ApiResult<Response> {
    let (method, uri, headers, body) = req;
    let Some(raw) = headers.get(IDEMPOTENCY_KEY) else {
        let (status, out) = run.await?;
        return Ok(json_text(status, out));
    };
    let key = raw
        .to_str()
        .ok()
        .filter(|k| (1..=255).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(ApiError::InvalidInput(
            "Idempotency-Key must be 1-255 visible ASCII characters".into(),
        ))?;
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [
        method.as_str().as_bytes(),
        uri.path().as_bytes(),
        uri.query().unwrap_or("").as_bytes(),
    ] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.update(body);
    let fingerprint = h.finish();
    let meta = auth.meta();
    match meta
        .idempotency_begin(project, principal, key, fingerprint.as_ref())
        .await?
    {
        Idempotency::Begun => {}
        Idempotency::Done { status, body } => {
            let status = u16::try_from(status)
                .ok()
                .and_then(|s| StatusCode::from_u16(s).ok())
                .ok_or(ApiError::internal("idempotency status code is corrupt"))?;
            let mut res = json_text(status, body);
            res.headers_mut()
                .insert(IDEMPOTENT_REPLAY, HeaderValue::from_static("true"));
            return Ok(res);
        }
        Idempotency::Mismatch => {
            return Err(ApiError::Unprocessable(
                "Idempotency-Key was used with a different request".into(),
            )
            .into());
        }
        Idempotency::InFlight => return Err(ApiError::Conflict.into()),
    }
    match run.await {
        Ok((status, out)) => {
            if let Err(e) = meta
                .idempotency_finish(project, principal, key, status.as_u16() as i16, &out)
                .await
            {
                // The request was processed but the record could not be written. The response is
                // still returned; a retry can be processed again after 60 s.
                tracing::warn!(error = %e, "could not write idempotency response");
            }
            Ok(json_text(status, out))
        }
        Err(e) => {
            if let Err(err) = meta.idempotency_abort(project, principal, key).await {
                tracing::warn!(error = %err, "could not delete idempotency record");
            }
            Err(e)
        }
    }
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

/// axum's `Json` rejection uses its own format, so the body is parsed here to keep the error
/// format.
fn credentials(body: &Bytes) -> ApiResult<Credentials> {
    serde_json::from_slice(body)
        .map_err(|_| ApiError::InvalidInput("body must be {\"email\", \"password\"}".into()).into())
}

/// The address is only known with a real listener; tests that call the router directly have none.
type Peer = Option<Extension<ConnectInfo<SocketAddr>>>;

/// `project` + IP limit: first step of the password and token endpoints.
async fn limited_project(
    auth: &Auth,
    id: i64,
    headers: &HeaderMap,
    peer: Peer,
) -> ApiResult<ProjectId> {
    let project = project(auth, id, headers).await?;
    if let Some(Extension(ConnectInfo(addr))) = peer {
        auth.check_ip(project, client_ip(addr.ip(), headers))?;
    }
    Ok(project)
}

async fn signup(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Session>)> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let c = credentials(&body)?;
    let session = auth.signup(project, &c.email, &c.password).await?;
    Ok((StatusCode::CREATED, Json(session)))
}

#[derive(Deserialize)]
struct Grant {
    grant_type: Option<String>,
}

async fn token(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    Query(grant): Query<Grant>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<LoginResult>> {
    let ip = peer
        .as_ref()
        .map(|Extension(ConnectInfo(addr))| client_ip(addr.ip(), &headers));
    let project = limited_project(&auth, id, &headers, peer).await?;
    match grant.grant_type.as_deref() {
        Some("password") => {
            let c = credentials(&body)?;
            Ok(Json(auth.login(project, &c.email, &c.password, ip).await?))
        }
        Some("refresh_token") => {
            let r = refresh_body(&body)?;
            Ok(Json(LoginResult::Session(
                auth.refresh(project, &r.refresh_token).await?,
            )))
        }
        Some("mfa") => {
            let (token, code) = mfa::grant(&body)?;
            Ok(Json(LoginResult::Session(
                auth.mfa_verify(project, &token, &code).await?,
            )))
        }
        Some("oauth_code") => {
            let code = oauth::code_grant(&body)?;
            Ok(Json(auth.oauth_code_login(project, &code).await?))
        }
        _ => Err(ApiError::InvalidInput(
            "supported grant_type: password, refresh_token, mfa, oauth_code".into(),
        )
        .into()),
    }
}

#[derive(Deserialize)]
struct RefreshBody {
    refresh_token: String,
}

fn refresh_body(body: &Bytes) -> ApiResult<RefreshBody> {
    serde_json::from_slice(body)
        .map_err(|_| ApiError::InvalidInput("body must be {\"refresh_token\"}".into()).into())
}

/// Deletes all of the owner's refresh tokens; an unknown token also returns 204 (no existence
/// leak).
async fn logout(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let project = project(&auth, id, &headers).await?;
    auth.logout(project, &refresh_body(&body)?.refresh_token)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn user(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Json<UserInfo>> {
    let project = project(&auth, id, &headers).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    Ok(Json(auth.user(&ctx).await?))
}

async fn sessions(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<SessionView>>> {
    let project = project(&auth, id, &headers).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    Ok(Json(auth.sessions(&ctx).await?))
}

/// Ends one of the caller's own sessions; someone else's or a missing session is 404.
async fn revoke_session(
    State(auth): State<Arc<Auth>>,
    Path((id, session)): Path<(i64, String)>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let project = project(&auth, id, &headers).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    let session = uuid::Uuid::parse_str(&session).map_err(|_| ApiError::NotFound)?;
    if auth.revoke_session(&ctx, session).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound.into())
    }
}

/// The project's public signing keys. Public (external services verify without `apikey`); the
/// response can be cached for 5 minutes (a project has a single signing key, no rotation).
async fn jwks(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
) -> ApiResult<([(HeaderName, &'static str); 1], Json<Jwks>)> {
    let project = ProjectId::new(id).ok_or(ApiError::NotFound)?;
    Ok((
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(auth.jwks(project).await?),
    ))
}

#[derive(Deserialize)]
struct PasswordChange {
    current_password: String,
    password: String,
}

async fn change_password(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<i64>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Session>> {
    let project = limited_project(&auth, id, &headers, peer).await?;
    let token = bearer(&headers)?.ok_or(ApiError::Unauthorized)?;
    let ctx = auth.authenticate(project, token).await?;
    let c: PasswordChange = serde_json::from_slice(&body).map_err(|_| {
        ApiError::InvalidInput("body must be {\"current_password\", \"password\"}".into())
    })?;
    Ok(Json(
        auth.change_password(&ctx, &c.current_password, &c.password)
            .await?,
    ))
}

/// `Authorization: Bearer <token>` (scheme is case-insensitive); `None` without the header.
/// 401 if the header is present but unreadable: the request never silently runs as anonymous.
fn bearer(headers: &HeaderMap) -> ApiResult<Option<&str>> {
    let Some(v) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    match v.to_str().ok().and_then(|v| v.split_once(' ')) {
        Some((scheme, t)) if scheme.eq_ignore_ascii_case("bearer") && !t.trim().is_empty() => {
            Ok(Some(t.trim()))
        }
        _ => Err(ApiError::Unauthorized.into()),
    }
}

/// JSON text produced by PostgreSQL, without parsing.
fn json_text(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

async fn rest_select(
    State(auth): State<Arc<Auth>>,
    Path((id, table)): Path<(i64, String)>,
    Query(params): Query<Vec<(String, String)>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let key = rest_key(&auth, id, &headers).await?;
    let q = Select::from_query(params)?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let rows = with_caller!(caller, |ctx| rest::select(&pool, &ctx, &table, &q).await?);
    Ok(json_text(StatusCode::OK, rows))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorBody {
    column: String,
    vector: Vec<f32>,
    #[serde(default)]
    k: Option<u32>,
    #[serde(default)]
    metric: Option<String>,
    #[serde(default)]
    filter: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    max_distance: Option<f64>,
}

/// `POST /rest/{table}/search`: pgvector similarity search (`docs/vector.md`).
async fn rest_vector_search(
    State(auth): State<Arc<Auth>>,
    Path((id, table)): Path<(i64, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let key = rest_key(&auth, id, &headers).await?;
    let b: VectorBody = serde_json::from_slice(&body).map_err(|e| {
        ApiError::InvalidInput(
            format!("body {{column, vector, k?, metric?, filter?, max_distance?}}: {e}").into(),
        )
    })?;
    let metric = match b.metric.as_deref() {
        None => vector::Metric::Cosine,
        Some(m) => vector::Metric::parse(m).ok_or_else(|| {
            ApiError::InvalidInput("metric must be cosine, l2 or inner_product".into())
        })?,
    };
    let q = vector::VectorQuery {
        column: b.column,
        embedding: b.vector,
        metric,
        k: b.k.unwrap_or(vector::DEFAULT_K),
        filter: vector::filter_from_json(b.filter.as_ref())?,
        max_distance: b.max_distance,
    };
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let rows = with_caller!(caller, |ctx| vector::search(&pool, &ctx, &table, &q)
        .await?);
    Ok(json_text(StatusCode::OK, rows))
}

fn json_object(body: &Bytes) -> ApiResult<serde_json::Map<String, serde_json::Value>> {
    serde_json::from_slice(body)
        .map_err(|_| ApiError::InvalidInput("body must be a JSON object".into()).into())
}

async fn rest_insert(
    State(auth): State<Arc<Auth>>,
    Path((id, table)): Path<(i64, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let key = rest_key(&auth, id, &headers).await?;
    let row = json_object(&body)?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let principal = caller.principal(&key);
    let req = (&method, &uri, &headers, &body[..]);
    idempotent(&auth, key.project, &principal, req, async {
        let row = plugins::before_write(
            &auth,
            key.project,
            &caller,
            qala_plugins::Event::BeforeInsert,
            &table,
            row,
        )
        .await?;
        let out = with_caller!(caller, |ctx| rest::insert(&pool, &ctx, &table, &row)
            .await?);
        Ok((StatusCode::CREATED, out))
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn rest_update(
    State(auth): State<Arc<Auth>>,
    Path((id, table)): Path<(i64, String)>,
    Query(params): Query<Vec<(String, String)>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let key = rest_key(&auth, id, &headers).await?;
    let q = Select::from_query(params)?;
    let row = json_object(&body)?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let principal = caller.principal(&key);
    let req = (&method, &uri, &headers, &body[..]);
    idempotent(&auth, key.project, &principal, req, async {
        let row = plugins::before_write(
            &auth,
            key.project,
            &caller,
            qala_plugins::Event::BeforeUpdate,
            &table,
            row,
        )
        .await?;
        let out = with_caller!(caller, |ctx| rest::update(&pool, &ctx, &table, &q, &row)
            .await?);
        Ok((StatusCode::OK, out))
    })
    .await
}

async fn rest_delete(
    State(auth): State<Arc<Auth>>,
    Path((id, table)): Path<(i64, String)>,
    Query(params): Query<Vec<(String, String)>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let key = rest_key(&auth, id, &headers).await?;
    let q = Select::from_query(params)?;
    let pool = auth.registry().get(key.project).await?;
    let caller = Caller::resolve(&auth, &key, &headers).await?;
    let principal = caller.principal(&key);
    let req = (&method, &uri, &headers, &[][..]);
    idempotent(&auth, key.project, &principal, req, async {
        let out = with_caller!(caller, |ctx| rest::delete(&pool, &ctx, &table, &q).await?);
        Ok((StatusCode::OK, out))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn slow_request_gets_503() {
        let app = Router::new()
            .route(
                "/slow",
                get(|| async { tokio::time::sleep(Duration::from_millis(300)).await }),
            )
            .route("/fast", get(|| async {}))
            .layer(timeout(Duration::from_millis(50)));
        let get = |p: &str| Request::builder().uri(p).body(Body::empty()).unwrap();
        let slow = app.clone().oneshot(get("/slow")).await.unwrap();
        assert_eq!(slow.status(), StatusCode::SERVICE_UNAVAILABLE);
        let fast = app.oneshot(get("/fast")).await.unwrap();
        assert_eq!(fast.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn every_response_carries_its_request_id() {
        let app = Router::new()
            .route("/ok", get(|| async {}))
            .route(
                "/err",
                get(|| async { Err::<(), HttpError>(ApiError::NotFound.into()) }),
            )
            .layer(middleware::from_fn(request_id));
        let get = |p: &str| Request::builder().uri(p).body(Body::empty()).unwrap();
        let ok = app.clone().oneshot(get("/ok")).await.unwrap();
        let first = ok.headers()["x-request-id"].to_str().unwrap().to_owned();
        let err = app.oneshot(get("/err")).await.unwrap();
        let id = err.headers()["x-request-id"].to_str().unwrap().to_owned();
        assert_ne!(first, id);
        let body = axum::body::to_bytes(err.into_body(), 1 << 16)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["request_id"], id.as_str());
        assert_eq!(uuid::Uuid::parse_str(&id).unwrap().get_version_num(), 7);
    }

    #[test]
    fn bearer_scheme() {
        let h = |v: Option<&str>| {
            let mut m = HeaderMap::new();
            if let Some(v) = v {
                m.insert(header::AUTHORIZATION, HeaderValue::from_str(v).unwrap());
            }
            m
        };
        assert_eq!(bearer(&h(None)).unwrap(), None);
        assert_eq!(bearer(&h(Some("Bearer abc"))).unwrap(), Some("abc"));
        assert_eq!(bearer(&h(Some("bearer abc"))).unwrap(), Some("abc"));
        for bad in ["Basic abc", "Bearer", "Bearer  ", "abc"] {
            assert!(bearer(&h(Some(bad))).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn origins_must_match_browser_format() {
        assert_eq!(
            parse_origins("https://a.com, http://localhost:3000")
                .unwrap()
                .len(),
            2
        );
        for bad in [
            "",
            "a.com",
            "https://a.com/",
            "https://*.a.com",
            "ftp://a.com",
        ] {
            assert!(parse_origins(bad).is_err(), "{bad}");
        }
    }
    use axum::body::Body;
    use axum::http::Request;
    use qala_db::{Budget, MasterKey, MasterKeys, MetaDb, PgSslMode, PoolRegistry, RegistryConfig};
    use tower::ServiceExt;

    /// State that does not connect to the database: only for routes that need no connection.
    fn offline_auth() -> Arc<Auth> {
        let meta = MetaDb::connect_lazy("postgres://x@127.0.0.1:1/x".parse().unwrap(), 1);
        let master = Arc::new(MasterKeys::single(MasterKey::from_bytes(1, &[0; 32])));
        let config = RegistryConfig {
            host: "127.0.0.1".into(),
            port: 1,
            ssl_mode: PgSslMode::Disable,
            max_connections_per_pool: 1,
            max_pools: 1,
            idle_after: std::time::Duration::from_secs(60),
        };
        let registry = Arc::new(PoolRegistry::new(
            meta.clone(),
            master.clone(),
            Budget::new(1),
            config,
        ));
        Arc::new(Auth::new(meta, master, registry, 1).unwrap())
    }

    async fn send(req: Request<Body>) -> Response {
        router(offline_auth()).oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn health_and_ready_return_200() {
        for path in ["/health", "/ready"] {
            let res = send(Request::get(path).body(Body::empty()).unwrap()).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
        }
    }

    #[tokio::test]
    async fn allowlist_admits_only_listed_origins() {
        let app = router_with_origins(
            offline_auth(),
            Some(parse_origins("https://example.com").unwrap()),
        );
        let preflight = |origin: &'static str| {
            Request::builder()
                .method("OPTIONS")
                .uri("/p/0/v1/rest/notes")
                .header("origin", origin)
                .header("access-control-request-method", "POST")
                .body(Body::empty())
                .unwrap()
        };
        let ok = app
            .clone()
            .oneshot(preflight("https://example.com"))
            .await
            .unwrap();
        assert_eq!(
            ok.headers()["access-control-allow-origin"],
            "https://example.com"
        );
        let evil = app.oneshot(preflight("https://evil.com")).await.unwrap();
        assert!(evil.headers().get("access-control-allow-origin").is_none());
    }

    #[tokio::test]
    async fn browser_preflight_allows_apikey_header() {
        let req = Request::builder()
            .method("OPTIONS")
            .uri("/p/0/v1/rest/notes")
            .header("origin", "https://example.com")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "apikey, authorization, content-type",
            )
            .body(Body::empty())
            .unwrap();
        let res = send(req).await;
        assert!(res.status().is_success());
        let h = res.headers();
        assert_eq!(h["access-control-allow-origin"], "https://example.com");
        assert!(
            h["access-control-allow-headers"]
                .to_str()
                .unwrap()
                .contains("apikey")
        );
    }

    #[test]
    fn project_list_replaces_global_list() {
        let h = HeaderValue::from_static;
        let global = [h("https://global.com")];
        let own = ["https://project.com".to_owned()];
        let ok = |o, p, g| origin_allowed(&h(o), p, g);
        assert!(ok("https://project.com", Some(&own[..]), Some(&global[..])));
        assert!(!ok("https://global.com", Some(&own[..]), Some(&global[..])));
        assert!(!ok("https://project.com", None, Some(&global[..])));
        assert!(ok("https://any.com", None, None));
        assert_eq!(path_project("/p/7/v1/rest/x").map(|p| p.get()), Some(7));
        assert!(path_project("/health").is_none());
    }

    #[tokio::test]
    async fn unknown_path_is_404() {
        let res = send(Request::get("/nope").body(Body::empty()).unwrap()).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn missing_or_foreign_api_key_is_401_without_db() {
        let no_key = Request::get("/p/7/v1/auth/user")
            .body(Body::empty())
            .unwrap();
        let res = send(no_key).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], "unauthorized");

        // the key belongs to another project: rejected without going to meta
        let foreign = Request::get("/p/7/v1/auth/user")
            .header("apikey", "qala_pk_8_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(foreign).await.status(), StatusCode::UNAUTHORIZED);
    }
}
