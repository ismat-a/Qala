//! Sign-up, sign-in, token and API key verification. Project data is reached only through
//! `ScopedTx`: sign-up / sign-in use the `auth.create_user` / `auth.login_lookup` functions under
//! the `anon` role, and user info uses `auth.users` under RLS.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use qala_db::envelope::{self, SecretPurpose};
use qala_db::{
    Authed, Ctx, DbError, MasterKeys, MetaDb, PoolRegistry, ProjectEvent, RefreshToken, Service,
    TotpFactor,
};
use qala_types::secret::{ExposeSecret, SecretString, TokenHash};
use qala_types::{ApiKeyId, KeyId, ProjectId, UnixTime, UserId};
use serde::Serialize;
use uuid::Uuid;

use crate::apikey::{self, KeyKind};
use crate::error::AuthError;
use crate::jwt::{ACCESS_TTL_SECS, SigningKey};
use crate::limiter::LoginLimiter;
use crate::limiter::ProjectRate;
use crate::password::{Hasher, Password};
use crate::refresh::{self, REFRESH_TTL_SECS};
use crate::usage::{Metric, Usage};

mod cluster;
mod email;
mod mfa;
mod oauth;
mod passkey;
mod privacy;

pub use cluster::ClusterEvent;
use cluster::{Limit, Settle};
pub use mfa::{
    LoginResult, MFA_CHALLENGE_ATTEMPTS, MFA_CHALLENGE_TTL_SECS, MfaRequired, MfaStatus,
    TotpEnrollment,
};
pub use oauth::OAuthLogin;
pub use passkey::PasskeyOptions;
pub use privacy::Forgotten;

const UNIQUE_VIOLATION: &str = "23505";
const UNDEFINED_FUNCTION: &str = "42883";
/// Maximum number of events read in one relay pass.
const RELAY_BATCH: i32 = 200;
/// Entry cap of the `tv` cache.
const TV_CACHE_CAP: usize = 100_000;
/// A cached `tv` older than this is re-read from the DB: with multiple replicas, a sign-out on
/// another replica takes effect here after at most this long.
pub const TV_CACHE_TTL: Duration = Duration::from_secs(15);
/// If a used refresh token is presented again within this time, the client is assumed to have
/// lost the response, and a new pair is issued in the same session. Reuse after that counts as
/// theft.
pub const REFRESH_GRACE: Duration = Duration::from_secs(30);
/// Upper bound of the grace window (a long window gives a stolen token time).
pub const REFRESH_GRACE_MAX: Duration = Duration::from_secs(60);
/// A valid key stays cached this long; a revocation takes effect after at most this long
/// (revocations come from another process, the CLI).
pub const API_KEY_TTL: Duration = Duration::from_secs(60);
/// Maximum auth requests per IP (within a project) per window.
// shortcut: the numbers are fixed; many users behind the same NAT share the limit; it becomes
// configurable with the settings module.
pub const IP_MAX_REQUESTS: u32 = 30;
/// Failed password attempts per (project, email) from all clients together within the window. The
/// per-client limit is `limiter::MAX_FAILURES`, so locking an account out everywhere takes at least
/// `LOGIN_ANY_MAX_FAILURES / MAX_FAILURES` different addresses.
pub const LOGIN_ANY_MAX_FAILURES: u32 = 50;
const IP_WINDOW: Duration = Duration::from_secs(60);
/// Entry cap of the CORS list cache (preflights are unauthenticated, so made-up project ids may
/// arrive).
const CORS_CACHE_CAP: usize = 10_000;

type CorsList = Option<Arc<[String]>>;

/// Response to a successful sign-up / sign-in.
#[derive(Debug, Serialize)]
pub struct Session {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    /// Session id (the `id` in the `GET /auth/sessions` list).
    pub session_id: Uuid,
    pub user: UserRef,
}

/// An open session; times are unix seconds.
#[derive(Debug, Serialize)]
pub struct SessionView {
    pub id: Uuid,
    pub started_at: i64,
    pub last_refreshed_at: i64,
    pub expires_at: i64,
}

/// A verified API key.
#[derive(Debug, Clone)]
pub struct VerifiedKey {
    pub id: ApiKeyId,
    pub project: ProjectId,
    pub kind: KeyKind,
}

impl VerifiedKey {
    /// For an `sk` key, the service context (`service` role, BYPASSRLS).
    pub fn service(&self) -> Option<Service> {
        (self.kind == KeyKind::Secret).then(|| Service::from_verified_key(self.project, self.id))
    }
}

/// JSON Web Key Set (RFC 7517): the project's signature verification keys.
#[derive(Debug, Serialize)]
pub struct Jwks {
    pub keys: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct UserRef {
    pub id: UserId,
}

#[derive(Debug, Serialize)]
pub struct UserInfo {
    pub id: UserId,
    pub email: String,
}

#[derive(Debug)]
pub struct Auth {
    meta: MetaDb,
    master: Arc<MasterKeys>,
    registry: Arc<PoolRegistry>,
    hasher: Hasher,
    /// Password attempts per (project, email, client).
    limiter: LoginLimiter,
    /// Password attempts per (project, email) across all clients.
    login_any_limiter: LoginLimiter,
    /// Second-factor attempts, per user.
    mfa_limiter: LoginLimiter,
    ip_limiter: LoginLimiter,
    /// Project → (CORS list, time it was read).
    cors: DashMap<ProjectId, (CorsList, Instant)>,
    // shortcut: never emptied; a TTL or version counter comes with signing key rotation.
    signing_keys: DashMap<ProjectId, Arc<SigningKey>>,
    /// Valid key → (key, time it was verified, expiry time if it has a TTL).
    api_keys: DashMap<TokenHash, (VerifiedKey, Instant, Option<Instant>)>,
    /// Keys used since the last write; `flush_key_usage` writes `last_used_at` in bulk.
    used_keys: DashMap<ApiKeyId, ()>,
    api_key_ttl: Duration,
    /// Current `tv` → (version, time it was read). A sign-out on this replica takes effect
    /// immediately; one on another replica after at most `tv_ttl`.
    token_versions: DashMap<(ProjectId, Uuid), (u32, Instant)>,
    tv_ttl: Duration,
    refresh_grace: Duration,
    project_rate: ProjectRate,
    usage: Usage,
    /// Attempt counters live in meta, shared by all nodes (`with_shared_limits`).
    shared_limits: bool,
}

/// Data API requests per second per project (per process); the burst allowance is double.
pub const DEFAULT_PROJECT_RPS: u32 = 200;

impl Auth {
    /// `max_concurrent_hashes`: number of Argon2 runs at once (each ~19 MiB).
    pub fn new(
        meta: MetaDb,
        master: Arc<MasterKeys>,
        registry: Arc<PoolRegistry>,
        max_concurrent_hashes: usize,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            meta,
            master,
            registry,
            hasher: Hasher::new(max_concurrent_hashes)?,
            limiter: LoginLimiter::default(),
            login_any_limiter: LoginLimiter::new(LOGIN_ANY_MAX_FAILURES, crate::limiter::WINDOW),
            mfa_limiter: LoginLimiter::default(),
            ip_limiter: LoginLimiter::new(IP_MAX_REQUESTS, IP_WINDOW),
            cors: DashMap::new(),
            signing_keys: DashMap::new(),
            api_keys: DashMap::new(),
            used_keys: DashMap::new(),
            api_key_ttl: API_KEY_TTL,
            token_versions: DashMap::new(),
            tv_ttl: TV_CACHE_TTL,
            refresh_grace: REFRESH_GRACE,
            project_rate: ProjectRate::new(DEFAULT_PROJECT_RPS, 2 * DEFAULT_PROJECT_RPS),
            usage: Usage::default(),
            shared_limits: false,
        })
    }

    /// Data API project rate limit (requests per second, burst allowance); `rps` 0: no limit.
    pub fn with_project_rate(mut self, rps: u32, burst: u32) -> Self {
        self.project_rate = ProjectRate::new(rps, burst);
        self
    }

    pub fn meta(&self) -> &MetaDb {
        &self.meta
    }

    /// The master key ring (for keys derived from it, such as signed Storage URLs).
    pub fn master_keys(&self) -> &MasterKeys {
        &self.master
    }

    /// Moves pending events in the project database (`qala.events`) to the webhook delivery
    /// queue; returns the number moved. Events are written in the work's own transaction
    /// (triggers) and only relayed here: if the process crashes in between, no event is lost and
    /// it goes out on the next pass. A project that has not yet received tenant migration 5 has
    /// nothing to do.
    pub async fn relay_events(&self, project: ProjectId) -> Result<usize, AuthError> {
        let pool = self.registry.get(project).await?;
        let mut total = 0;
        loop {
            let mut tx = pool.begin(&Ctx::anon(project)).await?;
            let taken = sqlx::query_as::<_, (Uuid, String, serde_json::Value, f64)>(
                "SELECT id, event, data, EXTRACT(EPOCH FROM created_at)::float8
                 FROM qala.events_take($1)",
            )
            .bind(RELAY_BATCH)
            .fetch_all(tx.conn())
            .await;
            let rows = match taken {
                Ok(rows) => rows,
                Err(sqlx::Error::Database(d))
                    if d.code().as_deref() == Some(UNDEFINED_FUNCTION) =>
                {
                    return Ok(total);
                }
                Err(e) => return Err(e.into()),
            };
            tx.commit().await?;
            if rows.is_empty() {
                return Ok(total);
            }
            let n = rows.len();
            let events: Vec<ProjectEvent> = rows
                .into_iter()
                .map(|(id, event, data, created_at)| ProjectEvent {
                    id,
                    event,
                    data,
                    created_at,
                })
                .collect();
            self.meta.enqueue_project_events(project, &events).await?;
            let ids: Vec<Uuid> = events.iter().map(|e| e.id).collect();
            let mut tx = pool.begin(&Ctx::anon(project)).await?;
            sqlx::query("SELECT qala.events_ack($1)")
                .bind(&ids)
                .execute(tx.conn())
                .await?;
            tx.commit().await?;
            total += n;
            if n < RELAY_BATCH as usize {
                return Ok(total);
            }
        }
    }

    /// Relays right after a write request; an error does not break the request (the event stays
    /// in place and the periodic scan or the next write relays it).
    pub async fn relay_events_now(&self, project: ProjectId) {
        if let Err(e) = self.relay_events(project).await {
            tracing::warn!(%project, error = %e, "failed to move events to the webhook queue");
        }
    }

    /// One Data API request: rate limit and counter. A rate-limited request is counted separately.
    pub fn admit_rest(&self, project: ProjectId) -> Result<(), AuthError> {
        if let Err(retry_after_secs) = self.project_rate.take(project) {
            self.usage.record(project, Metric::RateLimited);
            return Err(AuthError::TooManyAttempts { retry_after_secs });
        }
        self.usage.record(project, Metric::Rest);
        Ok(())
    }

    /// Increments the usage counter (in memory only).
    pub fn record_usage(&self, project: ProjectId, metric: Metric) {
        self.usage.record(project, metric);
    }

    /// Adds the in-memory usage counters to meta; if the write fails, the counters are kept.
    pub async fn flush_usage(&self) -> Result<usize, AuthError> {
        let rows = self.usage.drain();
        let batch: Vec<_> = rows
            .iter()
            .map(|&(p, m, n)| (p, m.as_str(), i64::try_from(n).unwrap_or(i64::MAX)))
            .collect();
        if let Err(e) = self.meta.add_usage(&batch).await {
            self.usage.restore(&rows);
            return Err(e.into());
        }
        Ok(rows.len())
    }

    /// Refresh grace window; capped at `REFRESH_GRACE_MAX`.
    pub fn with_refresh_grace(mut self, grace: Duration) -> Self {
        self.refresh_grace = grace.min(REFRESH_GRACE_MAX);
        self
    }

    /// Lifetime of the `tv` cache (tests shorten it to see a sign-out on another replica without
    /// waiting).
    pub fn with_tv_ttl(mut self, ttl: Duration) -> Self {
        self.tv_ttl = ttl;
        self
    }

    /// Lifetime of the key cache (tests shorten it to see a revocation without waiting).
    pub fn with_api_key_ttl(mut self, ttl: Duration) -> Self {
        self.api_key_ttl = ttl;
        self
    }

    pub fn registry(&self) -> &Arc<PoolRegistry> {
        &self.registry
    }

    /// Whether the `apikey` header is a valid (not revoked, not expired) key of this project.
    pub async fn check_api_key(
        &self,
        project: ProjectId,
        key: &str,
    ) -> Result<VerifiedKey, AuthError> {
        // Format and checksum are checked without the database: a made-up key causes no query.
        if apikey::project_of(key) != Some(project) {
            return Err(AuthError::InvalidApiKey);
        }
        let hash = TokenHash::of(&SecretString::from(key));
        if let Some(e) = self.api_keys.get(&hash)
            && e.0.project == project
            && e.1.elapsed() < self.api_key_ttl
            && e.2.is_none_or(|at| Instant::now() < at)
        {
            self.used_keys.insert(e.0.id, ());
            return Ok(e.0.clone());
        }
        // The clock starts before the query, so a delayed positive answer cannot earn a full TTL
        // after a revocation.
        let checked_at = Instant::now();
        // shortcut: unknown keys (with a valid format and CRC) are not cached; each one costs a
        // meta query.
        match self.meta.api_key(&hash).await? {
            Some(k) if k.project == project => {
                let kind = KeyKind::parse(&k.kind).ok_or(DbError::Inconsistent("api_keys.kind"))?;
                let verified = VerifiedKey {
                    id: k.id,
                    project,
                    kind,
                };
                let until = k.expires_in.map(|d| checked_at + d);
                self.api_keys
                    .insert(hash, (verified.clone(), checked_at, until));
                self.used_keys.insert(k.id, ());
                Ok(verified)
            }
            _ => {
                self.api_keys.remove(&hash);
                Err(AuthError::InvalidApiKey)
            }
        }
    }

    /// Writes `last_used_at` for keys used since the last call in a single query
    /// (`qala serve` calls it every few seconds). Returns the number of keys written.
    pub async fn flush_key_usage(&self) -> Result<usize, AuthError> {
        let ids: Vec<ApiKeyId> = self.used_keys.iter().map(|e| *e.key()).collect();
        for id in &ids {
            self.used_keys.remove(id);
        }
        if let Err(e) = self.meta.touch_api_keys(&ids).await {
            // if the write failed, it is retried on the next round
            for id in ids {
                self.used_keys.insert(id, ());
            }
            return Err(e.into());
        }
        Ok(ids.len())
    }

    /// IP limit for the password and token endpoints: every request counts. An IPv6 /64 is one
    /// client.
    pub fn check_ip(&self, project: ProjectId, ip: IpAddr) -> Result<(), AuthError> {
        self.ip_limiter
            .attempt(project, &client_key(Some(ip)))
            .map_err(|retry_after_secs| AuthError::TooManyAttempts { retry_after_secs })
    }

    /// The project's own CORS list (`None`: not set), cached for `API_KEY_TTL`.
    pub async fn cors_origins(&self, project: ProjectId) -> Result<CorsList, AuthError> {
        if let Some(e) = self.cors.get(&project)
            && e.1.elapsed() < self.api_key_ttl
        {
            return Ok(e.0.clone());
        }
        let read_at = Instant::now();
        let list: CorsList = self
            .meta
            .project_cors_origins(project)
            .await?
            .map(Into::into);
        if self.cors.len() >= CORS_CACHE_CAP {
            self.cors.clear();
        }
        self.cors.insert(project, (list.clone(), read_at));
        Ok(list)
    }

    /// Verifies the current password and writes the new one. The version is bumped: all other
    /// sessions are closed and the caller gets a new session.
    pub async fn change_password(
        &self,
        ctx: &Ctx<Authed>,
        current: &str,
        new: &str,
    ) -> Result<Session, AuthError> {
        let project = ctx.project();
        let user = self.user(ctx).await?;
        let current = Password::for_login(current).map_err(|_| AuthError::InvalidCredentials)?;
        let policy = self.meta.password_policy(project).await?;
        let new_hash = self
            .hasher
            .hash(Password::for_project(new, &user.email, policy.min_chars)?)
            .await?;
        // Same counter as sign-in, so a stolen access token does not allow unlimited password
        // guesses.
        let client = "password-change";
        self.password_attempt(project, &user.email, client).await?;
        let r = self
            .write_password(project, user.id, &user.email, current, new_hash)
            .await;
        let settle = match &r {
            Ok(_) => Settle::Success,
            Err(AuthError::InvalidCredentials) => Settle::Counted,
            Err(_) => Settle::Refund,
        };
        self.password_settle(project, &user.email, client, settle)
            .await;
        let tv = r?;
        let id = *user.id.as_uuid();
        let below =
            i32::try_from(tv).map_err(|_| AuthError::Internal("token_version overflowed"))?;
        self.meta.revoke_refresh_tokens(project, id, below).await?;
        self.session(project, user.id, tv, None).await
    }

    /// The new `token_version`.
    async fn write_password(
        &self,
        project: ProjectId,
        user: UserId,
        email: &str,
        current: Password,
        new_hash: String,
    ) -> Result<u32, AuthError> {
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(&Ctx::anon(project)).await?;
        let stored: Option<String> =
            sqlx::query_scalar("SELECT password_hash FROM auth.login_lookup($1)")
                .bind(email)
                .fetch_optional(tx.conn())
                .await?;
        tx.commit().await?;
        if !self.hasher.verify(current, stored.clone()).await? {
            return Err(AuthError::InvalidCredentials);
        }
        let id = *user.as_uuid();
        let written: Result<Option<i32>, AuthError> = async {
            let mut tx = pool.begin(&Ctx::anon(project)).await?;
            let tv = sqlx::query_scalar("SELECT auth.change_password($1, $2, $3)")
                .bind(id)
                .bind(stored)
                .bind(new_hash)
                .fetch_one(tx.conn())
                .await?;
            tx.commit().await?;
            Ok(tv)
        }
        .await;
        if written.is_err() {
            // It may have committed with the response lost: the next verification reads the
            // version from the DB.
            self.token_versions.remove(&(project, id));
        }
        // Make other nodes drop the old cached version.
        self.announce_token_version(project, id).await;
        // NULL: the password was changed by another request in the meantime.
        let tv = written?.ok_or(AuthError::InvalidCredentials)?;
        let tv = u32::try_from(tv).map_err(|_| AuthError::Internal("token_version is negative"))?;
        Ok(self.remember_token_version(project, id, tv))
    }

    pub async fn signup(
        &self,
        project: ProjectId,
        email: &str,
        password: &str,
    ) -> Result<Session, AuthError> {
        let email = parse_email(email)?;
        let policy = self.meta.password_policy(project).await?;
        if !policy.signup {
            return Err(AuthError::SignupDisabled);
        }
        // Release the policy connection before hashing.
        let hash = self
            .hasher
            .hash(Password::for_project(password, email, policy.min_chars)?)
            .await?;
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(&Ctx::anon(project)).await?;
        let created = sqlx::query_scalar("SELECT auth.create_user($1, $2)")
            .bind(email)
            .bind(hash)
            .fetch_one(tx.conn())
            .await;
        let id: Uuid = match created {
            Ok(id) => id,
            Err(sqlx::Error::Database(d)) if d.code().as_deref() == Some(UNIQUE_VIOLATION) => {
                return Err(AuthError::EmailTaken);
            }
            Err(e) => return Err(e.into()),
        };
        tx.commit().await?;
        self.relay_events_now(project).await;
        self.session(project, UserId::from_uuid(id), 0, None).await
    }

    /// Failed attempts are limited per (project, email, client) and, more loosely, per
    /// (project, email) across all clients; while locked, even the correct password is rejected.
    /// `ip` is the client address when known (a real listener); without one all callers share one
    /// client slot.
    pub async fn login(
        &self,
        project: ProjectId,
        email: &str,
        password: &str,
        ip: Option<IpAddr>,
    ) -> Result<LoginResult, AuthError> {
        // Malformed input reaches neither the counter nor Argon2; the counter key is at most
        // 254 bytes.
        let email = parse_email(email).map_err(|_| AuthError::InvalidCredentials)?;
        let password = Password::for_login(password).map_err(|_| AuthError::InvalidCredentials)?;
        // The attempt is consumed before verification, so parallel attempts cannot exceed the
        // limit.
        let client = client_key(ip);
        self.password_attempt(project, email, &client).await?;
        let r = self.try_login(project, email, password).await;
        let settle = match &r {
            Ok(_) => Settle::Success,
            Err(AuthError::InvalidCredentials) => Settle::Counted,
            // An infrastructure error (database, queue) does not count as an attempt.
            Err(_) => Settle::Refund,
        };
        self.password_settle(project, email, &client, settle).await;
        r
    }

    /// Uses up one password attempt on both counters: the client's own and the email's total.
    async fn password_attempt(
        &self,
        project: ProjectId,
        email: &str,
        client: &str,
    ) -> Result<(), AuthError> {
        let own = per_client(email, client);
        self.limit_attempt(Limit::Login, project, &own).await?;
        if let Err(e) = self.limit_attempt(Limit::LoginAny, project, email).await {
            self.limit_settle(Limit::Login, project, &own, Settle::Refund)
                .await;
            return Err(e);
        }
        Ok(())
    }

    async fn password_settle(&self, project: ProjectId, email: &str, client: &str, settle: Settle) {
        let own = per_client(email, client);
        self.limit_settle(Limit::Login, project, &own, settle).await;
        self.limit_settle(Limit::LoginAny, project, email, settle)
            .await;
    }

    async fn try_login(
        &self,
        project: ProjectId,
        email: &str,
        password: Password,
    ) -> Result<LoginResult, AuthError> {
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(&Ctx::anon(project)).await?;
        let row: Option<(Uuid, String, i32)> = sqlx::query_as(
            "SELECT user_id, password_hash, token_version FROM auth.login_lookup($1)",
        )
        .bind(email)
        .fetch_optional(tx.conn())
        .await?;
        // The connection goes back to the pool before Argon2.
        tx.commit().await?;
        let (id, tv, stored) = match row {
            Some((id, hash, tv)) => (Some(id), tv, Some(hash)),
            None => (None, 0, None),
        };
        if !self.hasher.verify(password, stored).await? {
            return Err(AuthError::InvalidCredentials);
        }
        let id = id.ok_or(AuthError::InvalidCredentials)?;
        let tv = u32::try_from(tv).map_err(|_| AuthError::Internal("token_version is negative"))?;
        self.after_password(project, id, tv).await
    }

    /// Rotates the refresh token: the old token is consumed and a new access + refresh pair is
    /// returned in the same session. If a used token is presented again within the grace window
    /// (the response was lost in transit), the previous successor is deleted and a new pair is
    /// issued; if it is presented after the window, theft is assumed and all of the user's
    /// sessions are closed.
    pub async fn refresh(&self, project: ProjectId, token: &str) -> Result<Session, AuthError> {
        let hash = TokenHash::of(&SecretString::from(token.to_owned()));
        let rt = match self.meta.consume_refresh_token(project, &hash).await? {
            Some(rt) => rt,
            None => {
                let Some(rt) = self.meta.refresh_token(project, &hash).await? else {
                    return Err(AuthError::InvalidToken);
                };
                match rt.used_secs_ago {
                    Some(ago) if ago <= self.refresh_grace.as_secs_f64() => {
                        self.current_generation(project, &rt).await?;
                        self.meta.drop_unused_in_family(project, rt.family).await?;
                        rt
                    }
                    Some(_) => {
                        self.end_sessions(project, rt.user, rt.token_version)
                            .await?;
                        return Err(AuthError::InvalidToken);
                    }
                    None => return Err(AuthError::InvalidToken),
                }
            }
        };
        let tv = self.current_generation(project, &rt).await?;
        self.session(
            project,
            UserId::from_uuid(rt.user),
            tv,
            Some((rt.family, rt.started_at)),
        )
        .await
    }

    /// Whether the token's generation is still current: if a sign-out / reuse racing with the
    /// consumption bumped the version, the old generation does not continue. Uses the database,
    /// not the cache, because the version may have been bumped another way.
    async fn current_generation(
        &self,
        project: ProjectId,
        rt: &RefreshToken,
    ) -> Result<u32, AuthError> {
        let tv = u32::try_from(rt.token_version)
            .map_err(|_| AuthError::Internal("token_version is negative"))?;
        let current = self
            .token_version_call(project, rt.user, "auth.current_token_version")
            .await?;
        if current != Some(tv) {
            return Err(AuthError::InvalidToken);
        }
        Ok(tv)
    }

    /// Closes all sessions of the token's owner. An unknown or expired token is silently ignored.
    pub async fn logout(&self, project: ProjectId, token: &str) -> Result<(), AuthError> {
        let hash = TokenHash::of(&SecretString::from(token.to_owned()));
        if let Some(rt) = self.meta.refresh_token(project, &hash).await? {
            self.end_sessions(project, rt.user, rt.token_version)
                .await?;
        }
        Ok(())
    }

    /// The user's open sessions (most recently refreshed first).
    pub async fn sessions(&self, ctx: &Ctx<Authed>) -> Result<Vec<SessionView>, AuthError> {
        let tv = i32::try_from(ctx.claims().tv())
            .map_err(|_| AuthError::Internal("token_version overflowed"))?;
        let list = self
            .meta
            .list_sessions(ctx.project(), *ctx.user().as_uuid(), tv)
            .await?;
        Ok(list
            .into_iter()
            .map(|s| SessionView {
                id: s.id,
                started_at: s.started_at,
                last_refreshed_at: s.last_refreshed_at,
                expires_at: s.expires_at,
            })
            .collect())
    }

    /// Closes a single session of the user: that session's refresh token can no longer be
    /// refreshed. Access tokens issued from that session stay valid until they expire (at most
    /// 15 min); use `logout` to drop all of them at once. `false` if the session does not exist or
    /// belongs to another user.
    pub async fn revoke_session(&self, ctx: &Ctx<Authed>, id: Uuid) -> Result<bool, AuthError> {
        Ok(self
            .meta
            .revoke_session(ctx.project(), *ctx.user().as_uuid(), id)
            .await?)
    }

    /// The project's JWKS. Errors if the project is not active (missing, deleted); generates a key
    /// if there is none.
    pub async fn jwks(&self, project: ProjectId) -> Result<Jwks, AuthError> {
        if !self.signing_keys.contains_key(&project) {
            // Before generating a key for a project id with no key, check the project is active.
            self.registry.get(project).await?;
        }
        let key = self.signing_key(project).await?;
        Ok(Jwks {
            keys: vec![key.public_jwk()],
        })
    }

    /// Closes the user's sessions if the token's generation (`token_tv`) is current: a token left
    /// over from an old generation cannot touch new sessions. The version is bumped first, then
    /// the old generation's refresh tokens are deleted: if the bump fails, the token stays in
    /// place and the sign-out can be retried.
    async fn end_sessions(
        &self,
        project: ProjectId,
        user: Uuid,
        token_tv: i32,
    ) -> Result<(), AuthError> {
        let current = self
            .token_version_call(project, user, "auth.current_token_version")
            .await?;
        if current.and_then(|v| i32::try_from(v).ok()) != Some(token_tv) {
            return Ok(());
        }
        let Some(new) = self.bump_token_version(project, user).await? else {
            return Ok(());
        };
        let new =
            i32::try_from(new).map_err(|_| AuthError::Internal("token_version overflowed"))?;
        Ok(self.meta.revoke_refresh_tokens(project, user, new).await?)
    }

    /// Authenticated context from the `Authorization: Bearer` token.
    pub async fn authenticate(
        &self,
        project: ProjectId,
        token: &str,
    ) -> Result<Ctx<Authed>, AuthError> {
        let claims = self
            .signing_key(project)
            .await?
            .verify(token, project, now())?;
        // Tokens issued before a sign-out fail here because of `tv`.
        let current = self
            .current_token_version(project, *claims.sub().as_uuid())
            .await?;
        if current != Some(claims.tv()) {
            return Err(AuthError::InvalidToken);
        }
        Ok(Ctx::authed(project, claims)?)
    }

    /// The sign-out version; `None` for an unknown user.
    async fn current_token_version(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<Option<u32>, AuthError> {
        if let Some(v) = self.token_versions.get(&(project, user))
            && v.1.elapsed() < self.tv_ttl
        {
            return Ok(Some(v.0));
        }
        self.token_version_call(project, user, "auth.current_token_version")
            .await
    }

    /// Bumps the version and updates the cache; returns the new version (`None` if no such user).
    async fn bump_token_version(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<Option<u32>, AuthError> {
        let r = self
            .token_version_call(project, user, "auth.bump_token_version")
            .await;
        if r.is_err() {
            // It may have committed with the response lost: the next verification reads the
            // version from the DB.
            self.token_versions.remove(&(project, user));
        }
        self.announce_token_version(project, user).await;
        r
    }

    async fn token_version_call(
        &self,
        project: ProjectId,
        user: Uuid,
        function: &'static str,
    ) -> Result<Option<u32>, AuthError> {
        let pool = self.registry.get(project).await?;
        let mut tx = pool.begin(&Ctx::anon(project)).await?;
        let tv: Option<i32> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {function}($1)")))
                .bind(user)
                .fetch_one(tx.conn())
                .await?;
        tx.commit().await?;
        let Some(tv) = tv else { return Ok(None) };
        let tv = u32::try_from(tv).map_err(|_| AuthError::Internal("token_version is negative"))?;
        Ok(Some(self.remember_token_version(project, user, tv)))
    }

    /// Records the version in the cache; returns the current (largest) version.
    fn remember_token_version(&self, project: ProjectId, user: Uuid, tv: u32) -> u32 {
        // The version only grows: a read that started before a sign-out cannot write back the
        // old value. The cache is not purged when full (purging would remove this protection);
        // new users are read from the DB every time.
        // shortcut: entries are never evicted (including deleted projects, at most TV_CACHE_CAP);
        // a deleted user's entry is removed on deletion.
        let key = (project, user);
        if self.token_versions.len() >= TV_CACHE_CAP && !self.token_versions.contains_key(&key) {
            return tv;
        }
        let now = Instant::now();
        self.token_versions
            .entry(key)
            .and_modify(|v| *v = (v.0.max(tv), now))
            .or_insert((tv, now))
            .0
    }

    /// The signed-in user; RLS shows nothing but their own row.
    pub async fn user(&self, ctx: &Ctx<Authed>) -> Result<UserInfo, AuthError> {
        let pool = self.registry.get(ctx.project()).await?;
        let mut tx = pool.begin(ctx).await?;
        let row: Option<(Uuid, String)> =
            sqlx::query_as("SELECT id, email FROM auth.users WHERE id = auth.uid()")
                .fetch_optional(tx.conn())
                .await?;
        tx.commit().await?;
        let (id, email) = row.ok_or(AuthError::InvalidToken)?;
        Ok(UserInfo {
            id: UserId::from_uuid(id),
            email,
        })
    }

    /// A new access + refresh pair. `family`: the `(id, start)` of the session being rotated;
    /// `None` for a new session.
    async fn session(
        &self,
        project: ProjectId,
        user: UserId,
        tv: u32,
        family: Option<(Uuid, i64)>,
    ) -> Result<Session, AuthError> {
        let key = self.signing_key(project).await?;
        let refresh_token = refresh::generate()?;
        let (session_id, started_at) = match family {
            Some((id, started)) => (id, Some(started)),
            None => (Uuid::now_v7(), None),
        };
        self.meta
            .insert_refresh_token(
                project,
                *user.as_uuid(),
                i32::try_from(tv).map_err(|_| AuthError::Internal("token_version overflowed"))?,
                &TokenHash::of(&refresh_token),
                REFRESH_TTL_SECS,
                session_id,
                started_at,
            )
            .await?;
        Ok(Session {
            access_token: key.issue(project, user, tv, now()),
            refresh_token: refresh_token.expose_secret().to_owned(),
            token_type: "bearer",
            expires_in: ACCESS_TTL_SECS,
            session_id,
            user: UserRef { id: user },
        })
    }

    /// Reads from meta if not cached; if the project has none, generates and writes one.
    async fn signing_key(&self, project: ProjectId) -> Result<Arc<SigningKey>, AuthError> {
        if let Some(k) = self.signing_keys.get(&project) {
            return Ok(k.clone());
        }
        let stored = match self.meta.signing_key(project).await? {
            Some(s) => s,
            None => {
                let (kid, mut pkcs8) = SigningKey::generate()?;
                let sealed = envelope::seal_project_secret(
                    &self.master,
                    project,
                    SecretPurpose::SigningKey,
                    &pkcs8,
                );
                pkcs8.fill(0);
                self.meta
                    .insert_signing_key_if_absent(project, kid.as_str(), &sealed?)
                    .await?;
                // If a concurrent first request won, its key is read.
                self.meta
                    .signing_key(project)
                    .await?
                    .ok_or(DbError::Inconsistent("signing key missing after write"))?
            }
        };
        let (kid, sealed) = stored;
        let kid = KeyId::parse(&kid).ok_or(DbError::Inconsistent("signing_keys.kid"))?;
        let mut pkcs8 = envelope::open_project_secret(
            &self.master,
            project,
            SecretPurpose::SigningKey,
            &sealed,
        )?;
        let key = SigningKey::from_pkcs8(kid, &pkcs8);
        pkcs8.fill(0);
        let key = Arc::new(key?);
        self.signing_keys.insert(project, key.clone());
        Ok(key)
    }
}

fn now() -> UnixTime {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    UnixTime::from_secs(i64::try_from(secs).unwrap_or(i64::MAX))
}

/// Format check only; only a verification email proves the address really exists (not yet
/// implemented).
fn parse_email(raw: &str) -> Result<&str, AuthError> {
    let e = raw.trim();
    let ok = (3..=254).contains(&e.len())
        && !e.chars().any(|c| c.is_whitespace() || c.is_control())
        && e.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if ok {
        Ok(e)
    } else {
        Err(AuthError::InvalidEmail)
    }
}

/// The client part of a limit key: the IPv4 address or the IPv6 /64; `-` when unknown.
fn client_key(ip: Option<IpAddr>) -> String {
    match ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        None => "-".to_owned(),
    }
}

/// Key of the per-client password counter. Emails cannot contain spaces, so the separator cannot
/// be forged.
fn per_client(email: &str, client: &str) -> String {
    format!("{} {client}", email.trim().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_shape() {
        assert_eq!(
            parse_email("  alice@example.com ").unwrap(),
            "alice@example.com"
        );
        for bad in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "a b@c.d",
            "a@b@c",
            "a\n@b.c",
        ] {
            assert!(parse_email(bad).is_err(), "{bad:?}");
        }
    }
}
