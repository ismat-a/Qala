//! Kayıt, giriş, token ve API anahtarı doğrulaması. Proje verisine yalnızca `ScopedTx` ile gidilir:
//! kayıt / giriş `anon` rolündeki `auth.create_user` / `auth.login_lookup` fonksiyonlarını,
//! kullanıcı bilgisi RLS altındaki `auth.users`'ı kullanır.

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
/// Bir taşımada okunan en çok olay.
const RELAY_BATCH: i32 = 200;
/// `tv` önbelleğinin kayıt tavanı.
const TV_CACHE_CAP: usize = 100_000;
/// Önbellekteki `tv` bu süreden eskiyse DB'den yeniden okunur: çok kopyalı çalışmada başka
/// kopyada yapılan çıkış en geç bu kadar sonra burada da etkili olur.
pub const TV_CACHE_TTL: Duration = Duration::from_secs(15);
/// Kullanılmış refresh token bu süre içinde yeniden sunulursa istemcinin yanıtı kaybettiği
/// varsayılır: aynı oturumda yeni bir çift verilir. Sonrasında yeniden kullanım çalınma sayılır.
pub const REFRESH_GRACE: Duration = Duration::from_secs(30);
/// Tolerans penceresinin üst sınırı (uzun pencere çalınmış token'a zaman tanır).
pub const REFRESH_GRACE_MAX: Duration = Duration::from_secs(60);
/// Geçerli anahtar bu süre önbellekte kalır; iptal en geç bu kadar sonra etkili olur
/// (iptal başka süreçten, CLI'dan gelir).
pub const API_KEY_TTL: Duration = Duration::from_secs(60);
/// IP başına (proje içinde) pencere içinde en çok auth isteği.
// shortcut: sayılar sabit; aynı NAT arkasındaki çok kullanıcı sınırı paylaşır, ayar modülüyle yapılandırılır.
pub const IP_MAX_REQUESTS: u32 = 30;
const IP_WINDOW: Duration = Duration::from_secs(60);
/// CORS listesi önbelleğinin kayıt tavanı (preflight kimliksizdir, uydurma proje kimlikleri gelebilir).
const CORS_CACHE_CAP: usize = 10_000;

type CorsList = Option<Arc<[String]>>;

/// Başarılı kayıt / giriş yanıtı.
#[derive(Debug, Serialize)]
pub struct Session {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    /// Oturum kimliği (`GET /auth/sessions` listesindeki `id`).
    pub session_id: Uuid,
    pub user: UserRef,
}

/// Açık oturum; zamanlar unix saniye.
#[derive(Debug, Serialize)]
pub struct SessionView {
    pub id: Uuid,
    pub started_at: i64,
    pub last_refreshed_at: i64,
    pub expires_at: i64,
}

/// Doğrulanmış API anahtarı.
#[derive(Debug, Clone)]
pub struct VerifiedKey {
    pub id: ApiKeyId,
    pub project: ProjectId,
    pub kind: KeyKind,
}

impl VerifiedKey {
    /// `sk` anahtarıysa servis bağlamı (`service` rolü, BYPASSRLS).
    pub fn service(&self) -> Option<Service> {
        (self.kind == KeyKind::Secret).then(|| Service::from_verified_key(self.project, self.id))
    }
}

/// JSON Web Key Set (RFC 7517): projenin imza doğrulama anahtarları.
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
    limiter: LoginLimiter,
    /// İkinci adım denemeleri, kullanıcı başına.
    mfa_limiter: LoginLimiter,
    ip_limiter: LoginLimiter,
    /// Proje → (CORS listesi, okunduğu an).
    cors: DashMap<ProjectId, (CorsList, Instant)>,
    // shortcut: hiç boşalmaz; imza anahtarı rotasyonu gelince TTL veya sürüm sayacı.
    signing_keys: DashMap<ProjectId, Arc<SigningKey>>,
    /// Geçerli anahtar → (anahtar, doğrulandığı an, süreliyse geçersizleştiği an).
    api_keys: DashMap<TokenHash, (VerifiedKey, Instant, Option<Instant>)>,
    /// Son yazımdan beri kullanılan anahtarlar; `flush_key_usage` topluca `last_used_at` yazar.
    used_keys: DashMap<ApiKeyId, ()>,
    api_key_ttl: Duration,
    /// Güncel `tv` → (sürüm, okunduğu an). Bu kopyadaki çıkış anında etkilidir; başka kopyadaki
    /// çıkış en geç `tv_ttl` sonra.
    token_versions: DashMap<(ProjectId, Uuid), (u32, Instant)>,
    tv_ttl: Duration,
    refresh_grace: Duration,
    project_rate: ProjectRate,
    usage: Usage,
    /// Deneme sayaçları meta'da, tüm düğümlerde ortak (`with_shared_limits`).
    shared_limits: bool,
}

/// Data API'de proje başına saniyede istek (süreç başına); patlama payı iki katı.
pub const DEFAULT_PROJECT_RPS: u32 = 200;

impl Auth {
    /// `max_concurrent_hashes`: aynı anda çalışan Argon2 sayısı (her biri ~19 MiB).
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

    /// Data API proje hız sınırı (saniyede istek, patlama payı); `rps` 0: sınır yok.
    pub fn with_project_rate(mut self, rps: u32, burst: u32) -> Self {
        self.project_rate = ProjectRate::new(rps, burst);
        self
    }

    pub fn meta(&self) -> &MetaDb {
        &self.meta
    }

    /// Projenin veritabanında (`qala.events`) bekleyen olayları webhook teslim kuyruğuna taşır;
    /// taşınan olay sayısı. Olaylar işin kendi transaction'ında yazılır (tetikleyiciler), burada
    /// yalnızca taşınır: süreç arada çökerse olay kaybolmaz, sonraki taşımada gider. Tenant
    /// migration 5'i henüz almamış projede iş yoktur.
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

    /// Yazma isteğinden sonra hemen taşır; hata isteği bozmaz (olay yerinde kalır, düzenli
    /// tarama ya da sonraki yazma taşır).
    pub async fn relay_events_now(&self, project: ProjectId) {
        if let Err(e) = self.relay_events(project).await {
            tracing::warn!(%project, error = %e, "olaylar webhook kuyruğuna taşınamadı");
        }
    }

    /// Bir Data API isteği: hız sınırı ve sayaç. Sınıra takılan istek ayrıca sayılır.
    pub fn admit_rest(&self, project: ProjectId) -> Result<(), AuthError> {
        if let Err(retry_after_secs) = self.project_rate.take(project) {
            self.usage.record(project, Metric::RateLimited);
            return Err(AuthError::TooManyAttempts { retry_after_secs });
        }
        self.usage.record(project, Metric::Rest);
        Ok(())
    }

    /// Kullanım sayacını artırır (yalnızca bellekte).
    pub fn record_usage(&self, project: ProjectId, metric: Metric) {
        self.usage.record(project, metric);
    }

    /// Bellekteki kullanım sayaçlarını meta'ya ekler; yazılamazsa sayaçlar korunur.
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

    /// Refresh tolerans penceresi; `REFRESH_GRACE_MAX` ile sınırlanır.
    pub fn with_refresh_grace(mut self, grace: Duration) -> Self {
        self.refresh_grace = grace.min(REFRESH_GRACE_MAX);
        self
    }

    /// `tv` önbelleğinin süresi (testler başka kopyadaki çıkışı beklemeden görmek için kısaltır).
    pub fn with_tv_ttl(mut self, ttl: Duration) -> Self {
        self.tv_ttl = ttl;
        self
    }

    /// Anahtar önbelleğinin süresi (testler iptali beklemeden görmek için kısaltır).
    pub fn with_api_key_ttl(mut self, ttl: Duration) -> Self {
        self.api_key_ttl = ttl;
        self
    }

    pub fn registry(&self) -> &Arc<PoolRegistry> {
        &self.registry
    }

    /// `apikey` başlığı bu projenin geçerli (iptal edilmemiş, süresi dolmamış) anahtarı mı.
    pub async fn check_api_key(
        &self,
        project: ProjectId,
        key: &str,
    ) -> Result<VerifiedKey, AuthError> {
        // Biçim ve sağlama toplamı veritabanına gitmeden: uydurma anahtar sorgu üretmez.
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
        // Süre sorgudan önce başlar: gecikmiş olumlu yanıt iptalden sonra tam TTL kazanamaz.
        let checked_at = Instant::now();
        // shortcut: bilinmeyen (ama biçimi ve CRC'si doğru) anahtarlar önbelleğe alınmaz, her biri bir meta sorgusu.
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

    /// Son çağrıdan beri kullanılan anahtarların `last_used_at`'ını tek sorguyla yazar
    /// (`qala serve` birkaç saniyede bir çağırır). Yazılan anahtar sayısı.
    pub async fn flush_key_usage(&self) -> Result<usize, AuthError> {
        let ids: Vec<ApiKeyId> = self.used_keys.iter().map(|e| *e.key()).collect();
        for id in &ids {
            self.used_keys.remove(id);
        }
        if let Err(e) = self.meta.touch_api_keys(&ids).await {
            // yazılamadıysa bir sonraki turda yeniden denenir
            for id in ids {
                self.used_keys.insert(id, ());
            }
            return Err(e.into());
        }
        Ok(ids.len())
    }

    /// Parola ve token uçları için IP sınırı: her istek sayılır. IPv6 /64 tek istemcidir.
    pub fn check_ip(&self, project: ProjectId, ip: IpAddr) -> Result<(), AuthError> {
        let client = match ip.to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        };
        self.ip_limiter
            .attempt(project, &client)
            .map_err(|retry_after_secs| AuthError::TooManyAttempts { retry_after_secs })
    }

    /// Projeye özel CORS listesi (`None`: atanmamış), `API_KEY_TTL` kadar önbellekte.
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

    /// Mevcut parolayı doğrulayıp yenisini yazar. Sürüm artar: diğer tüm oturumlar kapanır,
    /// çağırana yeni bir oturum döner.
    pub async fn change_password(
        &self,
        ctx: &Ctx<Authed>,
        current: &str,
        new: &str,
    ) -> Result<Session, AuthError> {
        let project = ctx.project();
        let user = self.user(ctx).await?;
        let current = Password::for_login(current).map_err(|_| AuthError::InvalidCredentials)?;
        let new_hash = self
            .hasher
            .hash(Password::parse_with(new, &[user.email.as_str()])?)
            .await?;
        // Girişle aynı sayaç: çalınmış access token parola denemesine sınırsız kapı açmaz.
        self.limit_attempt(Limit::Login, project, &user.email)
            .await?;
        let r = self
            .write_password(project, user.id, &user.email, current, new_hash)
            .await;
        let settle = match &r {
            Ok(_) => Settle::Success,
            Err(AuthError::InvalidCredentials) => Settle::Counted,
            Err(_) => Settle::Refund,
        };
        self.limit_settle(Limit::Login, project, &user.email, settle)
            .await;
        let tv = r?;
        let id = *user.id.as_uuid();
        let below = i32::try_from(tv).map_err(|_| AuthError::Internal("token_version taştı"))?;
        self.meta.revoke_refresh_tokens(project, id, below).await?;
        self.session(project, user.id, tv, None).await
    }

    /// Yeni `token_version`.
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
            // Commit olmuş, yanıtı kaybolmuş olabilir: sonraki doğrulama sürümü DB'den okur.
            self.token_versions.remove(&(project, id));
        }
        // Diğer düğümler önbellekteki eski sürümü bıraksın.
        self.announce_token_version(project, id).await;
        // NULL: arada parola başka istekle değişti.
        let tv = written?.ok_or(AuthError::InvalidCredentials)?;
        let tv = u32::try_from(tv).map_err(|_| AuthError::Internal("token_version negatif"))?;
        Ok(self.remember_token_version(project, id, tv))
    }

    pub async fn signup(
        &self,
        project: ProjectId,
        email: &str,
        password: &str,
    ) -> Result<Session, AuthError> {
        let email = parse_email(email)?;
        // Ağır iş bağlantı tutulmadan önce.
        let hash = self
            .hasher
            .hash(Password::parse_with(password, &[email])?)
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

    /// Aynı (proje, e-posta) için art arda başarısız denemeler sınırlanır; kilitliyken doğru parola da reddedilir.
    pub async fn login(
        &self,
        project: ProjectId,
        email: &str,
        password: &str,
    ) -> Result<LoginResult, AuthError> {
        // Biçimi bozuk girdi sayaca ve Argon2'ye ulaşmaz; sayaç anahtarı en çok 254 bayt.
        let email = parse_email(email).map_err(|_| AuthError::InvalidCredentials)?;
        let password = Password::for_login(password).map_err(|_| AuthError::InvalidCredentials)?;
        // Hak doğrulamadan önce düşülür: paralel denemeler sınırı aşamaz.
        self.limit_attempt(Limit::Login, project, email).await?;
        let r = self.try_login(project, email, password).await;
        let settle = match &r {
            Ok(_) => Settle::Success,
            Err(AuthError::InvalidCredentials) => Settle::Counted,
            // Altyapı hatası (veritabanı, kuyruk) deneme sayılmaz.
            Err(_) => Settle::Refund,
        };
        self.limit_settle(Limit::Login, project, email, settle)
            .await;
        r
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
        // Bağlantı Argon2'den önce havuza döner.
        tx.commit().await?;
        let (id, tv, stored) = match row {
            Some((id, hash, tv)) => (Some(id), tv, Some(hash)),
            None => (None, 0, None),
        };
        if !self.hasher.verify(password, stored).await? {
            return Err(AuthError::InvalidCredentials);
        }
        let id = id.ok_or(AuthError::InvalidCredentials)?;
        let tv = u32::try_from(tv).map_err(|_| AuthError::Internal("token_version negatif"))?;
        self.after_password(project, id, tv).await
    }

    /// Refresh token'ı döndürür: eski token tükenir, aynı oturumda yeni access + refresh çifti döner.
    /// Kullanılmış token tolerans penceresi içinde yeniden sunulursa (yanıt yolda kaybolmuş) önceki
    /// halef silinir ve yeni çift verilir; pencereden sonra sunulursa çalınma varsayılır ve
    /// kullanıcının tüm oturumları kapanır.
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

    /// Token'ın nesli hâlâ güncel mi: tüketimle yarışan bir çıkış / yeniden kullanım sürümü
    /// artırdıysa eski nesil sürmez. Önbellek değil veritabanı: sürüm başka yoldan da artmış olabilir.
    async fn current_generation(
        &self,
        project: ProjectId,
        rt: &RefreshToken,
    ) -> Result<u32, AuthError> {
        let tv = u32::try_from(rt.token_version)
            .map_err(|_| AuthError::Internal("token_version negatif"))?;
        let current = self
            .token_version_call(project, rt.user, "auth.current_token_version")
            .await?;
        if current != Some(tv) {
            return Err(AuthError::InvalidToken);
        }
        Ok(tv)
    }

    /// Token'ın sahibinin tüm oturumlarını kapatır. Bilinmeyen veya süresi dolmuş token sessizce geçer.
    pub async fn logout(&self, project: ProjectId, token: &str) -> Result<(), AuthError> {
        let hash = TokenHash::of(&SecretString::from(token.to_owned()));
        if let Some(rt) = self.meta.refresh_token(project, &hash).await? {
            self.end_sessions(project, rt.user, rt.token_version)
                .await?;
        }
        Ok(())
    }

    /// Kullanıcının açık oturumları (en son yenilenen önce).
    pub async fn sessions(&self, ctx: &Ctx<Authed>) -> Result<Vec<SessionView>, AuthError> {
        let tv = i32::try_from(ctx.claims().tv())
            .map_err(|_| AuthError::Internal("token_version taştı"))?;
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

    /// Kullanıcının tek bir oturumunu kapatır: o oturumun refresh token'ı artık yenilenemez. O
    /// oturumdan verilmiş access token süresi (en çok 15 dk) dolana kadar geçerlidir; hepsini hemen
    /// düşürmek için `logout`. Oturum bu kullanıcının değilse veya yoksa `false`.
    pub async fn revoke_session(&self, ctx: &Ctx<Authed>, id: Uuid) -> Result<bool, AuthError> {
        Ok(self
            .meta
            .revoke_session(ctx.project(), *ctx.user().as_uuid(), id)
            .await?)
    }

    /// Projenin JWKS'si. Proje etkin değilse (yok, silinmiş) hata; anahtar yoksa üretilir.
    pub async fn jwks(&self, project: ProjectId) -> Result<Jwks, AuthError> {
        if !self.signing_keys.contains_key(&project) {
            // Anahtarı olmayan bir proje kimliği için anahtar üretmeden önce proje etkin mi.
            self.registry.get(project).await?;
        }
        let key = self.signing_key(project).await?;
        Ok(Jwks {
            keys: vec![key.public_jwk()],
        })
    }

    /// Token'ın nesli (`token_tv`) güncelse kullanıcının oturumlarını kapatır: eski nesilden kalmış
    /// bir token yeni oturumlara dokunamaz. Önce sürüm artar, sonra eski nesil refresh token'lar
    /// silinir: artış başarısız olursa token yerinde kalır ve çıkış yeniden denenebilir.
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
        let new = i32::try_from(new).map_err(|_| AuthError::Internal("token_version taştı"))?;
        Ok(self.meta.revoke_refresh_tokens(project, user, new).await?)
    }

    /// `Authorization: Bearer` token'ından oturumlu bağlam.
    pub async fn authenticate(
        &self,
        project: ProjectId,
        token: &str,
    ) -> Result<Ctx<Authed>, AuthError> {
        let claims = self
            .signing_key(project)
            .await?
            .verify(token, project, now())?;
        // Çıkıştan önce verilmiş token'lar `tv` yüzünden burada düşer.
        let current = self
            .current_token_version(project, *claims.sub().as_uuid())
            .await?;
        if current != Some(claims.tv()) {
            return Err(AuthError::InvalidToken);
        }
        Ok(Ctx::authed(project, claims)?)
    }

    /// Çıkış sürümü; bilinmeyen kullanıcı için `None`.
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

    /// Sürümü artırır ve önbelleği günceller; yeni sürüm (kullanıcı yoksa `None`).
    async fn bump_token_version(
        &self,
        project: ProjectId,
        user: Uuid,
    ) -> Result<Option<u32>, AuthError> {
        let r = self
            .token_version_call(project, user, "auth.bump_token_version")
            .await;
        if r.is_err() {
            // Commit olmuş, yanıtı kaybolmuş olabilir: sonraki doğrulama sürümü DB'den okur.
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
        let tv = u32::try_from(tv).map_err(|_| AuthError::Internal("token_version negatif"))?;
        Ok(Some(self.remember_token_version(project, user, tv)))
    }

    /// Sürümü önbelleğe işler; geçerli (en büyük) sürümü döner.
    fn remember_token_version(&self, project: ProjectId, user: Uuid, tv: u32) -> u32 {
        // Sürüm yalnızca artar: çıkıştan önce başlamış bir okuma eski değeri geri yazamaz. Önbellek
        // dolunca temizlenmez (temizlik bu korumayı siler); yeni kullanıcılar her seferinde DB'den okunur.
        // shortcut: kayıtlar hiç çıkmaz (silinen projeler dahil, en çok TV_CACHE_CAP); silinen
        // kullanıcının kaydı silmede çıkarılır.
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

    /// Oturumdaki kullanıcı; RLS kendi satırı dışında bir şey göstermez.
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

    /// Yeni access + refresh çifti. `family`: döndürülen oturumun `(kimlik, başlangıç)`'ı; `None`
    /// ise yeni oturum.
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
                i32::try_from(tv).map_err(|_| AuthError::Internal("token_version taştı"))?,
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

    /// Önbellekte yoksa meta'dan okur; projede hiç yoksa üretip yazar.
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
                // Eşzamanlı ilk istek kazandıysa onun anahtarı okunur.
                self.meta
                    .signing_key(project)
                    .await?
                    .ok_or(DbError::Inconsistent("imza anahtarı yazıldıktan sonra yok"))?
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

/// Biçim denetimi; adresin gerçekten var olduğunu yalnızca doğrulama e-postası kanıtlar (henüz yok).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_shape() {
        assert_eq!(parse_email("  ali@ornek.com ").unwrap(), "ali@ornek.com");
        for bad in [
            "",
            "ali",
            "@ornek.com",
            "ali@",
            "a b@c.d",
            "a@b@c",
            "a\n@b.c",
        ] {
            assert!(parse_email(bad).is_err(), "{bad:?}");
        }
    }
}
