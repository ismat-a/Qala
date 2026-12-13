//! Havuz kaydı: proje başına bir [`TenantPool`], ilk istekte tembel açılır, boşta kapanır.
//!
//! Bütçe eşzamanlı *transaction* sayısını sınırlar; açık bağlantılar ise boşta 60 sn kalır.
//! Toplamı sınırlamak için kayıttaki havuz sayısı `max_pools` ile tavanlıdır: açık bağlantı
//! en fazla `max_pools × max_connections_per_pool` olur. Tavan doluyken yeni proje en eski
//! boştaki havuzu kapatır; boşta havuz yoksa `Busy` (503) alır.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use qala_types::ProjectId;
use sqlx::postgres::PgSslMode;
use tokio::sync::OnceCell;

use crate::budget::Budget;
use crate::envelope::{self, MasterKeys};
use crate::error::DbError;
use crate::meta::{MetaDb, ProjectStatus};
use crate::pool::{TenantConnectOptions, TenantPool};

#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub host: String,
    pub port: u16,
    pub ssl_mode: PgSslMode,
    /// Proje başına havuz üst sınırı (`p_<id>_login` `CONNECTION LIMIT`'ini aşmamalı).
    pub max_connections_per_pool: u32,
    /// Aynı anda açık havuz sayısı. Önerilen: bütçe izni / `max_connections_per_pool`.
    pub max_pools: usize,
    /// Bu süre boyunca istenmeyen ve kimsenin tutmadığı havuz kapatılır.
    pub idle_after: Duration,
}

#[derive(Debug)]
struct Entry {
    pool: OnceCell<Arc<TenantPool>>,
    /// Kayıt oluşturulduğundan beri milisaniye.
    last_used: AtomicU64,
}

#[derive(Debug)]
pub struct PoolRegistry {
    pools: DashMap<ProjectId, Arc<Entry>>,
    meta: MetaDb,
    master: Arc<MasterKeys>,
    budget: Budget,
    config: RegistryConfig,
    epoch: Instant,
}

impl PoolRegistry {
    /// Her havuz aynı global `budget`'ı paylaşır.
    pub fn new(
        meta: MetaDb,
        master: Arc<MasterKeys>,
        budget: Budget,
        config: RegistryConfig,
    ) -> Self {
        Self {
            pools: DashMap::new(),
            meta,
            master,
            budget,
            config,
            epoch: Instant::now(),
        }
    }

    /// Projenin havuzu; yoksa meta'dan bilgileri okuyup açar. Aynı proje için eşzamanlı
    /// çağrılar tek havuz paylaşır.
    pub async fn get(&self, project: ProjectId) -> Result<Arc<TenantPool>, DbError> {
        loop {
            // DashMap kilitleri ifade sonunda bırakılır; `.await` sırasında tutulmaz.
            // Sıcak yol okuma kilidi; yazma kilidi yalnızca ilk istekte.
            let existing = self.pools.get(&project).map(|e| e.clone());
            let entry = match existing {
                Some(e) => e,
                None => {
                    self.make_room().await?;
                    self.pools
                        .entry(project)
                        .or_insert_with(|| {
                            Arc::new(Entry {
                                pool: OnceCell::new(),
                                last_used: AtomicU64::new(0),
                            })
                        })
                        .clone()
                }
            };
            entry.last_used.store(self.now_ms(), Ordering::Relaxed);

            match entry.pool.get_or_try_init(|| self.open(project)).await {
                Ok(pool) => {
                    let pool = pool.clone();
                    if self.is_current(project, &entry) {
                        return Ok(pool);
                    }
                    // Bu arada kayıttan çıkarılmış (boşta kapanış / evict): taze havuzla dene.
                    pool.close().await;
                }
                Err(e) => {
                    // Başarısız kayıt bırakılmaz: rastgele proje kimlikleri haritayı büyütmesin.
                    self.pools.remove_if(&project, |_, cur| {
                        Arc::ptr_eq(cur, &entry) && cur.pool.get().is_none()
                    });
                    return Err(e);
                }
            }
        }
    }

    /// Projenin havuzunu kayıttan çıkarır ve kapatır (silme akışı). Açık transaction'lar biter.
    pub async fn evict(&self, project: ProjectId) {
        if let Some((_, entry)) = self.pools.remove(&project)
            && let Some(pool) = entry.pool.get()
        {
            pool.close().await;
        }
    }

    /// Meta'da artık etkin olmayan projelerin havuzlarını kapatır (geri dönüşüm kutusu, silme;
    /// başka düğümde veya CLI'da yapılmış olabilir). Periyodik çağrılır; kapatılan sayıyı döner.
    pub async fn evict_inactive(&self) -> Result<usize, DbError> {
        let open: Vec<ProjectId> = self.pools.iter().map(|e| *e.key()).collect();
        let inactive = self.meta.inactive_projects(&open).await?;
        for project in &inactive {
            self.evict(*project).await;
        }
        Ok(inactive.len())
    }

    /// `idle_after` süresince istenmemiş ve kimsenin tutmadığı havuzları kapatır.
    /// Periyodik olarak çağrılır; kapatılan havuz sayısını döner.
    pub async fn evict_idle(&self) -> usize {
        let now = self.now_ms();
        let idle_ms = u64::try_from(self.config.idle_after.as_millis()).unwrap_or(u64::MAX);
        let mut closing = Vec::new();
        // `retain` shard kilidini tutar: kontrol ile çıkarma arasında yeni `get` araya giremez.
        self.pools.retain(|_, entry| {
            let Some(pool) = entry.pool.get() else {
                return true; // açılıyor
            };
            let idle = now.saturating_sub(entry.last_used.load(Ordering::Relaxed)) >= idle_ms;
            if idle && Arc::strong_count(pool) == 1 {
                closing.push(pool.clone());
                false
            } else {
                true
            }
        });
        for pool in &closing {
            pool.close().await;
        }
        closing.len()
    }

    /// Kayıttaki proje sayısı (açılmakta olanlar dahil).
    pub fn len(&self) -> usize {
        self.pools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }

    /// Tavan doluysa en uzun süredir kullanılmayan, kimsenin tutmadığı havuzu kapatır.
    // shortcut: eşzamanlı ilk istekler tavanı birkaç havuz aşabilir; kesin sınır gerekirse sayaçlı semafor.
    async fn make_room(&self) -> Result<(), DbError> {
        if self.pools.len() < self.config.max_pools {
            return Ok(());
        }
        let free = |e: &Arc<Entry>| e.pool.get().is_some_and(|p| Arc::strong_count(p) == 1);
        let oldest = self
            .pools
            .iter()
            .filter(|e| free(e.value()))
            .min_by_key(|e| e.last_used.load(Ordering::Relaxed))
            .map(|e| *e.key())
            .ok_or(DbError::Busy)?;
        if let Some((_, entry)) = self.pools.remove_if(&oldest, |_, e| free(e))
            && let Some(pool) = entry.pool.get()
        {
            pool.close().await;
        }
        Ok(())
    }

    async fn open(&self, project: ProjectId) -> Result<Arc<TenantPool>, DbError> {
        let creds = self
            .meta
            .tenant_credentials(project)
            .await?
            .ok_or(DbError::ProjectNotFound(project))?;
        match creds.status {
            ProjectStatus::Active => {}
            ProjectStatus::Provisioning | ProjectStatus::Warming => {
                return Err(DbError::ProjectNotReady {
                    project,
                    status: creds.status,
                });
            }
            ProjectStatus::SoftDeleted => return Err(DbError::ProjectGone(project)),
            ProjectStatus::Deleting | ProjectStatus::Deleted => {
                return Err(DbError::ProjectNotFound(project));
            }
        }
        let sealed = creds
            .secret
            .ok_or(DbError::Inconsistent("aktif projenin login sırrı yok"))?;
        let password = envelope::open_login_password(&self.master, project, &sealed)?;
        let opts = TenantConnectOptions {
            host: self.config.host.clone(),
            port: self.config.port,
            ssl_mode: self.config.ssl_mode,
            password,
            max_connections: self.config.max_connections_per_pool,
        };
        tracing::debug!(%project, "proje havuzu açıldı");
        Ok(Arc::new(TenantPool::connect_lazy(
            project,
            &opts,
            self.budget.clone(),
        )))
    }

    fn is_current(&self, project: ProjectId, entry: &Arc<Entry>) -> bool {
        self.pools
            .get(&project)
            .is_some_and(|cur| Arc::ptr_eq(&cur, entry))
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}
