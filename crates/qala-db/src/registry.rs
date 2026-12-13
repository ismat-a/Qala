//! Pool registry: one [`TenantPool`] per project, opened lazily on the first request and closed
//! when idle.
//!
//! The budget limits concurrent *transactions*; idle open connections linger for 60 s. To bound the
//! total, the number of pools in the registry is capped by `max_pools`: open connections are at
//! most `max_pools × max_connections_per_pool`. When the cap is reached, a new project closes the
//! oldest idle pool; if no pool is idle it gets `Busy` (503).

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
    /// Per-project pool limit (must not exceed the `CONNECTION LIMIT` of `p_<id>_login`).
    pub max_connections_per_pool: u32,
    /// Number of pools open at once. Recommended: budget permits / `max_connections_per_pool`.
    pub max_pools: usize,
    /// A pool not requested for this long and held by no one is closed.
    pub idle_after: Duration,
}

#[derive(Debug)]
struct Entry {
    pool: OnceCell<Arc<TenantPool>>,
    /// Milliseconds since the registry was created.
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
    /// Every pool shares the same global `budget`.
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

    /// The project's pool; if missing, reads the details from meta and opens it. Concurrent calls
    /// for the same project share one pool.
    pub async fn get(&self, project: ProjectId) -> Result<Arc<TenantPool>, DbError> {
        loop {
            // DashMap locks are released at the end of the expression, not held across `.await`.
            // The hot path takes a read lock; the write lock only on the first request.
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
                    // Removed from the registry meanwhile (idle close / evict): retry with a fresh
                    // pool.
                    pool.close().await;
                }
                Err(e) => {
                    // Failed entries are not kept, so random project ids cannot grow the map.
                    self.pools.remove_if(&project, |_, cur| {
                        Arc::ptr_eq(cur, &entry) && cur.pool.get().is_none()
                    });
                    return Err(e);
                }
            }
        }
    }

    /// Removes the project's pool from the registry and closes it (delete flow). Open transactions
    /// finish.
    pub async fn evict(&self, project: ProjectId) {
        if let Some((_, entry)) = self.pools.remove(&project)
            && let Some(pool) = entry.pool.get()
        {
            pool.close().await;
        }
    }

    /// Closes the pools of projects no longer active in meta (recycle bin, delete; possibly done
    /// on another node or via the CLI). Called periodically; returns the number closed.
    pub async fn evict_inactive(&self) -> Result<usize, DbError> {
        let open: Vec<ProjectId> = self.pools.iter().map(|e| *e.key()).collect();
        let inactive = self.meta.inactive_projects(&open).await?;
        for project in &inactive {
            self.evict(*project).await;
        }
        Ok(inactive.len())
    }

    /// Closes pools not requested for `idle_after` and held by no one.
    /// Called periodically; returns the number of pools closed.
    pub async fn evict_idle(&self) -> usize {
        let now = self.now_ms();
        let idle_ms = u64::try_from(self.config.idle_after.as_millis()).unwrap_or(u64::MAX);
        let mut closing = Vec::new();
        // `retain` holds the shard lock: no new `get` can slip in between check and removal.
        self.pools.retain(|_, entry| {
            let Some(pool) = entry.pool.get() else {
                return true; // opening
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

    /// Number of projects in the registry (including those being opened).
    pub fn len(&self) -> usize {
        self.pools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }

    /// If the cap is reached, closes the least recently used pool that no one holds.
    // shortcut: concurrent first requests can exceed the cap by a few pools; if a hard limit is
    // needed, use a counting semaphore.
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
            .ok_or(DbError::Inconsistent("active project has no login secret"))?;
        let password = envelope::open_login_password(&self.master, project, &sealed)?;
        let opts = TenantConnectOptions {
            host: self.config.host.clone(),
            port: self.config.port,
            ssl_mode: self.config.ssl_mode,
            password,
            max_connections: self.config.max_connections_per_pool,
        };
        tracing::debug!(%project, "project pool opened");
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
