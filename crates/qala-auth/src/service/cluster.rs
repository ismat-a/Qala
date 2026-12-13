//! Multi-node operation: shared attempt counters, cache invalidation over the `qala_cluster`
//! channel and the node heartbeat. Details: `docs/cluster.md`.

use sha2::{Digest, Sha256};
use tokio::sync::watch;

use super::*;

/// Which attempt limit.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Limit {
    /// Password attempts, per (project, email, client): a wrong guess from one client cannot lock
    /// the owner out on another.
    Login,
    /// Password attempts per (project, email) from all clients together: a looser cap against
    /// guessing spread over many addresses.
    LoginAny,
    /// Second-factor codes, per user.
    Mfa,
}

/// The outcome of an attempt.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Settle {
    /// Success: the counter is reset.
    Success,
    /// Wrong password / code: counted.
    Counted,
    /// Infrastructure error: the attempt is given back.
    Refund,
}

/// An event from the `qala_cluster` channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterEvent {
    /// One of the project's API keys was revoked / had its expiry changed / was deleted.
    Keys(ProjectId),
    /// A signing key was added / retired.
    Signing(ProjectId),
    /// The project status or CORS list changed, or the project was deleted.
    Project(ProjectId),
    /// The user's sign-out version changed (sign-out, password change, deletion).
    TokenVersion(ProjectId, Uuid),
}

impl ClusterEvent {
    pub fn parse(payload: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(payload).ok()?;
        let p = ProjectId::new(v["p"].as_i64()?)?;
        Some(match v["k"].as_str()? {
            "keys" => Self::Keys(p),
            "signing" => Self::Signing(p),
            "project" => Self::Project(p),
            "tv" => Self::TokenVersion(p, v["u"].as_str()?.parse().ok()?),
            _ => return None,
        })
    }
}

fn shared_key(limit: Limit, project: ProjectId, key: &str) -> [u8; 32] {
    let scope = match limit {
        Limit::Login => "login",
        Limit::LoginAny => "login_any",
        Limit::Mfa => "mfa",
    };
    let norm = key.trim().to_lowercase();
    Sha256::digest(format!("{scope}:{}:{norm}", project.get())).into()
}

impl Auth {
    /// Shares the sign-in and second-factor counters across all nodes (`rate_counters`). When off,
    /// the counters are in-process (single node, tests).
    pub fn with_shared_limits(mut self, on: bool) -> Self {
        self.shared_limits = on;
        self
    }

    fn local_limiter(&self, limit: Limit) -> &LoginLimiter {
        match limit {
            Limit::Login => &self.limiter,
            Limit::LoginAny => &self.login_any_limiter,
            Limit::Mfa => &self.mfa_limiter,
        }
    }

    /// Uses up one attempt; `TooManyAttempts` if locked.
    pub(crate) async fn limit_attempt(
        &self,
        limit: Limit,
        project: ProjectId,
        key: &str,
    ) -> Result<(), AuthError> {
        let local = self.local_limiter(limit);
        if !self.shared_limits {
            return local
                .attempt(project, key)
                .map_err(|retry_after_secs| AuthError::TooManyAttempts { retry_after_secs });
        }
        match self
            .meta
            .rate_hit(
                &shared_key(limit, project, key),
                local.max,
                local.window.as_secs(),
            )
            .await?
        {
            None => Ok(()),
            Some(retry_after_secs) => Err(AuthError::TooManyAttempts { retry_after_secs }),
        }
    }

    pub(crate) async fn limit_settle(
        &self,
        limit: Limit,
        project: ProjectId,
        key: &str,
        settle: Settle,
    ) {
        if !self.shared_limits {
            let local = self.local_limiter(limit);
            match settle {
                Settle::Success => local.succeed(project, key),
                Settle::Counted => {}
                Settle::Refund => local.refund(project, key),
            }
            return;
        }
        let k = shared_key(limit, project, key);
        let r = match settle {
            Settle::Success => self.meta.rate_reset(&k).await,
            Settle::Counted => Ok(()),
            Settle::Refund => self.meta.rate_refund(&k).await,
        };
        if let Err(e) = r {
            tracing::warn!(error = %e, "failed to update shared attempt counter");
        }
    }

    /// Announces a sign-out version change to other nodes (best effort; nodes see it anyway after
    /// at most `TV_CACHE_TTL`).
    pub(crate) async fn announce_token_version(&self, project: ProjectId, user: Uuid) {
        if let Err(e) = self.meta.cluster_notify("tv", project, Some(user)).await {
            tracing::warn!(error = %e, "failed to announce sign-out version");
        }
    }

    /// Removes the cache entries affected by an event.
    pub async fn apply_cluster_event(&self, ev: &ClusterEvent) {
        match *ev {
            ClusterEvent::Keys(p) => self.api_keys.retain(|_, v| v.0.project != p),
            ClusterEvent::Signing(p) => {
                self.signing_keys.remove(&p);
            }
            ClusterEvent::Project(p) => {
                self.api_keys.retain(|_, v| v.0.project != p);
                self.cors.remove(&p);
                self.signing_keys.remove(&p);
                // If inactive, the pool is closed; if active, it is reopened on the first request.
                self.registry.evict(p).await;
            }
            ClusterEvent::TokenVersion(p, u) => {
                self.token_versions.remove(&(p, u));
            }
        }
    }

    /// If the channel dropped, events missed in between are unknown, so every invalidatable cache
    /// is cleared.
    pub fn invalidate_all(&self) {
        self.api_keys.clear();
        self.cors.clear();
        self.signing_keys.clear();
        self.token_versions.clear();
    }

    /// Listens on the `qala_cluster` channel; if the connection drops, it clears the cache and
    /// reconnects.
    pub async fn run_cluster(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut backoff = Duration::from_millis(500);
        loop {
            let mut listener = match self.meta.cluster_listener().await {
                Ok(l) => {
                    backoff = Duration::from_millis(500);
                    // Events that may have been missed before connecting.
                    self.invalidate_all();
                    l
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to open cluster channel");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = stop.changed() => return,
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            loop {
                let n = tokio::select! {
                    n = listener.try_recv() => n,
                    _ = stop.changed() => return,
                };
                match n {
                    Ok(Some(n)) => match ClusterEvent::parse(n.payload()) {
                        Some(ev) => self.apply_cluster_event(&ev).await,
                        None => tracing::debug!(payload = n.payload(), "unknown cluster event"),
                    },
                    // Connection dropped; `try_recv` reconnects, but events may have been missed.
                    Ok(None) => self.invalidate_all(),
                    Err(e) => {
                        tracing::warn!(error = %e, "cluster channel dropped");
                        self.invalidate_all();
                        break;
                    }
                }
            }
        }
    }

    /// Node registration and heartbeat; the project rate limit is divided by the number of live
    /// nodes. The registration is removed on shutdown.
    pub async fn run_heartbeat(
        self: Arc<Self>,
        node: Uuid,
        name: String,
        version: String,
        every: Duration,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(every);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => break,
            }
            match self.meta.node_heartbeat(node, &name, &version).await {
                Ok(n) => self
                    .project_rate
                    .set_nodes(u32::try_from(n).unwrap_or(u32::MAX)),
                Err(e) => tracing::warn!(error = %e, "failed to write node heartbeat"),
            }
        }
        if let Err(e) = self.meta.node_leave(node).await {
            tracing::warn!(error = %e, "failed to remove node registration");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_parse() {
        let p = ProjectId::new(7).unwrap();
        assert_eq!(
            ClusterEvent::parse(r#"{"k":"keys","p":7}"#),
            Some(ClusterEvent::Keys(p))
        );
        let u = Uuid::now_v7();
        assert_eq!(
            ClusterEvent::parse(&format!(r#"{{"k":"tv","p":7,"u":"{u}"}}"#)),
            Some(ClusterEvent::TokenVersion(p, u))
        );
        for bad in [
            r#"{"k":"x","p":7}"#,
            r#"{"k":"keys","p":0}"#,
            r#"{"k":"tv","p":7}"#,
            "x",
        ] {
            assert_eq!(ClusterEvent::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn shared_keys_normalize_and_scope() {
        let p = ProjectId::new(1).unwrap();
        assert_eq!(
            shared_key(Limit::Login, p, " A@x.com"),
            shared_key(Limit::Login, p, "a@x.com")
        );
        assert_ne!(
            shared_key(Limit::Login, p, "a"),
            shared_key(Limit::Mfa, p, "a")
        );
    }
}
