//! Failed attempt limit: at most `max` attempts per (project, key) within the window, after which
//! attempts are rejected until the window ends, without even reaching Argon2. This is the
//! in-process counter; with several nodes `qala serve` keeps the same counters in meta
//! (`Auth::with_shared_limits`). For passwords the key is (email, client) with a looser total per
//! email, so one client cannot lock the owner out elsewhere (`Auth::login`).

use std::time::{Duration, Instant};

use dashmap::DashMap;
use qala_types::ProjectId;

pub const MAX_FAILURES: u32 = 5;
pub const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Entry cap. When full, expired entries are purged first, then unlocked ones; locks are kept.
// shortcut: if the cap fills with locked entries only (~500k failed Argon2 runs within the window),
// all are dropped; a per-project cap comes if that is ever needed.
const MAX_ENTRIES: usize = 100_000;

#[derive(Debug)]
pub struct LoginLimiter {
    pub(crate) max: u32,
    pub(crate) window: Duration,
    cap: usize,
    seen: DashMap<(ProjectId, String), (u32, Instant)>,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new(MAX_FAILURES, WINDOW)
    }
}

impl LoginLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            cap: MAX_ENTRIES,
            seen: DashMap::new(),
        }
    }

    fn key(project: ProjectId, email: &str) -> (ProjectId, String) {
        (project, email.trim().to_lowercase())
    }

    /// Uses up one attempt; if locked, returns the seconds left. Check and count happen in one
    /// step, so parallel requests cannot share the same free attempt.
    pub fn attempt(&self, project: ProjectId, email: &str) -> Result<(), u32> {
        if self.seen.len() >= self.cap {
            self.seen.retain(|_, (_, s)| s.elapsed() < self.window);
        }
        if self.seen.len() >= self.cap {
            self.seen.retain(|_, (n, _)| *n >= self.max);
        }
        if self.seen.len() >= self.cap {
            self.seen.clear();
        }
        let mut e = self
            .seen
            .entry(Self::key(project, email))
            .or_insert((0, Instant::now()));
        if e.1.elapsed() >= self.window {
            *e = (0, Instant::now());
        }
        if e.0 >= self.max {
            let left = self.window.saturating_sub(e.1.elapsed());
            return Err(u32::try_from(left.as_secs().max(1)).unwrap_or(u32::MAX));
        }
        e.0 += 1;
        Ok(())
    }

    /// Gives the attempt back when it should not count (infrastructure error). An entry whose
    /// counter drops to zero is removed, so cheap attempts rejected in the queue cannot fill the
    /// table.
    pub fn refund(&self, project: ProjectId, email: &str) {
        self.seen.remove_if_mut(&Self::key(project, email), |_, e| {
            e.0 = e.0.saturating_sub(1);
            e.0 == 0
        });
    }

    pub fn succeed(&self, project: ProjectId, email: &str) {
        self.seen.remove(&Self::key(project, email));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_after_max_attempts_and_resets() {
        let p = ProjectId::new(1).unwrap();
        let l = LoginLimiter::new(2, Duration::from_secs(60));
        assert!(l.attempt(p, "A@x.com").is_ok());
        assert!(l.attempt(p, " a@x.com ").is_ok());
        assert!(l.attempt(p, "a@X.com").is_err());
        assert!(l.attempt(p, "b@x.com").is_ok());
        l.succeed(p, "a@x.com");
        assert!(l.attempt(p, "a@x.com").is_ok());
    }

    #[test]
    fn refund_returns_the_attempt() {
        let p = ProjectId::new(1).unwrap();
        let l = LoginLimiter::new(1, Duration::from_secs(60));
        assert!(l.attempt(p, "a@x.com").is_ok());
        l.refund(p, "a@x.com");
        assert!(l.seen.is_empty());
        assert!(l.attempt(p, "a@x.com").is_ok());
        assert!(l.attempt(p, "a@x.com").is_err());
    }

    #[test]
    fn window_expiry_unlocks() {
        let p = ProjectId::new(1).unwrap();
        let l = LoginLimiter::new(1, Duration::from_millis(20));
        assert!(l.attempt(p, "a@x.com").is_ok());
        assert!(l.attempt(p, "a@x.com").is_err());
        std::thread::sleep(Duration::from_millis(40));
        assert!(l.attempt(p, "a@x.com").is_ok());
    }

    #[test]
    fn entry_count_is_capped() {
        let p = ProjectId::new(1).unwrap();
        let mut l = LoginLimiter::new(1, Duration::from_secs(60));
        l.cap = 3;
        for i in 0..10 {
            assert!(l.attempt(p, &format!("u{i}@x.com")).is_ok());
            assert!(l.seen.len() <= 3);
        }
    }

    #[test]
    fn locks_survive_capacity_pressure() {
        let (p, q) = (ProjectId::new(1).unwrap(), ProjectId::new(2).unwrap());
        let mut l = LoginLimiter::new(2, Duration::from_secs(60));
        l.cap = 3;
        assert!(l.attempt(q, "victim@x.com").is_ok());
        assert!(l.attempt(q, "victim@x.com").is_ok());
        assert!(l.attempt(q, "victim@x.com").is_err());
        for i in 0..10 {
            assert!(l.attempt(p, &format!("u{i}@x.com")).is_ok());
        }
        assert!(l.attempt(q, "victim@x.com").is_err());
    }
}

/// Per-project request bucket (token bucket): `rate` tokens refill per second, at most `burst`
/// accumulate. It is in-process; with multiple nodes each node divides the limit by the number of
/// live nodes (`set_nodes`), so the total stays around `rate` (as long as the load balancer
/// spreads requests evenly).
#[derive(Debug)]
pub struct ProjectRate {
    rate: f64,
    burst: f64,
    nodes: std::sync::atomic::AtomicU32,
    buckets: DashMap<ProjectId, (f64, Instant)>,
}

impl ProjectRate {
    /// No limit if `rate` is 0.
    pub fn new(rate: u32, burst: u32) -> Self {
        Self {
            rate: f64::from(rate),
            burst: f64::from(burst.max(rate).max(1)),
            nodes: std::sync::atomic::AtomicU32::new(1),
            buckets: DashMap::new(),
        }
    }

    /// Number of live nodes (at least 1).
    pub fn set_nodes(&self, n: u32) {
        self.nodes
            .store(n.max(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// Spends one token; if the bucket is empty, returns the seconds until one token refills
    /// (at least 1).
    pub fn take(&self, project: ProjectId) -> Result<(), u32> {
        if self.rate <= 0.0 {
            return Ok(());
        }
        let n = f64::from(self.nodes.load(std::sync::atomic::Ordering::Relaxed).max(1));
        let (rate, burst) = (self.rate / n, (self.burst / n).max(1.0));
        let now = Instant::now();
        let mut e = self.buckets.entry(project).or_insert((burst, now));
        let (tokens, last) = *e;
        let tokens = (tokens + now.duration_since(last).as_secs_f64() * rate).min(burst);
        if tokens < 1.0 {
            *e = (tokens, now);
            let wait = ((1.0 - tokens) / rate).ceil().max(1.0);
            return Err(wait as u32);
        }
        *e = (tokens - 1.0, now);
        Ok(())
    }
}

#[cfg(test)]
mod rate_tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_limits_per_project() {
        let r = ProjectRate::new(1, 3);
        let (a, b) = (ProjectId::new(1).unwrap(), ProjectId::new(2).unwrap());
        for _ in 0..3 {
            assert!(r.take(a).is_ok());
        }
        assert_eq!(r.take(a), Err(1));
        assert!(r.take(b).is_ok());
        // With two nodes each one grants half (4/2 = 2 attempts).
        let r = ProjectRate::new(4, 4);
        r.set_nodes(2);
        assert!(r.take(a).is_ok() && r.take(a).is_ok());
        assert!(r.take(a).is_err());
        assert!(ProjectRate::new(0, 0).take(a).is_ok());
    }
}
