//! Başarısız giriş sınırı: aynı (proje, e-posta) için pencere içinde en çok `MAX_FAILURES` deneme,
//! sonra pencere bitene kadar Argon2'ye bile gitmeden reddedilir.
// shortcut: süreç içi sayaç; çok kopyalı çalışınca sınır kopya başına işler, o zaman paylaşılan depo.
// Bilinen ödünleşim: saldırgan, hedef e-postayı kilitleyerek sahibini pencere boyunca dışarıda bırakabilir.

use std::time::{Duration, Instant};

use dashmap::DashMap;
use qala_types::ProjectId;

pub const MAX_FAILURES: u32 = 5;
pub const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Kayıt tavanı. Dolunca önce süresi dolanlar, sonra kilitli olmayanlar temizlenir; kilitler korunur.
// shortcut: tavan yalnızca kilitli kayıtlarla dolarsa (pencere içinde ~500k başarısız Argon2) hepsi
// düşer; proje başına tavan gerekirse o zaman.
const MAX_ENTRIES: usize = 100_000;

#[derive(Debug)]
pub struct LoginLimiter {
    max: u32,
    window: Duration,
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

    /// Bir deneme hakkı düşer; kilitliyse kalan saniye. Kontrol ve sayım tek adımda: paralel
    /// istekler aynı boş hakkı paylaşamaz.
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

    /// Deneme sayılmamalıysa (altyapı hatası) hakkı geri verir. Sayacı sıfıra inen kayıt silinir:
    /// kuyrukta reddedilen ucuz denemeler tabloyu dolduramaz.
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
        assert!(l.attempt(q, "kurban@x.com").is_ok());
        assert!(l.attempt(q, "kurban@x.com").is_ok());
        assert!(l.attempt(q, "kurban@x.com").is_err());
        for i in 0..10 {
            assert!(l.attempt(p, &format!("u{i}@x.com")).is_ok());
        }
        assert!(l.attempt(q, "kurban@x.com").is_err());
    }
}

/// Proje başına istek kovası (token bucket): saniyede `rate` jeton dolar, en çok `burst` birikir.
// shortcut: süreç içi; çok kopyalı çalışınca sınır kopya başına işler (toplam = kopya × rate).
#[derive(Debug)]
pub struct ProjectRate {
    rate: f64,
    burst: f64,
    buckets: DashMap<ProjectId, (f64, Instant)>,
}

impl ProjectRate {
    /// `rate` 0 ise sınır yok.
    pub fn new(rate: u32, burst: u32) -> Self {
        Self {
            rate: f64::from(rate),
            burst: f64::from(burst.max(rate).max(1)),
            buckets: DashMap::new(),
        }
    }

    /// Bir jeton harcar; kova boşsa bir jetonun dolmasına kalan saniye (en az 1).
    pub fn take(&self, project: ProjectId) -> Result<(), u32> {
        if self.rate <= 0.0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut e = self.buckets.entry(project).or_insert((self.burst, now));
        let (tokens, last) = *e;
        let tokens = (tokens + now.duration_since(last).as_secs_f64() * self.rate).min(self.burst);
        if tokens < 1.0 {
            *e = (tokens, now);
            let wait = ((1.0 - tokens) / self.rate).ceil().max(1.0);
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
        assert!(ProjectRate::new(0, 0).take(a).is_ok());
    }
}
