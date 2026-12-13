//! Proje kullanım sayaçları (Y15): istek yolunda yalnızca bellekte artar, `Auth::flush_usage`
//! birkaç saniyede bir meta `usage_daily`'e ekler.

use dashmap::DashMap;
use qala_types::ProjectId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Metric {
    /// Data API isteği.
    Rest,
    /// Auth ucu isteği.
    Auth,
    /// Hız sınırına takılan istek (sayılmaz, ayrıca tutulur).
    RateLimited,
}

impl Metric {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rest => "rest",
            Self::Auth => "auth",
            Self::RateLimited => "rate_limited",
        }
    }
}

#[derive(Debug, Default)]
pub struct Usage {
    counts: DashMap<(ProjectId, Metric), u64>,
}

impl Usage {
    pub fn record(&self, project: ProjectId, metric: Metric) {
        *self.counts.entry((project, metric)).or_insert(0) += 1;
    }

    /// Sayaçları alır ve sıfırlar.
    pub fn drain(&self) -> Vec<(ProjectId, Metric, u64)> {
        let keys: Vec<_> = self.counts.iter().map(|e| *e.key()).collect();
        keys.into_iter()
            .filter_map(|k| self.counts.remove(&k).map(|(k, n)| (k.0, k.1, n)))
            .collect()
    }

    /// Yazılamayan sayaçları geri koyar.
    pub fn restore(&self, rows: &[(ProjectId, Metric, u64)]) {
        for &(p, m, n) in rows {
            *self.counts.entry((p, m)).or_insert(0) += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_resets_and_restore_adds_back() {
        let u = Usage::default();
        let p = ProjectId::new(1).unwrap();
        u.record(p, Metric::Rest);
        u.record(p, Metric::Rest);
        u.record(p, Metric::Auth);
        let mut d = u.drain();
        d.sort_by_key(|r| r.1.as_str());
        assert_eq!(d, vec![(p, Metric::Auth, 1), (p, Metric::Rest, 2)]);
        assert!(u.drain().is_empty());
        u.restore(&d);
        u.record(p, Metric::Rest);
        let n: u64 = u.drain().iter().map(|r| r.2).sum();
        assert_eq!(n, 4);
    }
}
