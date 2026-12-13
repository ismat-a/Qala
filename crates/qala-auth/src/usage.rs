//! Project usage counters (Y15): on the request path they only grow in memory, and
//! `Auth::flush_usage` adds them to the meta `usage_daily` every few seconds.

use dashmap::DashMap;
use qala_types::ProjectId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Metric {
    /// Data API request.
    Rest,
    /// Auth endpoint request.
    Auth,
    /// Request that hit the rate limit (not counted, tracked separately).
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

    /// Takes the counters and resets them.
    pub fn drain(&self) -> Vec<(ProjectId, Metric, u64)> {
        let keys: Vec<_> = self.counts.iter().map(|e| *e.key()).collect();
        keys.into_iter()
            .filter_map(|k| self.counts.remove(&k).map(|(k, n)| (k.0, k.1, n)))
            .collect()
    }

    /// Puts back counters that could not be written.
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
