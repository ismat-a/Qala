//! Typed server settings. Each setting is defined once, with its environment variable, default,
//! bounds and help text; a value outside the bounds is an error, not silently clamped, so a typo
//! never weakens a limit. Resolution takes a lookup function, so this crate does no IO and tests
//! need no process environment.
//!
//! Scope: process-wide numeric settings for now (the connection budget and per-pool size).
//! Per-project settings with a versioned store are a later step (see docs/design.md).

/// A numeric setting read from one environment variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    pub env: &'static str,
    pub default: u32,
    pub min: u32,
    pub max: u32,
    pub help: &'static str,
}

/// A value that is not a number or lies outside the setting's bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettingError {
    #[error("{env} must be a whole number, got {value:?}")]
    NotANumber { env: &'static str, value: String },
    #[error("{env} must be between {min} and {max}, got {value}")]
    OutOfRange {
        env: &'static str,
        value: u64,
        min: u32,
        max: u32,
    },
    #[error("{0}")]
    Inconsistent(String),
}

impl Setting {
    /// The value from `lookup(env)`, or the default when it is unset or empty.
    pub fn resolve(&self, lookup: impl Fn(&str) -> Option<String>) -> Result<u32, SettingError> {
        let Some(raw) = lookup(self.env).filter(|v| !v.trim().is_empty()) else {
            return Ok(self.default);
        };
        let value: u64 = raw.trim().parse().map_err(|_| SettingError::NotANumber {
            env: self.env,
            value: raw.clone(),
        })?;
        if value < u64::from(self.min) || value > u64::from(self.max) {
            return Err(SettingError::OutOfRange {
                env: self.env,
                value,
                min: self.min,
                max: self.max,
            });
        }
        Ok(u32::try_from(value).unwrap_or(self.max))
    }
}

/// Connections that all projects together may use at once (the global budget). Leave room in
/// PostgreSQL's `max_connections` for the meta pool, LISTEN and admin sessions.
pub const DB_BUDGET: Setting = Setting {
    env: "QALA_DB_BUDGET",
    default: 40,
    min: 2,
    max: 10_000,
    help: "Connections all projects may use at once (global budget)",
};

/// Connections one project pool may open.
pub const POOL_CONNECTIONS: Setting = Setting {
    env: "QALA_POOL_CONNECTIONS",
    default: 5,
    min: 1,
    max: 100,
    help: "Connections one project pool may open",
};

/// Every setting this crate defines (for `qala doctor` and the docs).
pub const ALL: &[Setting] = &[DB_BUDGET, POOL_CONNECTIONS];

/// Connection limits for the pool registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolSettings {
    pub budget: u32,
    pub connections_per_pool: u32,
}

impl PoolSettings {
    /// Resolves both settings; the per-pool size may not exceed the budget.
    pub fn resolve(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, SettingError> {
        let budget = DB_BUDGET.resolve(&lookup)?;
        let connections_per_pool = POOL_CONNECTIONS.resolve(&lookup)?;
        if connections_per_pool > budget {
            return Err(SettingError::Inconsistent(format!(
                "{} ({connections_per_pool}) is larger than {} ({budget})",
                POOL_CONNECTIONS.env, DB_BUDGET.env
            )));
        }
        Ok(Self {
            budget,
            connections_per_pool,
        })
    }

    /// From the process environment.
    pub fn from_env() -> Result<Self, SettingError> {
        Self::resolve(|name| std::env::var(name).ok())
    }

    /// How many project pools may be open at once.
    pub fn max_pools(&self) -> usize {
        (self.budget / self.connections_per_pool) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn defaults_apply_when_unset_or_empty() {
        let p = PoolSettings::resolve(env(&[("QALA_DB_BUDGET", " ")])).unwrap();
        assert_eq!(p.budget, 40);
        assert_eq!(p.connections_per_pool, 5);
        assert_eq!(p.max_pools(), 8);
    }

    #[test]
    fn values_are_parsed_and_bounded() {
        let p = PoolSettings::resolve(env(&[
            ("QALA_DB_BUDGET", "90"),
            ("QALA_POOL_CONNECTIONS", "10"),
        ]))
        .unwrap();
        assert_eq!(
            (p.budget, p.connections_per_pool, p.max_pools()),
            (90, 10, 9)
        );
        assert!(matches!(
            DB_BUDGET.resolve(env(&[("QALA_DB_BUDGET", "1")])),
            Err(SettingError::OutOfRange { value: 1, .. })
        ));
        assert!(matches!(
            DB_BUDGET.resolve(env(&[("QALA_DB_BUDGET", "99999999999")])),
            Err(SettingError::OutOfRange { .. })
        ));
        assert!(matches!(
            POOL_CONNECTIONS.resolve(env(&[("QALA_POOL_CONNECTIONS", "-3")])),
            Err(SettingError::NotANumber { .. })
        ));
    }

    #[test]
    fn pool_may_not_exceed_the_budget() {
        let err = PoolSettings::resolve(env(&[
            ("QALA_DB_BUDGET", "4"),
            ("QALA_POOL_CONNECTIONS", "8"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("QALA_POOL_CONNECTIONS"));
    }

    #[test]
    fn every_default_is_within_its_bounds() {
        for s in ALL {
            assert!(s.min <= s.default && s.default <= s.max, "{}", s.env);
            assert_eq!(s.resolve(|_| None), Ok(s.default));
        }
    }
}
