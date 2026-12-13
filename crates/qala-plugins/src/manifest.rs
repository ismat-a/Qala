//! `qala-plugin.toml`: the plugin's name, kind, events and permissions.

use serde::{Deserialize, Serialize};

use crate::PluginError;

/// Default / maximum memory (bytes).
pub const DEFAULT_MEMORY: u64 = 16 << 20;
pub const MAX_MEMORY: u64 = 64 << 20;
/// Default / maximum fuel (roughly WASM instructions).
pub const DEFAULT_FUEL: u64 = 100_000_000;
pub const MAX_FUEL: u64 = 5_000_000_000;
/// Default / maximum wall-clock time (ms).
pub const DEFAULT_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 10_000;
/// Maximum plugins per project; module size limit.
pub const MAX_PLUGINS: usize = 32;
pub const MAX_WASM_BYTES: usize = 8 << 20;

/// Plugin kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Bound to an event: `before_insert:<table>`, `before_update:<table>`.
    Hook,
    /// `POST /p/{id}/v1/fn/{name}`.
    Endpoint,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Endpoint => "endpoint",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "hook" => Some(Self::Hook),
            "endpoint" => Some(Self::Endpoint),
            _ => None,
        }
    }
}

/// A hook event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    BeforeInsert,
    BeforeUpdate,
}

impl Event {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeforeInsert => "before_insert",
            Self::BeforeUpdate => "before_update",
        }
    }
    /// Event name in the form `before_insert:notes`.
    pub fn key(self, table: &str) -> String {
        format!("{}:{table}", self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    /// The `qala.log` host function.
    #[serde(default)]
    pub log: bool,
    /// Bytes, or `"32MB"` / `"512KB"`.
    #[serde(default, with = "size")]
    pub max_memory: Option<u64>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub kind: Kind,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "no_permissions")]
    pub permissions: Permissions,
}

fn no_permissions() -> Permissions {
    Permissions {
        log: false,
        max_memory: None,
        max_fuel: None,
        timeout_ms: None,
    }
}

/// Resolved limits for one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub memory: u64,
    pub fuel: u64,
    pub timeout_ms: u64,
    pub log: bool,
}

impl Manifest {
    /// Parses and validates TOML text.
    pub fn parse(text: &str) -> Result<Self, PluginError> {
        let m: Self =
            toml::from_str(text).map_err(|e| PluginError::Manifest(e.message().to_owned()))?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        let bad = |s: &str| Err(PluginError::Manifest(s.to_owned()));
        if !valid_name(&self.name) {
            return bad(
                "name starts with a lowercase letter; a-z, 0-9, '-', '_'; at most 63 chars",
            );
        }
        if self.version.is_empty() || self.version.len() > 32 {
            return bad("version must be 1-32 characters");
        }
        if self.description.as_ref().is_some_and(|d| d.len() > 500) {
            return bad("description is at most 500 characters");
        }
        match self.kind {
            Kind::Endpoint if !self.events.is_empty() => {
                return bad("an endpoint plugin takes no events");
            }
            Kind::Hook if self.events.is_empty() => {
                return bad(
                    "a hook plugin needs at least one event (e.g. \"before_insert:notes\")",
                );
            }
            _ => {}
        }
        if self.events.len() > 32 {
            return bad("at most 32 events");
        }
        for e in &self.events {
            let Some((ev, table)) = e.split_once(':') else {
                return bad("event must be in the form <event>:<table>");
            };
            if !matches!(ev, "before_insert" | "before_update") {
                return bad("events: before_insert, before_update");
            }
            if !valid_table(table) {
                return bad("invalid table name in event");
            }
        }
        let p = &self.permissions;
        if p.max_memory
            .is_some_and(|m| !(64 << 10..=MAX_MEMORY).contains(&m))
        {
            return bad("max_memory must be between 64KB and 64MB");
        }
        if p.max_fuel.is_some_and(|f| !(1_000..=MAX_FUEL).contains(&f)) {
            return bad("max_fuel must be between 1000 and 5_000_000_000");
        }
        if p.timeout_ms
            .is_some_and(|t| !(10..=MAX_TIMEOUT_MS).contains(&t))
        {
            return bad("timeout_ms must be between 10 and 10000");
        }
        Ok(())
    }

    pub fn limits(&self) -> Limits {
        let p = &self.permissions;
        Limits {
            memory: p.max_memory.unwrap_or(DEFAULT_MEMORY),
            fuel: p.max_fuel.unwrap_or(DEFAULT_FUEL),
            timeout_ms: p.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
            log: p.log,
        }
    }
}

pub fn valid_name(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some('a'..='z'))
        && s.len() <= 63
        && c.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-' | '_'))
}

fn valid_table(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

mod size {
    use serde::{Deserialize, Deserializer, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        N(u64),
        S(String),
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        let Some(raw) = Option::<Raw>::deserialize(d)? else {
            return Ok(None);
        };
        match raw {
            Raw::N(n) => Ok(Some(n)),
            Raw::S(s) => parse(&s)
                .map(Some)
                .ok_or_else(|| serde::de::Error::custom("size as \"16MB\" / \"512KB\" or bytes")),
        }
    }

    pub fn serialize<S: Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(n) => s.serialize_u64(*n),
            None => s.serialize_none(),
        }
    }

    pub fn parse(s: &str) -> Option<u64> {
        let s = s.trim();
        let (num, mul) = if let Some(n) = s.strip_suffix("MB") {
            (n, 1u64 << 20)
        } else if let Some(n) = s.strip_suffix("KB") {
            (n, 1 << 10)
        } else {
            (s, 1)
        };
        num.trim().parse::<u64>().ok()?.checked_mul(mul)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_hook() {
        let m = Manifest::parse(
            r#"
            name = "slug"
            version = "0.1.0"
            kind = "hook"
            events = ["before_insert:notes", "before_update:notes"]
            [permissions]
            log = true
            max_memory = "2MB"
            max_fuel = 1_000_000
            "#,
        )
        .unwrap();
        assert_eq!(m.kind, Kind::Hook);
        let l = m.limits();
        assert_eq!(l.memory, 2 << 20);
        assert_eq!(l.fuel, 1_000_000);
        assert_eq!(l.timeout_ms, DEFAULT_TIMEOUT_MS);
        assert!(l.log);
        // JSON round trip (stored as jsonb in meta).
        let back: Manifest = serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn rejects_bad_manifests() {
        for t in [
            "name='A' \n version='1' \n kind='endpoint'",
            "name='a' \n version='1' \n kind='hook'",
            "name='a' \n version='1' \n kind='endpoint' \n events=['before_insert:x']",
            "name='a' \n version='1' \n kind='hook' \n events=['after_insert:x']",
            "name='a' \n version='1' \n kind='hook' \n events=['before_insert:X; drop']",
            "name='a' \n version='1' \n kind='endpoint' \n [permissions] \n max_memory='1GB'",
            "name='a' \n version='1' \n kind='endpoint' \n [permissions] \n max_memory='128MB'",
            "name='a' \n version='1' \n kind='endpoint' \n [permissions] \n net=['x']",
            "name='a' \n version='1' \n kind='endpoint' \n extra=1",
        ] {
            assert!(Manifest::parse(t).is_err(), "{t}");
        }
    }
}
