//! Versioned migrations for Qala's system objects in project databases
//! (`migrations/tenant`). Separate from user migrations; they run on the admin connection with
//! `SET LOCAL ROLE p_<id>_system`, each version in its own transaction.
//!
//! Rules (design, "Tenant migration runner"): expand steps only; a server on the previous
//! version must keep working with the new schema (N-1). Contract steps are done separately in a
//! later version. Files are written to be re-runnable (`IF NOT EXISTS`): a migration that was
//! interrupted before its version record was written is applied again.
//!
//! Placeholders: `{owner}`, `{system}`, `{anon}`, `{user}`, `{service}`, `{readers}`
//! (owner + anon + user + service).

/// One version.
#[derive(Debug, Clone, Copy)]
pub struct TenantMigration {
    pub version: i32,
    pub name: &'static str,
    pub(crate) sql: &'static str,
}

/// Applied in order; versions start at 1 and increase by one.
pub static TENANT_MIGRATIONS: &[TenantMigration] = &[
    TenantMigration {
        version: 1,
        name: "exposed_tables",
        sql: include_str!("../../../migrations/tenant/0001_exposed_tables.sql"),
    },
    TenantMigration {
        version: 2,
        name: "service_grants",
        sql: include_str!("../../../migrations/tenant/0002_service_grants.sql"),
    },
    TenantMigration {
        version: 3,
        name: "storage",
        sql: include_str!("../../../migrations/tenant/0003_storage.sql"),
    },
    TenantMigration {
        version: 4,
        name: "realtime",
        sql: include_str!("../../../migrations/tenant/0004_realtime.sql"),
    },
    TenantMigration {
        version: 5,
        name: "events",
        sql: include_str!("../../../migrations/tenant/0005_events.sql"),
    },
    TenantMigration {
        version: 6,
        name: "privacy",
        sql: include_str!("../../../migrations/tenant/0006_privacy.sql"),
    },
    TenantMigration {
        version: 7,
        name: "user_sql_log",
        sql: include_str!("../../../migrations/tenant/0007_user_sql_log.sql"),
    },
    TenantMigration {
        version: 8,
        name: "forms",
        sql: include_str!("../../../migrations/tenant/0008_forms.sql"),
    },
    TenantMigration {
        version: 9,
        name: "mcp_writes",
        sql: include_str!("../../../migrations/tenant/0009_mcp_writes.sql"),
    },
    TenantMigration {
        version: 10,
        name: "admin",
        sql: include_str!("../../../migrations/tenant/0010_admin.sql"),
    },
    TenantMigration {
        version: 11,
        name: "oauth",
        sql: include_str!("../../../migrations/tenant/0011_oauth.sql"),
    },
    TenantMigration {
        version: 12,
        name: "user_migrations",
        sql: include_str!("../../../migrations/tenant/0012_user_migrations.sql"),
    },
];

/// The version projects must reach (meta `projects.schema_version`).
pub fn latest_version() -> i32 {
    TENANT_MIGRATIONS.last().map_or(0, |m| m.version)
}

/// Role names are generated in code (`p_<id>_…`), not taken from user input.
pub(crate) struct Placeholders<'a> {
    pub owner: &'a str,
    pub system: &'a str,
    pub anon: &'a str,
    pub user: &'a str,
    pub service: &'a str,
}

impl TenantMigration {
    pub(crate) fn render(&self, p: &Placeholders<'_>) -> String {
        let readers = format!("{}, {}, {}, {}", p.owner, p.anon, p.user, p.service);
        self.sql
            .replace("{readers}", &readers)
            .replace("{owner}", p.owner)
            .replace("{system}", p.system)
            .replace("{anon}", p.anon)
            .replace("{user}", p.user)
            .replace("{service}", p.service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Placeholders<'static> = Placeholders {
        owner: "p_1_owner",
        system: "p_1_system",
        anon: "p_1_anon",
        user: "p_1_user",
        service: "p_1_service",
    };

    #[test]
    fn versions_are_dense_and_increasing() {
        for (i, m) in TENANT_MIGRATIONS.iter().enumerate() {
            assert_eq!(m.version, i as i32 + 1, "{}", m.name);
            assert!(!m.name.is_empty());
        }
        assert_eq!(latest_version(), TENANT_MIGRATIONS.len() as i32);
    }

    #[test]
    fn every_placeholder_is_filled_and_no_transaction_control() {
        for m in TENANT_MIGRATIONS {
            let sql = m.render(&P);
            for name in ["owner", "system", "anon", "user", "service", "readers"] {
                assert!(
                    !sql.contains(&format!("{{{name}}}")),
                    "{}: {{{name}}}",
                    m.name
                );
            }
            // Each version runs in the runner's transaction; a file does not open its own.
            let upper = sql.to_uppercase();
            for word in ["BEGIN;", "COMMIT;", "ROLLBACK;", "CONCURRENTLY"] {
                assert!(!upper.contains(word), "{}: {word}", m.name);
            }
        }
    }
}
