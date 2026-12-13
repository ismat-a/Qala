//! Preflight checks for `qala doctor` and for `qala serve` in production: the admin role's
//! privileges, the PostgreSQL version, TLS on network connections and the typed settings.
//! Checks collect into a [`Report`]; the caller decides how to print it and when to fail.

use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{Connection, PgConnection};

/// Oldest PostgreSQL release Qala supports (`server_version_num`).
pub const MIN_SERVER_VERSION_NUM: i32 = 190_000;

/// One line of a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    Ok(String),
    /// A failed check and what to do about it.
    Fail {
        label: String,
        hint: String,
    },
    /// Works, but worth knowing.
    Note(String),
}

/// Findings in the order they were made.
#[derive(Debug, Default)]
pub struct Report {
    findings: Vec<Finding>,
}

impl Report {
    pub fn check(&mut self, ok: bool, label: impl Into<String>, hint: impl Into<String>) {
        let label = label.into();
        self.findings.push(if ok {
            Finding::Ok(label)
        } else {
            Finding::Fail {
                label,
                hint: hint.into(),
            }
        });
    }

    pub fn note(&mut self, label: impl Into<String>) {
        self.findings.push(Finding::Note(label.into()));
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn failed(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| matches!(f, Finding::Fail { .. }))
            .count()
    }

    /// One line per finding; below a failed one, what to do.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for f in &self.findings {
            match f {
                Finding::Ok(l) => out.push_str(&format!("[ok] {l}\n")),
                Finding::Fail { label, hint } => {
                    out.push_str(&format!("[FAIL] {label}\n"));
                    if !hint.is_empty() {
                        out.push_str(&format!("       -> {hint}\n"));
                    }
                }
                Finding::Note(l) => out.push_str(&format!("[!] {l}\n")),
            }
        }
        out
    }
}

/// Privileges of the admin role, as read from `pg_roles`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminRole {
    pub superuser: bool,
    pub create_role: bool,
    pub create_db: bool,
    pub bypass_rls: bool,
    pub signal_backend: bool,
    pub server_version_num: i32,
}

impl AdminRole {
    /// Reads the current role's privileges and the server version.
    pub async fn read(conn: &mut PgConnection) -> Result<Self, sqlx::Error> {
        let (superuser, create_role, create_db, bypass_rls, signal_backend, server_version_num) =
            sqlx::query_as(
                "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls,
                        pg_has_role(current_user, 'pg_signal_backend', 'member'),
                        current_setting('server_version_num')::int
                 FROM pg_roles WHERE rolname = current_user",
            )
            .fetch_one(conn)
            .await?;
        Ok(Self {
            superuser,
            create_role,
            create_db,
            bypass_rls,
            signal_backend,
            server_version_num,
        })
    }

    /// What provisioning needs from the role. A superuser passes, with a note.
    pub fn check(&self, r: &mut Report) {
        r.check(
            self.server_version_num >= MIN_SERVER_VERSION_NUM,
            "PostgreSQL 19 or later",
            "Qala is only tested on PostgreSQL 19",
        );
        r.check(
            self.create_role,
            "CREATEROLE",
            "ALTER ROLE <role> CREATEROLE",
        );
        r.check(self.create_db, "CREATEDB", "ALTER ROLE <role> CREATEDB");
        r.check(
            self.bypass_rls || self.superuser,
            "BYPASSRLS",
            "ALTER ROLE <role> BYPASSRLS",
        );
        r.check(
            self.signal_backend || self.superuser,
            "pg_signal_backend membership",
            "GRANT pg_signal_backend TO <role>",
        );
        if self.superuser {
            r.note(
                "admin role is a superuser: works, but a non-superuser role is recommended \
                 (docs/deploy.md)",
            );
        }
    }
}

/// Connects with the admin options and checks the role. A failed connection is one failed check.
pub async fn admin_connection(opts: &PgConnectOptions, r: &mut Report) {
    let label = "admin connection opened";
    match PgConnection::connect_with(opts).await {
        Ok(mut c) => {
            r.check(true, label, "");
            match AdminRole::read(&mut c).await {
                Ok(role) => role.check(r),
                Err(e) => r.check(false, "admin role privileges readable", e.to_string()),
            }
        }
        Err(e) => r.check(false, label, e.to_string()),
    }
}

/// Connections over the network must use `sslmode=verify-full`; the same machine (loopback,
/// Unix socket) is exempt.
pub fn tls_problem(opts: &PgConnectOptions) -> Option<String> {
    let host = opts.get_host();
    let local = host.starts_with('/')
        || host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    (!local && !matches!(opts.get_ssl_mode(), PgSslMode::VerifyFull)).then(|| {
        format!(
            "{host} is on the network; sslmode=verify-full is required \
             (certificate and host name are verified)"
        )
    })
}

/// The typed settings resolve (`qala-settings`).
pub fn settings(lookup: impl Fn(&str) -> Option<String>, r: &mut Report) {
    match qala_settings::PoolSettings::resolve(lookup) {
        Ok(p) => r.check(
            true,
            format!(
                "connection settings (budget {}, {} per project pool)",
                p.budget, p.connections_per_pool
            ),
            "",
        ),
        Err(e) => r.check(false, "connection settings", e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role() -> AdminRole {
        AdminRole {
            superuser: false,
            create_role: true,
            create_db: true,
            bypass_rls: true,
            signal_backend: true,
            server_version_num: 190_000,
        }
    }

    #[test]
    fn a_minimal_role_passes() {
        let mut r = Report::default();
        role().check(&mut r);
        assert_eq!(r.failed(), 0, "{}", r.render());
    }

    #[test]
    fn missing_privileges_fail_with_a_hint() {
        let mut r = Report::default();
        AdminRole {
            create_db: false,
            server_version_num: 180_000,
            ..role()
        }
        .check(&mut r);
        assert_eq!(r.failed(), 2);
        let text = r.render();
        assert!(text.contains("[FAIL] CREATEDB\n       -> ALTER ROLE <role> CREATEDB"));
        assert!(text.contains("[FAIL] PostgreSQL 19 or later"));
    }

    #[test]
    fn superuser_passes_with_a_note() {
        let mut r = Report::default();
        AdminRole {
            superuser: true,
            bypass_rls: false,
            signal_backend: false,
            ..role()
        }
        .check(&mut r);
        assert_eq!(r.failed(), 0);
        assert!(matches!(r.findings().last(), Some(Finding::Note(_))));
    }

    #[test]
    fn production_needs_verified_tls_over_the_network() {
        let p = |url: &str| tls_problem(&url.parse().unwrap());
        assert!(p("postgres://u@db.example.com/x").is_some());
        assert!(p("postgres://u@10.0.0.5/x?sslmode=require").is_some());
        assert!(p("postgres://u@db.example.com/x?sslmode=verify-full").is_none());
        assert!(p("postgres://u@localhost/x").is_none());
        assert!(p("postgres://u@127.0.0.1/x").is_none());
        assert!(p("postgres://u@[::1]/x").is_none());
        assert!(p("postgres://u@%2Fvar%2Frun%2Fpostgresql/x").is_none());
    }

    #[test]
    fn bad_settings_fail_the_report() {
        let mut r = Report::default();
        settings(
            |n| (n == "QALA_DB_BUDGET").then(|| "nope".to_owned()),
            &mut r,
        );
        assert_eq!(r.failed(), 1);
        let mut r = Report::default();
        settings(|_| None, &mut r);
        assert_eq!(r.failed(), 0);
    }
}
