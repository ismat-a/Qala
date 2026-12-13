//! Versioned user migrations (`qala db migrate`). Files are named `<version>_<name>.sql`
//! (`0001_notes.sql`); each runs as the project owner in its own transaction, together with a
//! row in `qala.user_migrations` (version, name, SHA-256 of the file) and its entry in the
//! history that branches and backups replay. Applied files are compared by checksum: an edited
//! file stops the run instead of being skipped silently.

use std::path::Path;

use qala_types::{AdminRoles, ProjectId, RoleName};
use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, Connection, PgConnection};

use crate::error::TenantError;
use crate::provision::{Provisioner, Record, apply_as_owner, close_role, terminate_sessions};

/// A migration file read from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationFile {
    /// The digits before the first `_` (`0001`); ordered by numeric value.
    pub version: String,
    pub name: String,
    pub sql: String,
}

impl MigrationFile {
    /// Parses `<digits>_<name>.sql`; `None` for any other file name.
    pub fn new(file_name: &str, sql: String) -> Option<Self> {
        let stem = file_name.strip_suffix(".sql")?;
        let (version, name) = stem.split_once('_')?;
        let ok = !version.is_empty()
            && version.len() <= 18
            && version.bytes().all(|b| b.is_ascii_digit())
            && !name.is_empty();
        ok.then(|| Self {
            version: version.to_owned(),
            name: name.to_owned(),
            sql,
        })
    }

    /// Lowercase hex SHA-256 of the file contents.
    pub fn checksum(&self) -> String {
        let d = ring::digest::digest(&ring::digest::SHA256, self.sql.as_bytes());
        d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn number(&self) -> u64 {
        self.version.parse().unwrap_or(u64::MAX)
    }
}

/// Reads `<version>_<name>.sql` files from `dir`, in version order. Other files are ignored;
/// two files with the same version number are an error.
pub fn load_dir(dir: &Path) -> Result<Vec<MigrationFile>, TenantError> {
    let bad = |m: String| TenantError::UserMigration(m);
    let read = std::fs::read_dir(dir).map_err(|e| bad(format!("{}: {e}", dir.display())))?;
    let mut files = Vec::new();
    for entry in read {
        let entry = entry.map_err(|e| bad(e.to_string()))?;
        if !entry.file_type().map_err(|e| bad(e.to_string()))?.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.ends_with(".sql") {
            continue;
        }
        let sql = std::fs::read_to_string(entry.path()).map_err(|e| bad(format!("{name}: {e}")))?;
        let file = MigrationFile::new(&name, sql).ok_or_else(|| {
            bad(format!(
                "{name}: expected <version>_<name>.sql, e.g. 0001_notes.sql"
            ))
        })?;
        files.push(file);
    }
    sort_and_check(files)
}

fn sort_and_check(mut files: Vec<MigrationFile>) -> Result<Vec<MigrationFile>, TenantError> {
    files.sort_by_key(MigrationFile::number);
    for w in files.windows(2) {
        if w[0].number() == w[1].number() {
            return Err(TenantError::UserMigration(format!(
                "two files have version {}: {}_{}.sql and {}_{}.sql",
                w[0].number(),
                w[0].version,
                w[0].name,
                w[1].version,
                w[1].name
            )));
        }
    }
    Ok(files)
}

/// A row of `qala.user_migrations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedMigration {
    pub version: String,
    pub name: String,
    pub checksum: String,
    /// ISO 8601.
    pub applied_at: String,
}

/// What [`Provisioner::migrate_user`] did.
#[derive(Debug, Clone, Default)]
pub struct MigrateReport {
    /// Versions applied by this run, in order.
    pub applied: Vec<String>,
    /// Files that were already applied (same checksum).
    pub unchanged: usize,
}

/// Compares the files with what is applied. Returns the files still to apply.
fn plan<'a>(
    files: &'a [MigrationFile],
    applied: &[AppliedMigration],
) -> Result<Vec<&'a MigrationFile>, TenantError> {
    let number = |v: &str| v.parse::<u64>().unwrap_or(u64::MAX);
    let last = applied.iter().map(|a| number(&a.version)).max();
    let mut pending = Vec::new();
    for f in files {
        match applied.iter().find(|a| number(&a.version) == f.number()) {
            Some(a) if a.checksum != f.checksum() => {
                return Err(TenantError::UserMigration(format!(
                    "{}_{}.sql changed after it was applied (checksum differs); add a new file \
                     instead of editing an applied one",
                    f.version, f.name
                )));
            }
            Some(_) => {}
            None if last.is_some_and(|l| f.number() < l) => {
                return Err(TenantError::UserMigration(format!(
                    "{}_{}.sql is older than the last applied version {}; give it a higher \
                     version number",
                    f.version,
                    f.name,
                    last.unwrap_or_default()
                )));
            }
            None => pending.push(f),
        }
    }
    Ok(pending)
}

async fn read_applied(c: &mut PgConnection) -> Result<Vec<AppliedMigration>, TenantError> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('qala.user_migrations') IS NOT NULL")
        .fetch_one(&mut *c)
        .await?;
    if !exists {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT version, name, checksum, to_char(applied_at AT TIME ZONE 'UTC', \
         'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM qala.user_migrations",
    )
    .fetch_all(&mut *c)
    .await?;
    let mut list: Vec<AppliedMigration> = rows
        .into_iter()
        .map(|(version, name, checksum, applied_at)| AppliedMigration {
            version,
            name,
            checksum,
            applied_at,
        })
        .collect();
    list.sort_by_key(|a| a.version.parse::<u64>().unwrap_or(u64::MAX));
    Ok(list)
}

impl Provisioner {
    /// Applies the files not yet applied, in version order, each in its own transaction. Stops
    /// at the first failure: the files before it stay applied, the failing one rolls back.
    pub async fn migrate_user(
        &self,
        id: ProjectId,
        files: &[MigrationFile],
    ) -> Result<MigrateReport, TenantError> {
        let files = sort_and_check(files.to_vec())?;
        let mut m = self.open_migrator(id).await?;
        let result = async {
            let mut c = self.connect_migrator(&m).await?;
            let owner = AdminRoles::for_project(id).owner().clone();
            let applied = {
                let mut tx = c.begin().await?;
                sqlx::raw_sql(AssertSqlSafe(format!("SET LOCAL ROLE {owner}")))
                    .execute(&mut *tx)
                    .await?;
                let a = read_applied(&mut tx).await?;
                tx.commit().await?;
                a
            };
            let pending = plan(&files, &applied)?;
            let mut report = MigrateReport {
                applied: Vec::new(),
                unchanged: files.len() - pending.len(),
            };
            for f in pending {
                let checksum = f.checksum();
                let record = Record {
                    version: &f.version,
                    name: &f.name,
                    checksum: &checksum,
                };
                self.timed(&mut m, apply_as_owner(&mut c, id, &f.sql, Some(record)))
                    .await
                    .map_err(|e| TenantError::UserMigrationFailed {
                        file: format!("{}_{}.sql", f.version, f.name),
                        source: Box::new(e),
                    })?;
                tracing::info!(project = %id, version = %f.version, "user migration applied");
                report.applied.push(f.version.clone());
            }
            c.close().await?;
            Ok(report)
        }
        .await;
        m.close().await?;
        result
    }

    /// Rows of `qala.user_migrations`, in version order.
    pub async fn applied_migrations(
        &self,
        id: ProjectId,
    ) -> Result<Vec<AppliedMigration>, TenantError> {
        self.require_active(id).await?;
        let mut c = self.project_conn(id).await?;
        let mut tx = c.begin().await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET LOCAL ROLE {}",
            AdminRoles::for_project(id).system()
        )))
        .execute(&mut *tx)
        .await?;
        let list = read_applied(&mut tx).await?;
        tx.commit().await?;
        c.close().await?;
        Ok(list)
    }

    /// Copies version records into a project whose schema was rebuilt from another project's
    /// history (branch, restore), so `qala db migrate` there continues after the same files.
    pub(crate) async fn copy_migration_records(
        &self,
        dst: ProjectId,
        list: &[AppliedMigration],
    ) -> Result<(), TenantError> {
        if list.is_empty() {
            return Ok(());
        }
        let mut c = self.project_conn(dst).await?;
        let mut tx = c.begin().await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET LOCAL ROLE {}",
            AdminRoles::for_project(dst).system()
        )))
        .execute(&mut *tx)
        .await?;
        for a in list {
            sqlx::query(
                "INSERT INTO qala.user_migrations (version, name, checksum, applied_at) \
                 VALUES ($1, $2, $3, $4::timestamptz) ON CONFLICT (version) DO NOTHING",
            )
            .bind(&a.version)
            .bind(&a.name)
            .bind(&a.checksum)
            .bind(&a.applied_at)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        c.close().await?;
        Ok(())
    }

    /// Reconciler step: a `migrator` role that can still log in, or still has a session, while
    /// no migration holds the project's lock was left by a CLI that died mid-migration. Its
    /// sessions are terminated (their transaction rolls back) and `LOGIN` is taken away.
    /// Returns the projects that were cleaned up.
    pub async fn close_stale_migrators(&self) -> Result<Vec<ProjectId>, TenantError> {
        let mut admin = PgConnection::connect_with(&self.admin).await?;
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT r.rolname FROM pg_roles r \
             WHERE r.rolname ~ '^p_[0-9]+_migrator$' \
               AND (r.rolcanlogin OR EXISTS \
                    (SELECT 1 FROM pg_stat_activity a WHERE a.usename = r.rolname))",
        )
        .fetch_all(&mut admin)
        .await?;
        let mut closed = Vec::new();
        for name in names {
            let Some(id) = name
                .strip_prefix("p_")
                .and_then(|r| r.strip_suffix("_migrator"))
                .and_then(|n| n.parse().ok())
                .and_then(ProjectId::new)
            else {
                continue;
            };
            // Only projects of this meta database: the lock below lives there.
            if self.meta.project_status(id).await?.is_none() {
                continue;
            }
            // A migration in progress holds the lock: leave it alone.
            let Some(lock) = self.meta.try_migration_lock(id).await? else {
                continue;
            };
            let role: RoleName = AdminRoles::for_project(id).migrator().clone();
            let r = async {
                terminate_sessions(&mut admin, &role).await?;
                close_role(&mut admin, &role).await
            }
            .await;
            lock.close().await?;
            r?;
            tracing::warn!(project = %id, "closed a migrator role left open by an interrupted migration");
            closed.push(id);
        }
        admin.close().await?;
        Ok(closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, sql: &str) -> MigrationFile {
        MigrationFile::new(name, sql.into()).unwrap()
    }

    fn applied(f: &MigrationFile) -> AppliedMigration {
        AppliedMigration {
            version: f.version.clone(),
            name: f.name.clone(),
            checksum: f.checksum(),
            applied_at: String::new(),
        }
    }

    #[test]
    fn file_names() {
        let f = file("0001_create_notes.sql", "SELECT 1");
        assert_eq!(
            (f.version.as_str(), f.name.as_str()),
            ("0001", "create_notes")
        );
        assert_eq!(
            f.checksum(),
            "e004ebd5b5532a4b85984a62f8ad48a81aa3460c1ca07701f386135d72cdecf5"
        );
        for bad in [
            "notes.sql",
            "0001.sql",
            "_x.sql",
            "01a_x.sql",
            "0001_.sql",
            "0001_x.txt",
        ] {
            assert!(MigrationFile::new(bad, String::new()).is_none(), "{bad}");
        }
    }

    #[test]
    fn ordering_and_plan() {
        let (a, b, c) = (
            file("2_b.sql", "B"),
            file("10_c.sql", "C"),
            file("001_a.sql", "A"),
        );
        let sorted = sort_and_check(vec![a.clone(), b.clone(), c.clone()]).unwrap();
        assert_eq!(
            sorted
                .iter()
                .map(|f| f.version.as_str())
                .collect::<Vec<_>>(),
            ["001", "2", "10"]
        );
        assert!(sort_and_check(vec![c.clone(), file("1_dup.sql", "")]).is_err());

        // Nothing applied: everything pending.
        assert_eq!(plan(&sorted, &[]).unwrap().len(), 3);
        // First applied: the rest pending.
        let p = plan(&sorted, &[applied(&c)]).unwrap();
        assert_eq!(
            p.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["b", "c"]
        );
        // Edited after applying.
        let mut changed = applied(&c);
        changed.checksum = "0".repeat(64);
        let e = plan(&sorted, &[changed]).unwrap_err().to_string();
        assert!(e.contains("001_a.sql changed"), "{e}");
        // A new file below the last applied version.
        let e = plan(&sorted, &[applied(&c), applied(&b)])
            .unwrap_err()
            .to_string();
        assert!(e.contains("2_b.sql is older"), "{e}");
        // A file applied earlier and since removed from the directory is not an error.
        assert_eq!(
            plan(std::slice::from_ref(&b), &[applied(&c)])
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn loads_a_directory() {
        let dir = std::env::temp_dir().join(format!("qala-mig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("0002_b.sql"), "B").unwrap();
        std::fs::write(dir.join("0001_a.sql"), "A").unwrap();
        std::fs::write(dir.join("README.md"), "ignored").unwrap();
        let files = load_dir(&dir).unwrap();
        assert_eq!(
            files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        std::fs::write(dir.join("notes.sql"), "X").unwrap();
        assert!(load_dir(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
