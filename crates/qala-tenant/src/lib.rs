//! Project lifecycle: role and database provisioning and deletion.
//! Next up (docs/roadmap.md): user migrations (versioned files, linter).

pub mod archive;
pub mod backup;
pub mod branch;
pub mod error;
pub mod lint;
pub mod migrations;
pub mod provision;
pub mod scram;
pub mod user_migrations;
pub mod vector;

pub use branch::{BranchOptions, CopiedObjects, CopiedTable};
pub use error::TenantError;
pub use migrations::{TENANT_MIGRATIONS, latest_version};
pub use provision::Provisioner;
pub use user_migrations::{AppliedMigration, MigrateReport, MigrationFile};
