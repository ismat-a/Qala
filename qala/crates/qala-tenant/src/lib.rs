//! Proje yaşam döngüsü: rol ve veritabanı provisioning ve silme.
//! Sırada (docs/plan-faz0.md): kullanıcı migration'ları (sürümlü dosyalar, linter).

pub mod backup;
pub mod branch;
pub mod error;
pub mod migrations;
pub mod provision;
pub mod scram;
pub mod vector;

pub use branch::{BranchOptions, CopiedTable};
pub use error::TenantError;
pub use migrations::{TENANT_MIGRATIONS, latest_version};
pub use provision::Provisioner;
