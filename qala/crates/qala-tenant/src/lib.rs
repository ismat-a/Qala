//! Proje yaşam döngüsü: rol ve veritabanı provisioning ve silme.
//! Sırada (docs/plan-faz0.md): kullanıcı migration'ları, tenant migration runner, geri dönüşüm kutusu (Y2).

pub mod error;
pub mod provision;
pub mod scram;

pub use error::TenantError;
pub use provision::Provisioner;
