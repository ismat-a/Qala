//! Database layer. Modules reach the database only through [`ScopedTx`]; raw connections
//! never leave this crate.

pub mod admin;
pub mod budget;
pub mod cluster;
pub mod ctx;
mod email;
pub mod envelope;
pub mod error;
pub mod forms;
pub mod mcp;
pub mod meta;
pub mod mfa;
pub mod oauth;
pub mod ops;
pub mod passkeys;
pub mod plugins;
pub mod policy;
pub mod pool;
pub mod privacy;
pub mod realtime;
pub mod registry;
pub mod rest;
pub mod schema_cache;
pub mod scoped_tx;
pub mod storage;
pub mod vector;
pub mod webhooks;

pub use budget::{Budget, BudgetPermit};
pub use ctx::{Anon, Authed, Ctx, RoleState, Service};
pub use envelope::{CryptoError, KeyRingError, MasterKey, MasterKeys, SealedSecret, SecretPurpose};
pub use error::DbError;
pub use meta::{
    ApiKeyInfo, ApiKeyRecord, Idempotency, MetaDb, ProjectStatus, RefreshToken, SessionInfo,
    TenantCredentials,
};
pub use mfa::{MfaChallenge, TotpFactor};
pub use ops::{LeaderLock, Op, OpInfo, OpKind, ProjectInfo, Reconciled};
pub use pool::{TenantConnectOptions, TenantPool};
pub use registry::{PoolRegistry, RegistryConfig};
pub use scoped_tx::ScopedTx;
pub use sqlx::postgres::PgSslMode;
pub use webhooks::{ClaimedDelivery, DeliveryInfo, DeliveryResult, ProjectEvent, WebhookInfo};
