//! Qala's shared types. This crate does no IO and depends on no other qala crate.
//!
//! Design: the "Security through the type system" section (docs/design.md).
//!
//! Two constructors may only be called from specific crates. Rust has no cross-crate
//! visibility, so these constructors are public with conspicuous names, and their call sites
//! are checked by the `restricted_constructors` test in `qala-it`:
//! - [`Ident::from_catalog`]: only the `qala-db` schema cache.
//! - [`VerifiedClaims::from_verified_jwt`]: only the `qala-auth` JWT verifier.

pub mod claims;
pub mod error;
pub mod ident;
pub mod ids;
pub mod roles;
pub mod secret;

pub use claims::{KeyId, UnixTime, VerifiedClaims};
pub use error::{ApiError, ErrorBody};
pub use ident::{Ident, IdentError};
pub use ids::{ApiKeyId, ProjectId, RequestId, SessionId, UserId};
pub use roles::{AdminRoles, ProjectRoles, RoleName};
pub use secret::TokenHash;
