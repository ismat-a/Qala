//! Qala'nın ortak tipleri. Bu crate IO yapmaz ve başka bir qala crate'ine bağlı değildir.
//!
//! Tasarım: "Tip sistemiyle güvenlik" bölümü (docs/design.md).
//!
//! İki kurucu yalnızca belirli crate'lerden çağrılabilir. Rust'ta crate'ler arası
//! görünürlük olmadığı için kurucular göze batan adlarla public'tir ve çağrıldıkları yer
//! `qala-it` içindeki `restricted_constructors` testiyle denetlenir:
//! - [`Ident::from_catalog`]: yalnızca `qala-db` şema önbelleği.
//! - [`VerifiedClaims::from_verified_jwt`]: yalnızca `qala-auth` JWT doğrulayıcısı.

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
