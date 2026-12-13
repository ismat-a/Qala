//! Kimlik doğrulama, en küçük dilim (Faz 1): e-posta + parola ile kayıt ve giriş,
//! EdDSA access token, publishable (`pk`) API anahtarı.
//!
//! Henüz yok: çok kopyalı `tv` paylaşımı, e-posta doğrulama, kayıt/IP bazlı rate limit,
//! parola kara listesi, `sk` anahtarları, JWKS.

pub mod apikey;
pub mod error;
pub mod jwt;
pub mod limiter;
pub mod password;
pub mod refresh;
pub mod service;

pub use error::AuthError;
pub use service::{API_KEY_TTL, Auth, Session, UserInfo};
