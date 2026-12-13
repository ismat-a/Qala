//! Kimlik doğrulama, en küçük dilim (Faz 1): e-posta + parola ile kayıt ve giriş,
//! EdDSA access token, publishable (`pk`) API anahtarı.
//!
//! Henüz yok: e-posta doğrulama, kayıt/IP bazlı rate limit, `sk` anahtarları.

pub mod apikey;
pub mod blocklist;
pub mod error;
pub mod jwt;
pub mod limiter;
pub mod password;
pub mod refresh;
pub mod service;

pub use error::AuthError;
pub use service::{
    API_KEY_TTL, Auth, Jwks, REFRESH_GRACE, REFRESH_GRACE_MAX, Session, SessionView, TV_CACHE_TTL,
    UserInfo, VerifiedKey,
};
