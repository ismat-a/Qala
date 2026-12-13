//! Kimlik doğrulama: e-posta + parola ile kayıt ve giriş, EdDSA access token, refresh oturumları,
//! `pk` / `sk` API anahtarları, giriş / IP / proje hız sınırları, kullanım sayaçları.
//!
//! Henüz yok: e-posta doğrulama, OAuth.

pub mod apikey;
pub mod blocklist;
pub mod error;
pub mod jwt;
pub mod limiter;
pub mod password;
pub mod refresh;
pub mod service;
pub mod usage;

pub use error::AuthError;
pub use service::{
    API_KEY_TTL, Auth, DEFAULT_PROJECT_RPS, Jwks, REFRESH_GRACE, REFRESH_GRACE_MAX, Session,
    SessionView, TV_CACHE_TTL, UserInfo, VerifiedKey,
};
pub use usage::Metric;
