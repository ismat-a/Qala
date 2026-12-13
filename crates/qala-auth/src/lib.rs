//! Authentication: sign-up and sign-in with email + password, EdDSA access tokens, refresh
//! sessions, `pk` / `sk` API keys, sign-in / IP / project rate limits, usage counters.
//!
//! TOTP second factor and recovery codes.
//!
//! The account side of OAuth sign-in lives in `service::oauth` (the provider client is
//! `qala-oauth`). Not yet implemented: email verification.

pub mod apikey;
pub mod blocklist;
pub mod error;
pub mod jwt;
pub mod limiter;
pub mod password;
pub mod refresh;
pub mod service;
pub mod totp;
pub mod usage;

pub use error::AuthError;
pub use service::{
    API_KEY_TTL, Auth, DEFAULT_PROJECT_RPS, Forgotten, Jwks, LoginResult, MfaRequired, MfaStatus,
    OAuthLogin, PasskeyOptions, REFRESH_GRACE, REFRESH_GRACE_MAX, Session, SessionView,
    TV_CACHE_TTL, TotpEnrollment, UserInfo, VerifiedKey,
};
pub use usage::Metric;
