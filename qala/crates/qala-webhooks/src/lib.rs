//! Giden webhook'lar ([Standard Webhooks](https://www.standardwebhooks.com/) biçimi).
//!
//! - [`sign`]: `webhook-signature` başlığı, `v1,base64(HMAC-SHA256(sır, "{id}.{ts}.{gövde}"))`.
//! - [`Client`]: yalnızca https; adı çözülen ya da doğrudan verilen adres genel internette
//!   değilse (loopback, özel ağ, link-local, bulut meta veri adresi...) bağlanmaz (SSRF).
//!   Yönlendirme izlenmez, istek 10 sn'de kesilir.
//! - [`Dispatcher`]: `webhook_deliveries` kuyruğunu boşaltan işçi.

mod client;
mod dispatch;
mod net;
mod secret;

pub use client::{Client, SendError};
pub use dispatch::Dispatcher;
pub use net::{UrlError, is_global, validate_url};
pub use secret::{InvalidSecret, WebhookSecret, sign};

/// Desteklenen olay türleri (`*`: hepsi).
pub const EVENTS: &[&str] = &[
    "user.created",
    "storage.object.created",
    "storage.object.deleted",
    "webhook.test",
];

/// Olay adı geçerli mi (`*` dahil).
pub fn known_event(e: &str) -> bool {
    e == "*" || EVENTS.contains(&e)
}
