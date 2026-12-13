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

pub use client::{Client, Fetch, SendError};
pub use dispatch::Dispatcher;
pub use net::{UrlError, is_global, validate_url};
pub use secret::{InvalidSecret, WebhookSecret, sign};

/// Desteklenen olay türleri (`*`: hepsi).
pub const EVENTS: &[&str] = &[
    "user.created",
    "user.deleted",
    "storage.object.created",
    "storage.object.deleted",
    "webhook.test",
    "form.submitted",
];

/// Olay adı geçerli mi: `*`, hazır olaylardan biri ya da proje sahibinin `qala.emit` ile
/// yazdığı `app.` önekli bir olay.
pub fn known_event(e: &str) -> bool {
    e == "*"
        || EVENTS.contains(&e)
        || e.strip_prefix("app.").is_some_and(|rest| {
            (1..=60).contains(&rest.len())
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_names() {
        for ok in [
            "*",
            "user.created",
            "user.deleted",
            "form.submitted",
            "app.order.paid",
            "app.x_1",
        ] {
            assert!(known_event(ok), "{ok}");
        }
        for bad in [
            "",
            "user.updated",
            "app.",
            "app.Order",
            "app.a-b",
            "order.paid",
        ] {
            assert!(!known_event(bad), "{bad}");
        }
    }
}
