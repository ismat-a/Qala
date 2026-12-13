//! Outgoing webhooks (in the [Standard Webhooks](https://www.standardwebhooks.com/) format).
//!
//! - [`sign`]: `webhook-signature` header, `v1,base64(HMAC-SHA256(secret, "{id}.{ts}.{body}"))`.
//! - [`Client`]: https only; refuses to connect if the resolved or literal address is not on the
//!   public internet (loopback, private network, link-local, cloud metadata address...) (SSRF).
//!   Redirects are not followed; requests are cut off after 10 s.
//! - [`Dispatcher`]: the worker that drains the `webhook_deliveries` queue.

mod client;
mod dispatch;
mod net;
mod secret;

pub use client::{Client, Fetch, SendError};
pub use dispatch::Dispatcher;
pub use net::{UrlError, is_global, validate_url};
pub use secret::{InvalidSecret, WebhookSecret, sign};

/// Supported event types (`*`: all).
pub const EVENTS: &[&str] = &[
    "user.created",
    "user.deleted",
    "storage.object.created",
    "storage.object.deleted",
    "webhook.test",
    "form.submitted",
];

/// Whether an event name is valid: `*`, one of the built-in events, or an `app.`-prefixed event
/// that the project owner emits with `qala.emit`.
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
