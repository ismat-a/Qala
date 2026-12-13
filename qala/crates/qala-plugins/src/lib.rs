//! WASM eklentileri (Faz 7): `qala-plugin.toml` manifesti, wasmtime kum havuzu ve JSON protokolü.
//! Kalıcı durum (`plugins` tablosu) `qala-db`'de, HTTP uçları `qala-server`'dadır. Ayrıntı: `docs/plugins.md`.

pub mod manifest;
pub mod protocol;
pub mod runtime;

pub use manifest::{Event, Kind, Limits, Manifest};
pub use protocol::{Auth, EndpointReply, HookReply};
pub use runtime::{Output, Runtime, digest};

#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("manifest: {0}")]
    Manifest(String),
    #[error("geçersiz modül: {0}")]
    Invalid(String),
    #[error("yakıt bitti")]
    Fuel,
    #[error("süre aşıldı")]
    Timeout,
    #[error("bellek sınırı aşıldı")]
    Memory,
    #[error("tuzak: {0}")]
    Trap(String),
    #[error("girdi 1 MB'ı aşıyor")]
    Input,
    #[error("geçersiz çıktı: {0}")]
    Output(String),
    #[error("modül önbellekte yok")]
    NotCached,
    #[error("motor: {0}")]
    Engine(String),
}
