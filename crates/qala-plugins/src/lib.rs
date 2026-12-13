//! WASM plugins (Phase 7): the `qala-plugin.toml` manifest, the wasmtime sandbox and the JSON
//! protocol. Persistent state (the `plugins` table) lives in `qala-db`, the HTTP endpoints in
//! `qala-server`. Details: `docs/plugins.md`.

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
    #[error("invalid module: {0}")]
    Invalid(String),
    #[error("out of fuel")]
    Fuel,
    #[error("timed out")]
    Timeout,
    #[error("memory limit exceeded")]
    Memory,
    #[error("trap: {0}")]
    Trap(String),
    #[error("input exceeds 1 MB")]
    Input,
    #[error("invalid output: {0}")]
    Output(String),
    #[error("module not in cache")]
    NotCached,
    #[error("engine: {0}")]
    Engine(String),
}
