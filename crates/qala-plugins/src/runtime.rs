//! wasmtime sandbox. Deny by default: no WASI, the `Linker` starts empty and only `qala.log` is
//! added when the manifest allows it. Every call gets a new `Store`: fuel, an epoch deadline and a
//! memory limit are mandatory.
//!
//! ABI (v1, `wasm32-unknown-unknown`): the module exports `memory`, `qala_alloc(len: i32) -> i32`
//! and `qala_handle(ptr: i32, len: i32) -> i64`. Input is UTF-8 JSON written to the space reserved
//! by `qala_alloc`; `qala_handle` returns the output as `(ptr << 32) | len` (len 0: no output).
//! If allowed, the module may import `qala.log(ptr: i32, len: i32)`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use wasmtime::{
    Caller, Config, Engine, ExternType, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
    Trap, ValType,
};

use crate::PluginError;
use crate::manifest::{Limits, MAX_WASM_BYTES};

/// Epoch tick.
const TICK: Duration = Duration::from_millis(10);
/// Input and output size limit.
pub const MAX_IO_BYTES: usize = 1 << 20;
/// Per-call limits on log lines and line length.
const MAX_LOG_LINES: usize = 50;
const MAX_LOG_LINE: usize = 1024;
/// Compiled module cache (digest -> module).
const CACHE_ENTRIES: usize = 256;

/// Result of a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub bytes: Vec<u8>,
    pub logs: Vec<String>,
}

struct Host {
    limits: StoreLimits,
    logs: Vec<String>,
}

/// A single engine plus a compiled module cache. Cheap to clone.
#[derive(Clone)]
pub struct Runtime {
    engine: Engine,
    cache: Arc<Mutex<HashMap<[u8; 32], Module>>>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime").finish_non_exhaustive()
    }
}

/// Module digest (the cache key and the `sha256` in meta).
pub fn digest(wasm: &[u8]) -> [u8; 32] {
    Sha256::digest(wasm).into()
}

impl Runtime {
    pub fn new() -> Result<Self, PluginError> {
        let mut c = Config::new();
        c.consume_fuel(true)
            .epoch_interruption(true)
            .max_wasm_stack(512 << 10)
            .wasm_simd(false)
            .wasm_relaxed_simd(false)
            .wasm_memory64(false)
            .wasm_gc(false)
            .wasm_stack_switching(false);
        let engine = Engine::new(&c).map_err(|e| PluginError::Engine(e.to_string()))?;
        // Epoch counter for the time limit. The thread stops when the engine is dropped.
        let weak = engine.weak();
        std::thread::Builder::new()
            .name("qala-plugin-epoch".into())
            .spawn(move || {
                while let Some(e) = weak.upgrade() {
                    e.increment_epoch();
                    drop(e);
                    std::thread::sleep(TICK);
                }
            })
            .map_err(|e| PluginError::Engine(e.to_string()))?;
        Ok(Self {
            engine,
            cache: Arc::default(),
        })
    }

    /// Compiles the module and checks that it follows the ABI (called when a plugin is uploaded).
    pub fn validate(&self, wasm: &[u8], limits: &Limits) -> Result<(), PluginError> {
        self.module(wasm, limits).map(drop)
    }

    fn module(&self, wasm: &[u8], limits: &Limits) -> Result<Module, PluginError> {
        self.module_by(&digest(wasm), Some(wasm), limits)
    }

    fn module_by(
        &self,
        key: &[u8; 32],
        wasm: Option<&[u8]>,
        limits: &Limits,
    ) -> Result<Module, PluginError> {
        let cached = self.cache.lock().ok().and_then(|c| c.get(key).cloned());
        let module = match (cached, wasm) {
            (Some(m), _) => m,
            (None, None) => return Err(PluginError::NotCached),
            (None, Some(wasm)) => {
                if wasm.len() > MAX_WASM_BYTES {
                    return Err(PluginError::Invalid("module can be at most 8 MB".into()));
                }
                if digest(wasm) != *key {
                    return Err(PluginError::Invalid("module digest does not match".into()));
                }
                let m = Module::new(&self.engine, wasm)
                    .map_err(|e| PluginError::Invalid(format!("failed to compile: {e}")))?;
                if let Ok(mut c) = self.cache.lock() {
                    if c.len() >= CACHE_ENTRIES {
                        c.clear();
                    }
                    c.insert(*key, m.clone());
                }
                m
            }
        };
        check_abi(&module, limits.log)?;
        Ok(module)
    }

    /// Runs the plugin once. Synchronous (CPU bound); call it via `spawn_blocking` in async code.
    pub fn call(&self, wasm: &[u8], limits: &Limits, input: &[u8]) -> Result<Output, PluginError> {
        self.call_with(&digest(wasm), Some(wasm), limits, input)
    }

    /// Calls by digest; returns `NotCached` if the module is not cached and `wasm` was not given
    /// (read the bytes and call again).
    pub fn call_with(
        &self,
        key: &[u8; 32],
        wasm: Option<&[u8]>,
        limits: &Limits,
        input: &[u8],
    ) -> Result<Output, PluginError> {
        if input.len() > MAX_IO_BYTES {
            return Err(PluginError::Input);
        }
        let module = self.module_by(key, wasm, limits)?;
        let memory = usize::try_from(limits.memory).unwrap_or(usize::MAX);
        let host = Host {
            limits: StoreLimitsBuilder::new()
                .memory_size(memory)
                .memories(1)
                .instances(1)
                .tables(4)
                .table_elements(10_000)
                .trap_on_grow_failure(true)
                .build(),
            logs: Vec::new(),
        };
        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.limits);
        store.set_fuel(limits.fuel).map_err(engine_err)?;
        store.set_epoch_deadline(limits.timeout_ms.div_ceil(TICK.as_millis() as u64).max(1));

        let mut linker: Linker<Host> = Linker::new(&self.engine);
        if limits.log {
            linker
                .func_wrap(
                    "qala",
                    "log",
                    |mut caller: Caller<'_, Host>, ptr: i32, len: i32| {
                        let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory())
                        else {
                            return;
                        };
                        let (ptr, len) =
                            (ptr as u32 as usize, (len as u32 as usize).min(MAX_LOG_LINE));
                        let mut buf = vec![0; len];
                        if mem.read(&caller, ptr, &mut buf).is_err() {
                            return;
                        }
                        let logs = &mut caller.data_mut().logs;
                        if logs.len() < MAX_LOG_LINES {
                            logs.push(String::from_utf8_lossy(&buf).into_owned());
                        }
                    },
                )
                .map_err(engine_err)?;
        }
        let run = (|| {
            let instance = linker.instantiate(&mut store, &module)?;
            let mem = instance
                .get_memory(&mut store, "memory")
                .ok_or_else(|| wasmtime::format_err!("no memory export"))?;
            let alloc = instance.get_typed_func::<i32, i32>(&mut store, "qala_alloc")?;
            let handle = instance.get_typed_func::<(i32, i32), i64>(&mut store, "qala_handle")?;
            let len = i32::try_from(input.len()).map_err(|_| wasmtime::format_err!("input"))?;
            let ptr = alloc.call(&mut store, len)?;
            mem.write(&mut store, ptr as u32 as usize, input)?;
            let r = handle.call(&mut store, (ptr, len))? as u64;
            let (optr, olen) = ((r >> 32) as usize, (r & 0xffff_ffff) as usize);
            if olen > MAX_IO_BYTES {
                return Ok(Err(PluginError::Output("output exceeds 1 MB".into())));
            }
            let mut out = vec![0; olen];
            mem.read(&store, optr, &mut out)?;
            Ok::<_, wasmtime::Error>(Ok(out))
        })();
        let logs = std::mem::take(&mut store.data_mut().logs);
        match run {
            Ok(Ok(bytes)) => Ok(Output { bytes, logs }),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(classify(&e)),
        }
    }
}

fn engine_err(e: wasmtime::Error) -> PluginError {
    PluginError::Engine(e.to_string())
}

fn classify(e: &wasmtime::Error) -> PluginError {
    match e.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => PluginError::Fuel,
        Some(Trap::Interrupt) => PluginError::Timeout,
        Some(t) => PluginError::Trap(t.to_string()),
        None => {
            let msg = format!("{e:#}");
            if msg.contains("memory") && msg.contains("limit") || msg.contains("grow") {
                PluginError::Memory
            } else {
                PluginError::Trap(msg.chars().take(300).collect())
            }
        }
    }
}

/// The module requests only allowed imports and provides the ABI exports.
fn check_abi(m: &Module, log: bool) -> Result<(), PluginError> {
    let bad = |s: String| Err(PluginError::Invalid(s));
    for imp in m.imports() {
        let ok = log
            && imp.module() == "qala"
            && imp.name() == "log"
            && matches!(imp.ty(), ExternType::Func(f)
                if sig(f.params()) == ["i32", "i32"] && f.results().len() == 0);
        if !ok {
            return bad(format!(
                "import not allowed: {}.{} (only qala.log, if the manifest has log = true)",
                imp.module(),
                imp.name()
            ));
        }
    }
    let mut seen = [false; 3];
    for exp in m.exports() {
        match (exp.name(), exp.ty()) {
            ("memory", ExternType::Memory(mt)) if !mt.is_64() && !mt.is_shared() => seen[0] = true,
            ("qala_alloc", ExternType::Func(f))
                if sig(f.params()) == ["i32"] && sig(f.results()) == ["i32"] =>
            {
                seen[1] = true;
            }
            ("qala_handle", ExternType::Func(f))
                if sig(f.params()) == ["i32", "i32"] && sig(f.results()) == ["i64"] =>
            {
                seen[2] = true;
            }
            _ => {}
        }
    }
    if seen != [true; 3] {
        return bad(
            "ABI: memory, qala_alloc(i32)->i32 and qala_handle(i32,i32)->i64 must be exported"
                .into(),
        );
    }
    Ok(())
}

/// Short names of value types (ValType is not `PartialEq`).
fn sig(it: impl Iterator<Item = ValType>) -> Vec<&'static str> {
    it.map(|t| match t {
        ValType::I32 => "i32",
        ValType::I64 => "i64",
        _ => "?",
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{DEFAULT_FUEL, DEFAULT_MEMORY, DEFAULT_TIMEOUT_MS};

    fn limits() -> Limits {
        Limits {
            memory: DEFAULT_MEMORY,
            fuel: DEFAULT_FUEL,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            log: true,
        }
    }

    /// Returns the input as is; `body` is appended to the function body.
    fn module(body: &str, imports: &str) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(module
                {imports}
                (memory (export "memory") 1)
                (global $next (mut i32) (i32.const 1024))
                (func (export "qala_alloc") (param $n i32) (result i32)
                  (local $p i32)
                  global.get $next local.set $p
                  global.get $next local.get $n i32.add global.set $next
                  local.get $p)
                (func (export "qala_handle") (param $p i32) (param $n i32) (result i64)
                  {body}
                  local.get $p i64.extend_i32_u i64.const 32 i64.shl
                  local.get $n i64.extend_i32_u i64.or))"#
        ))
        .unwrap()
    }

    #[test]
    fn echoes_and_logs() {
        let rt = Runtime::new().unwrap();
        let wasm = module(
            "local.get $p local.get $n call $log",
            r#"(import "qala" "log" (func $log (param i32 i32)))"#,
        );
        let out = rt.call(&wasm, &limits(), br#"{"a":1}"#).unwrap();
        assert_eq!(out.bytes, br#"{"a":1}"#);
        assert_eq!(out.logs, [r#"{"a":1}"#]);
        // Without the log permission the module is not loaded.
        let l = Limits {
            log: false,
            ..limits()
        };
        assert!(matches!(
            rt.validate(&wasm, &l),
            Err(PluginError::Invalid(_))
        ));
    }

    #[test]
    fn fuel_time_and_memory_are_limited() {
        let rt = Runtime::new().unwrap();
        let spin = module("(loop $l br $l)", "");
        let l = Limits {
            fuel: 10_000,
            ..limits()
        };
        assert!(matches!(rt.call(&spin, &l, b"{}"), Err(PluginError::Fuel)));
        let l = Limits {
            fuel: u64::MAX / 2,
            timeout_ms: 50,
            ..limits()
        };
        let t = std::time::Instant::now();
        assert!(matches!(
            rt.call(&spin, &l, b"{}"),
            Err(PluginError::Timeout)
        ));
        assert!(t.elapsed() < Duration::from_secs(5));
        let grow = module("(drop (memory.grow (i32.const 2000)))", "");
        assert!(matches!(
            rt.call(&grow, &limits(), b"{}"),
            Err(PluginError::Memory)
        ));
    }

    #[test]
    fn abi_is_enforced() {
        let rt = Runtime::new().unwrap();
        let wasi = module(
            "",
            r#"(import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))"#,
        );
        assert!(matches!(
            rt.validate(&wasi, &limits()),
            Err(PluginError::Invalid(_))
        ));
        let no_exports = wat::parse_str("(module (memory 1))").unwrap();
        assert!(matches!(
            rt.validate(&no_exports, &limits()),
            Err(PluginError::Invalid(_))
        ));
        assert!(matches!(
            rt.validate(b"\0asm junk", &limits()),
            Err(PluginError::Invalid(_))
        ));
        let oob = module("i32.const -1 i32.load drop", "");
        assert!(matches!(
            rt.call(&oob, &limits(), b"{}"),
            Err(PluginError::Trap(_))
        ));
    }
}
