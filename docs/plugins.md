# WASM plugins

A plugin is a WebAssembly module uploaded per project. There are two kinds:

- **endpoint:** a small server function called with `POST /p/{id}/v1/fn/{name}`.
- **hook:** runs right before a Data API write (`before_insert:<table>`, `before_update:<table>`); it can change
  the row or reject the request.

The module runs inside the Qala process in a wasmtime sandbox. There is no file system, network, environment
variables or clock; WASI is not linked. The only host function is `qala.log`, if the manifest allows it.

## Uploading

```sh
qala plugin add <project> slug.wasm --manifest qala-plugin.toml   # replaces a plugin with the same name
qala plugin list <project>
qala plugin disable <project> slug    # re-enable with enable
qala plugin rm <project> slug
```

`add` compiles the module and checks its ABI and imports; a module that asks for an import it is not allowed is
not loaded. The module and manifest live in the meta database (`plugins` table); servers keep the compiled module
in memory keyed by its digest, and changes need no restart. At most 32 plugins per project, 8 MB per module.

## Manifest (`qala-plugin.toml`)

```toml
name        = "slug"                    # starts with a-z; a-z 0-9 - _
version     = "0.1.0"
kind        = "hook"                    # hook | endpoint
events      = ["before_insert:notes", "before_update:notes"]   # hooks only
description = "Builds a slug from the title"

[permissions]
log         = true                      # qala.log (to the server log, at most 50 lines per call)
max_memory  = "16MB"                    # default 16MB, at most 64MB
max_fuel    = 100_000_000               # roughly the instruction count; default 100M, at most 5G
timeout_ms  = 1000                      # wall clock; default 1000, at most 10000
```

Unknown fields are rejected (for example, there is no `net` permission yet).

## ABI (v1)

The target is `wasm32-unknown-unknown`. The module exports:

| Name | Signature | Purpose |
| --- | --- | --- |
| `memory` | 32-bit, not shared | Input and output live here |
| `qala_alloc` | `(len: i32) -> i32` | Reserves `len` bytes for the input |
| `qala_handle` | `(ptr: i32, len: i32) -> i64` | Processes the input, returns the output as `(ptr << 32) \| len` (len 0: no output) |

Optional import: `qala.log(ptr: i32, len: i32)`. Input and output are UTF-8 JSON, at most 1 MB. Every call gets a
new instance; no state is kept between calls.

### Endpoint

Input:

```json
{"kind": "endpoint", "name": "slug", "body": <request body or null>,
 "auth": {"role": "anon" | "user" | "service", "user": "<user id>" | null}}
```

The output counts as an envelope only if it is an object whose keys are `status` and / or `body` (`status`
200-499). Any other JSON is returned as the body with 200; empty output is `204`. The request needs `apikey`; with
a Bearer token `auth.role` is `user`. `auth` is informational; the plugin cannot access the database.

### Hook

Input:

```json
{"kind": "hook", "event": "before_insert", "table": "notes", "row": {...}, "auth": {...}}
```

Output: empty or `{}` leaves the row unchanged; `{"row": {...}}` replaces the row; `{"reject": "message"}`
rejects the request with `422` (the message goes to the client, at most 200 characters). Hooks bound to the same
event are chained in name order. In `before_update`, `row` is the fields being updated, not the existing row.
RLS and column permissions still apply to the changed row: a hook cannot escalate privileges.

### Errors

If fuel or time runs out the request returns `504`; a memory limit, a trap or invalid output returns `500`, and
the details go to the server log. If a hook fails, the write does not happen.

## Example in Rust

```toml
# Cargo.toml
[lib]
crate-type = ["cdylib"]

[dependencies]
serde_json = "1"
```

```rust
// cargo build --release --target wasm32-unknown-unknown
use std::alloc::{Layout, alloc};

#[unsafe(no_mangle)]
pub extern "C" fn qala_alloc(len: i32) -> i32 {
    let layout = Layout::from_size_align(len.max(1) as usize, 1).unwrap();
    unsafe { alloc(layout) as i32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn qala_handle(ptr: i32, len: i32) -> i64 {
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let req: serde_json::Value = serde_json::from_slice(input).unwrap_or_default();
    let mut row = req["row"].as_object().cloned().unwrap_or_default();
    let Some(title) = row.get("title").and_then(|t| t.as_str()) else {
        return 0; // no change
    };
    let slug: String = title
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect();
    row.insert("slug".into(), slug.into());
    let out: &'static [u8] = serde_json::to_vec(&serde_json::json!({ "row": row }))
        .unwrap()
        .leak();
    ((out.as_ptr() as u32 as i64) << 32) | out.len() as i64
}
```

The small WAT modules used in tests are in `tests/src/plugins.rs` and `crates/qala-plugins/src/runtime.rs`.

## Limits and remaining work

- The design's `qala.query()` (a Data API query with the caller's RLS) and `qala.fetch()` (to allowed domains,
  SSRF protected) host functions do not exist yet; plugins work only with their input.
- No `before_signup` / `after_signup`, file processing step or `abuse-check` kinds.
- MCP write tools and forms do not go through hooks; only Data API `POST` / `PATCH` do.
- Project branches and backups do not carry plugins; upload them again in the new project with
  `qala plugin add`.
- No uploading or permission approval from the panel; uploading is the operator's job, through the CLI.
- The sandbox is in-process. In untrusted, multi-tenant setups the right to upload plugins must stay with the
  operator only (design Y27: process isolation).
