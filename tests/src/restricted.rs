//! Checks that restricted constructors are only called from allowed crates
//! (a source scan, since Rust has no cross-crate visibility for this).
//!
//! The `#[cfg(test)] mod tests` block at the end of a file is not scanned: unit tests may call
//! the constructors to build types, and test code does not end up in the production binary.

use std::fs;
use std::path::{Path, PathBuf};

/// (call, allowed path prefixes; relative to the workspace root, with `/`)
const RULES: &[(&str, &[&str])] = &[
    (
        "Ident::from_catalog(",
        &["crates/qala-types/", "crates/qala-db/src/schema_cache"],
    ),
    (
        "VerifiedClaims::from_verified_jwt(",
        &["crates/qala-types/", "crates/qala-auth/"],
    ),
    (
        "Service::from_verified_key(",
        &["crates/qala-db/src/ctx.rs", "crates/qala-auth/"],
    ),
];

/// Production code: everything except the unit test module at the end of the file.
fn production_part(src: &str) -> &str {
    match src.rfind("#[cfg(test)]\nmod tests {") {
        Some(i) => &src[..i],
        None => src,
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_allowed_crates_call_restricted_constructors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(!files.is_empty());

    let mut violations = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let src = fs::read_to_string(&file).unwrap().replace("\r\n", "\n");
        let src = production_part(&src);
        // Also search for the short name, to catch `use ... as` aliases and bare fn references
        for (call, allowed) in RULES {
            let short = call.split("::").last().unwrap().trim_end_matches('(');
            let hit = src.contains(call) || src.contains(&format!("::{short}"));
            if hit && !allowed.iter().any(|p| rel.starts_with(p)) {
                violations.push(format!("{rel}: {call}"));
            }
        }
    }
    assert!(violations.is_empty(), "disallowed call: {violations:#?}");
}
