//! Kısıtlı kurucuların yalnızca izinli crate'lerden çağrıldığını denetler
//! (Rust'ta crate'ler arası görünürlük olmadığı için kaynak taraması).
//!
//! Dosya sonundaki `#[cfg(test)] mod tests` bloğu taranmaz: birim testleri tip kurmak
//! için kurucuları çağırabilir, test kodu üretim binary'sine girmez.

use std::fs;
use std::path::{Path, PathBuf};

/// (çağrı, izinli yol önekleri; workspace köküne göre, `/` ile)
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

/// Üretim kodu: dosya sonundaki birim testi modülü hariç.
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
        // `use ... as` takma adı ve parantezsiz fonksiyon referansı için kısa adı da ara
        for (call, allowed) in RULES {
            let short = call.split("::").last().unwrap().trim_end_matches('(');
            let hit = src.contains(call) || src.contains(&format!("::{short}"));
            if hit && !allowed.iter().any(|p| rel.starts_with(p)) {
                violations.push(format!("{rel}: {call}"));
            }
        }
    }
    assert!(violations.is_empty(), "izinsiz çağrı: {violations:#?}");
}
