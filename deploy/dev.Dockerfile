# Geliştirme ve CI ortamı: cargo, clippy, rustfmt, cargo-deny, musl hedefi.
# Windows'a Rust kurmadan derlemek için kullanılır (scripts/cargo.ps1).
# rust-toolchain.toml ile aynı sürüm: imajdaki toolchain her çalıştırmada yeniden indirilmez.
FROM rust:1.100.0-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*

RUN rustup component add clippy rustfmt \
 && rustup target add x86_64-unknown-linux-musl \
 && cargo install --locked cargo-deny

WORKDIR /work
