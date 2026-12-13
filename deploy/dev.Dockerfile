# Development and CI environment: cargo, clippy, rustfmt, cargo-deny, musl target.
# Used to build on Windows without installing Rust (scripts/cargo.ps1).
# Same version as rust-toolchain.toml, so the image's toolchain is not re-downloaded on every run.
FROM rust:1.100.0-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*

RUN rustup component add clippy rustfmt \
 && rustup target add x86_64-unknown-linux-musl \
 && cargo install --locked cargo-deny

WORKDIR /work
