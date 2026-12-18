//! PostgreSQL 19 integration tests. Database tests are skipped when `DATABASE_URL` is unset.
//!
//! Running locally:
//!   docker compose -f deploy/compose.yaml up -d --wait db
//!   $env:DATABASE_URL = "postgres://postgres:qala@host.docker.internal:55432/postgres"
//!   ./scripts/cargo.ps1 test --workspace

#[cfg(test)]
mod admin;
#[cfg(test)]
mod auth;
#[cfg(test)]
mod backup;
#[cfg(test)]
mod branch;
#[cfg(test)]
mod cluster;
#[cfg(test)]
mod email;
#[cfg(test)]
mod forms;
#[cfg(test)]
mod jobs;
#[cfg(test)]
mod keys;
#[cfg(test)]
mod master_key;
#[cfg(test)]
mod mcp;
#[cfg(test)]
mod mfa;
#[cfg(test)]
mod oauth;
#[cfg(test)]
mod passkey;
#[cfg(test)]
mod pg_version;
#[cfg(test)]
mod plugins;
#[cfg(test)]
mod privacy;
#[cfg(test)]
mod provision;
#[cfg(test)]
mod realtime;
#[cfg(test)]
mod registry;
#[cfg(test)]
mod rest;
#[cfg(test)]
mod restricted;
#[cfg(test)]
mod scan;
#[cfg(test)]
mod select;
#[cfg(test)]
mod storage;
#[cfg(test)]
mod support;
#[cfg(test)]
mod tenant_pool;
#[cfg(test)]
mod usage;
#[cfg(test)]
mod user_migrations;
#[cfg(test)]
mod vector;
#[cfg(test)]
mod webhooks;
