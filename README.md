# Qala

Qala is an open-source backend platform on PostgreSQL, written in Rust. One server hosts many projects; each project gets
its own database with auth, a REST Data API under row-level security, Storage, Realtime, webhooks and more.

- **Auth:** email + password, refresh-token sessions, TOTP, passkeys, OAuth (GitHub, Google, OIDC)
- **Data:** REST Data API under RLS, vector search (pgvector), Realtime (SSE), Storage with optional virus scanning
- **Extend:** webhooks, WASM plugins, public forms, MCP server for AI agents
- **Operate:** outbox-driven provisioning, API key rotation, usage and rate limits, backups, project copies,
  personal data export / deletion, multi-node, admin panel
- **Clients:** TypeScript SDK in [`sdk/js`](sdk/js/README.md)

Status: first usable slice. Full list: [docs/features.md](docs/features.md).

Download: a static Linux binary is attached to each [GitHub release](https://github.com/ismat-a/Qala/releases);
changes are in [CHANGELOG.md](CHANGELOG.md).

[Account page and optional email recovery](docs/email.md) · [Project console](docs/admin.md) · [1.0 checklist](docs/v1.md)

## Quick start

```sh
export QALA_META_URL=postgres://...@localhost:5432/qala_meta
export QALA_ADMIN_URL=postgres://qala_mgmt:...@localhost:5432/postgres
export QALA_MASTER_KEY=<base64 of 32 random bytes>
qala doctor                   # checks environment, roles and migrations
qala migrate
qala project create demo-app
qala keys create 1            # publishable key for clients
qala serve                    # 127.0.0.1:8080
```

## Documentation

- [docs/README.md](docs/README.md): index of all documents
- [docs/api.md](docs/api.md): CLI and HTTP API reference
- [docs/deploy.md](docs/deploy.md): production setup
- [docs/development.md](docs/development.md): layout, building, testing
- [examples/notes](examples/notes/README.md): a single-file example site
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## License

Apache License 2.0, see [LICENSE](LICENSE).
