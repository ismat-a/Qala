# Contributing to Qala

Thanks for helping. Issues and pull requests are welcome.

## Before you start

- For a bug, open an issue with steps to reproduce (the bug template asks for the essentials).
- For a larger change, open an issue first so the design can be agreed before you write code.
  `docs/design.md` is the single source of truth for architecture decisions.
- Security problems go through [SECURITY.md](SECURITY.md), never a public issue.

## Setting up

Building, testing and the repository layout are in [docs/development.md](docs/development.md). In short:

```sh
docker compose -f deploy/compose.yaml up -d db   # or your own PostgreSQL 19 with pgvector
export DATABASE_URL=postgres://postgres:qala@localhost:55432/postgres
cargo fmt --all -- --check
cargo lint                                       # clippy -D warnings
cargo test --workspace
(cd sdk/js && npm test)
```

## Pull requests

- Keep a PR to one change, with tests for new behaviour. Integration tests live in `tests/` and run against a
  real PostgreSQL.
- CI must be green: formatting, clippy, tests, the secret-key scan, `cargo deny` and the SDK checks.
- Never edit a released file under `migrations/meta`; add a new migration. Tenant migrations must stay
  re-runnable.
- Never commit secrets: no `.env` files, master keys or `qala_sk_` keys. `qala secrets scan .` checks for keys.
- Describe what changes for a user of Qala, not only what changed in the code.

By contributing you agree that your work is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).
