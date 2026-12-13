# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue, pull request or discussion for them.

Include what you found, how to reproduce it and the version or commit you tested. You will get an answer as
soon as possible; once a fix is ready, the advisory is published with credit to you unless you prefer otherwise.

## Supported versions

Qala has no tagged releases yet. Fixes land on `main`; run the latest `main` in any deployment you care about.

## Scope

In scope: the `qala` binary and its HTTP API, the admin panel, the TypeScript SDK and the SQL it installs into
project databases. Out of scope: deployments that ignore [docs/deploy.md](docs/deploy.md) (for example a
PostgreSQL port open to the internet, or `QALA_WEBHOOK_ALLOW_PRIVATE` in production).
