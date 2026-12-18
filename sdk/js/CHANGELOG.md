# Changelog

## 0.1.0 (unreleased)

First release candidate of `@qala/client`.

- Auth: password, email verification, password reset, TOTP second factor, OAuth, passkeys, session list and revoke, data export, account deletion.
- Data API: filters, ordering, keyset and offset paging, insert / update / delete with `Idempotency-Key`,
  `select()` with columns, related tables and aggregates, vector search.
- Storage: upload, download, list, remove, signed URLs (`createSignedUrl`).
- Realtime: `subscribe()` with event filters, status callbacks, exponential backoff with `Retry-After`,
  resume from the last event ID; `changes()` as an async iterator.
- Forms (proof-of-work challenge) and plugin endpoints (`fn`).
