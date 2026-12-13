# Admin panel

Every project has an admin panel that opens in the browser:

```
https://api.example.com/p/<project-id>/admin
```

The panel opens with the project's **secret key** (`qala_sk_…`). The key is kept only in the page's memory: it
is never written to `sessionStorage`, `localStorage` or a cookie, so a reload, closing the tab, pressing Sign out
or 15 minutes without activity all drop it. The page itself holds no secrets; all data comes from the API with
the key.

## What it has

- **Overview:** user and table counts, usage counters for the last 7 days, MCP write and passkey settings,
  webhooks (enabled / disabled, error count).
- **Tables:** `public` tables, estimated row count, size, and whether each is exposed to the Data API
  (RLS + FORCE RLS). Rows of exposed tables can be browsed 50 per page (the secret key bypasses RLS).
- **Users:** search by email, pagination; download a user's data as JSON and delete a user with all their data
  (you must type the email to confirm).
- **Forms:** forms, inbox and spam box, deleting submissions.

Changing settings (keys, adding webhooks, enabling MCP / passkeys, backups) deliberately stays in the CLI: the
panel does not widen what a stolen secret key can do, it only uses existing APIs.

## API

| Endpoint | Description |
|---|---|
| `GET /p/{id}/v1/admin/overview` | `sk`, no Bearer → `{project, users, tables, usage, webhooks}` |
| `GET /p/{id}/v1/admin/users?search=&limit=&offset=` | `sk` → `{total, users: [{id, email, created_at}]}` (at most 200) |

The user list is read through the `SECURITY DEFINER` functions in tenant migration 0010; the `service` role gets
no direct privilege on `auth.users`, and the password hash and token version are never returned.

## Security

- The page ships with a strict CSP (`script-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`), cannot
  be framed, is not cached and sends no referrer. Data is written to the page only as text.
- Open the panel only over HTTPS. Press Sign out after using it on a shared computer.
- Instead of the long-lived key on the server, create a short-lived key for the panel:
  `qala keys create <project> --secret --expires-days 1`; when you are done, `qala keys revoke`.

## Remaining

- A separate admin account for the panel (email + passkey) and role-based permissions; for now, the project key.
- Settings editing, SQL editor, storage browser, real-time usage charts.
