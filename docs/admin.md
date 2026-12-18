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
  (RLS + FORCE RLS and the optional table allow list). Rows of exposed tables can be browsed 50 per page (the secret key bypasses RLS).
- **Users:** search by email, pagination; download a user's data as JSON and delete a user with all their data
  (you must type the email to confirm).
- **Forms:** create and edit typed fields, toggle availability, set bot protection, move submissions between inbox and spam, page through results, export the current page and delete submissions. Removing a form requires typing its name and deletes all its submissions.

- **Storage:** inspect bucket visibility and size limits, list and filter objects by prefix, upload,
  download and delete with confirmation. An empty target path uses the original filename. Configure
  local or S3 storage on the server before accessing objects.
- **Usage:** switch between recorded metrics in a seven-day UTC chart and export daily counts as JSON.
- **Webhooks and settings:** inspect endpoints, events, errors, MCP access and passkey origins.

## Password policy

**Proje ayarları** displays the current policy version. By default anyone with a project secret key
can read the policy, but only the CLI can change it. After migration 0020, inspect the current version
before each update. These examples assume a new project with version 0.

```sh
qala project password-policy 1
qala project password-policy 1 --version 0 --signup off --min-chars 20
qala project password-policy 1 --version 1 --panel on
```

The last command delegates password policy editing to **every secret key of this project**.
Apply the [optional column grant](deploy.md#password-policy-editing) first. To revoke delegation,
read the latest version and pass `--panel off` with that version. The panel cannot delegate access.
A stale write fails without changing the current policy. Reload the settings before retrying.

- `signup` controls new password registrations only. Closing registration returns HTTP 403 on
  `/auth/signup`. Existing sign-ins, OAuth and passkeys are unaffected.
- `min_chars` applies to sign-up, password change and password reset after NFC normalization.
  The range is 15–128. Passwords already in use remain valid.
- Each replica reads the shared policy before hashing. An operation already in progress may
  finish with the policy it read. The version counter tracks writes. No revision history is stored.
- Keys, webhook configuration, enabling MCP or passkeys, and backups remain CLI operations.

## API

| Endpoint | Description |
|---|---|
| `GET /p/{id}/v1/admin/overview` | `sk`, no Bearer → `{project, users, tables, buckets, usage, webhooks}` |
| `PUT /p/{id}/v1/admin/password-policy` | Delegated `sk`, no Bearer. Send `{"version":2,"signup":true,"min_chars":20}`. Returns 204 on success, 409 for a stale revision, 403 without delegation. |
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
- Additional settings editors, SQL editor and live updates without manual refresh.

## Browser smoke test

Use an isolated development instance on loopback port 8080 with Storage enabled, an empty
`files` bucket and a short-lived secret key stored in a private file outside the checkout.
Install Python Playwright with Chromium or set `CHROMIUM` to the Chromium executable.
Run from the repository root with the appropriate project ID and key file path.

```sh
QALA_TEST_PROJECT=1 QALA_TEST_KEY_FILE=/path/to/private/file python3 scripts/admin_smoke.py
```

The test visits every panel, creates, edits and removes a uniquely named form, uploads a uniquely named text file, checks its downloaded bytes,
deletes that file, and verifies logout. A failed run may leave the test object behind.

For the two-tab conflict test, use a separate disposable project at the default minimum of
15 with sign-up and panel editing enabled. Run `scripts/policy_smoke.py` with the same environment
variables. It changes the policy and restores the initial values, advancing the version twice.
