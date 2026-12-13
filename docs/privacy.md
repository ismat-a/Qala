# Personal data rights (KVKK / GDPR)

Qala covers two rights of the end user with built-in endpoints: getting a copy of their data (KVKK Art. 11,
GDPR Art. 15 and 20) and erasure (KVKK Art. 7 and 11, GDPR Art. 17).

## What counts as the user's data

Rows in the project database where the user's id is in one of these columns:

- Columns with a single-column foreign key to `auth.users (id)`:
  `owner uuid NOT NULL REFERENCES auth.users (id)`
- For uuid columns where you do not want a foreign key, a comment: `COMMENT ON COLUMN notes.owner IS 'qala:user'`

In addition, objects in `storage.objects` whose `owner` is the user, and the user's sessions and second-factor
(TOTP) record in the meta database.

Data not linked to these columns (e.g. an email address inside free text) cannot be found; design your schema
with that in mind.

## Endpoints

| Endpoint | Who | What it does |
|---|---|---|
| `POST /p/{id}/v1/auth/user/export` | User (Bearer) | Returns their data as JSON. Once a day per user (`429`). |
| `POST /p/{id}/v1/auth/user/forget` | User (Bearer) | Body `{"password", "code"?}`. If TOTP is on, a code (or recovery code) is required. |
| `GET /p/{id}/v1/auth/admin/users/{user}/export` | Secret (`sk`) key, no Bearer | One user's data; no limit. |
| `DELETE /p/{id}/v1/auth/admin/users/{user}` | Secret (`sk`) key, no Bearer | Deletes a user. `404` if missing. |

SDK: `client.auth.exportMyData()`, `client.auth.deleteAccount(password, code?)`.

## How deletion works

1. A single transaction in the project database: every row linked to the user is deleted (in linked tables,
   children first, over several passes), then the Storage object records, then the `auth.users` record. The
   `user.deleted` event is written in the same transaction (delivered as a webhook).
2. If a row cannot be deleted (e.g. another user's row points to this user's row without an `ON DELETE` rule,
   or a FORCE RLS policy does not let the owner delete it), nothing is deleted and the endpoint returns `409`.
   Set up such links with `ON DELETE CASCADE` or `ON DELETE SET NULL`.
3. Then the sessions and the TOTP record are deleted from the meta database; only a `forget` record with the user
   id and time remains (proof that the request was carried out, with no content).
4. The files of the deleted objects are removed from disk.

Access tokens the user obtained earlier are rejected at the next verification.

## Limits

- **Backups:** deleted rows stay in backups until the backup retention period ends. Crypto-shredding (columns
  encrypted with a per-user key, so that deleting the key also makes the backup copy unreadable) does not exist
  yet.
- **Large data:** the export is returned as a single response. An asynchronous job and a signed link for very
  large user data come in a later version.
