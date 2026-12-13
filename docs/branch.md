# Project branches and anonymization

`qala project branch <source> <new-slug> [--anonymize] [--seed S]` creates a copy of the source project in a new
project. This is the way to set up an environment for development, debugging and testing that looks like real
data but holds no personal data.

## What is copied

1. **Schema:** every SQL file run on the source with `qala db push` (tenant migration 0007,
   `qala.user_sql_log`) is rerun in the same order in the new project. Tables, RLS policies, functions and
   comments are recreated as they were. The history starts with the `db push` runs after tenant migration 0007;
   on a project set up earlier, apply the schema once more with `db push` first (or the files written with
   `CREATE ... IF NOT EXISTS`). If the files use the source's role names (`p_<source>_anon`, `_user`,
   `_service` …) as whole identifiers, they are replaced with the branch's roles, so `GRANT`s go to the right
   roles in the branch. Extensions installed on the source (e.g. pgvector) are installed on the target first.
2. **Data:** a single snapshot (`REPEATABLE READ READ ONLY`) is taken from the source and written to the target in
   one transaction; if anything fails along the way, no rows remain in the target.
   - `auth.users` (id, email, password hash, token version)
   - `storage.buckets`
   - all tables in the `public` schema, in foreign key order; generated (`GENERATED`) columns are skipped, and
     counters (`serial`, `identity`) continue where they left off.
3. **Storage:** if storage is configured for the CLI (the same `QALA_STORAGE_DIR` or `QALA_S3_*` as the
   server), `storage.objects` and the files are copied too: the files first (a server-side copy on S3), then the
   records in one transaction from a single snapshot. An object whose file is missing is skipped with a warning.
   With `--anonymize` no files are copied: a file cannot be masked.
4. **Not copied:** sessions, TOTP, API keys, webhooks, realtime and event
   logs. Events written by triggers during the copy are deleted. Your own triggers (for example one that writes
   to an audit table) also run during the copy.

Data streams with `COPY ... (FORMAT binary)`; tables are not loaded into memory.

## Anonymization

With `--anonymize`, personal data columns are masked in transit; the real value is never written to the target.

| Mask | Result |
|---|---|
| `email` | `u<12 characters>@example.invalid` |
| `name` | `Person <6 characters>` |
| `phone` | `+90` + 10 digits |
| `text` | 16-character digest |
| `null` | `NULL` (digest if the column is NOT NULL) |
| `keep` | unchanged |

Which columns get masked:

- If the column comment is `qala:mask=<mask>`, that mask. `qala:mask=keep` turns off name-based guessing.
- Without a comment, by name: `email`, `*_email`, `eposta` → email; `phone`, `telefon`, `gsm`, `*_phone` → phone;
  `name`, `first_name`, `last_name`, `full_name`, `ad`, `soyad`, `ad_soyad`, `isim`, `username` → name;
  `address`, `adres`, `tckn`, `national_id`, `ssn`, `iban`, `birth_date`, `dogum_tarihi` → text;
  `ip`, `ip_address` → null.
- Masks apply only to text types; if a non-text column is to be masked, an empty value becomes `NULL` and a
  NOT NULL column stays unchanged (the only options are `keep` via a comment or changing the type).
- `auth.users`: the email is derived from the user id (uniqueness is kept) and the password hash is made
  invalid; nobody can sign in with a password in the branch. User ids are kept, so relations between tables stay
  intact.

Masks derive from `md5(seed || ':' || value)`: the same seed and value give the same result everywhere (the same
email in two tables becomes the same fake email). Without a seed one is picked at random and stored nowhere;
with `--seed` the same branch can be produced again. Someone who knows the seed can reverse guessable values
(for example phone numbers) by trying them; keep the seed secret.

## Limits

- A branch does not expire; when you are done, delete it with `qala project delete <id> --now` (no automatic
  expiry).
- The source stays readable and writable during the copy; the branch is a snapshot of the moment it started.
- If the copy stops halfway, the new project keeps its schema but stays empty; delete it and try again.
