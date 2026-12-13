# User migrations

Your schema (tables, policies, grants, functions) changes through SQL that runs as the project's
owner role, `p_<id>_owner`, never as an administrator. There are two ways to run it:

- `qala db push <project> <file>`: runs one file once, in one transaction. Handy for a quick change.
- `qala db migrate <project> <dir>`: runs the versioned files in a directory that are not applied
  yet. Use this for anything you keep in version control.

Both run the linter first, both record the SQL in the project's history (`qala.user_sql_log`), and
branches and backups replay that history.

## Versioned files

```
migrations/
  0001_notes.sql
  0002_note_tags.sql
  0010_comments.sql
```

- The name is `<version>_<name>.sql`. The version is digits and is ordered by its numeric value
  (`2` comes before `10`). Two files with the same number are an error; other files are ignored.
- Each file runs in its own transaction, together with its row in `qala.user_migrations`
  (version, name, SHA-256 of the file, time). A failing file rolls back alone and the run stops
  there: the files before it stay applied.
- An applied file must not change. If its checksum differs, the run stops before anything runs:
  add a new file instead.
- A new file must have a higher version than the last applied one, so every project goes through
  the same files in the same order.
- One migration per project at a time (an advisory lock in the meta database). Each file has the
  migration time limit (4 minutes); past it the session is terminated and the file rolls back.

```bash
qala db lint migrations/                    # check every file
qala db migrate 1 migrations/               # apply what is new
qala db status 1 migrations/                # applied, CHANGED, pending
```

A branch (`qala project branch`) and a restored backup keep the version records, so
`qala db migrate` there continues after the same files. Backups made before this feature have no
records; run `qala db status` there and apply the files once more if needed.

## The linter

`qala db lint <file|dir>` reads the SQL as tokens (comments, string bodies and dollar-quoted bodies
are skipped) and checks each statement. Errors stop `push` and `migrate`; warnings are printed.
Pass `--allow <rule>` (repeatable) when a flagged statement is intended.

| Rule | Level | Why |
|------|-------|-----|
| `transaction-control` | error | `BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`… would end the migration transaction early |
| `non-transactional` | error | `CONCURRENTLY`, `VACUUM`, `ALTER SYSTEM`, databases and tablespaces cannot run in a transaction |
| `rls-weakened` | error | `DISABLE` / `NO FORCE ROW LEVEL SECURITY` removes the table from the Data API or lets the owner bypass policies |
| `grant-public` | error | `PUBLIC` is every role of every project on the server |
| `security-definer-search-path` | error | a `SECURITY DEFINER` function without `SET search_path` can be hijacked by callers |
| `role-change` | warning | migrations run as the owner; `SET ROLE` / `RESET ROLE` only lowers privileges |
| `drop` | warning | `DROP TABLE`, `DROP SCHEMA`, `DROP COLUMN`, `TRUNCATE` lose data |
| `unbounded-write` | warning | `UPDATE` / `DELETE` without `WHERE` |
| `column-type-change` | warning | usually rewrites the table under an exclusive lock |
| `not-null-without-default` | warning | fails if the existing table has rows |
| `index-locks-writes` | warning | an index on an existing table blocks writes while it builds |
| `rename` | warning | changes Data API paths or response keys that clients use |
| `table-without-rls` | warning | a new table without `ENABLE` and `FORCE ROW LEVEL SECURITY` is not served by the Data API |

The linter is a guard rail, not a parser: SQL built at run time (`EXECUTE`) and function bodies are
not inspected. Whatever it misses still runs with the owner's privileges only.

## After a crash

During a migration the `p_<id>_migrator` role can log in for a few minutes with a one-time
password. If the CLI dies before it closes the role, the server's reconciler (every minute, on one
leader) finds a migrator that can still log in or still has a session while no migration holds the
lock, terminates its sessions (the open transaction rolls back) and takes `LOGIN` away.
