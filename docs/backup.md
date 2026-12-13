# Project backup (Backup v2)

`qala backup` writes a project to a directory from a single consistent snapshot and restores it into a new
project. No `pg_dump` is needed: since the PostgreSQL 16 client cannot dump a PostgreSQL 19 server, Qala takes
its own logical backup (binary `COPY`).

```sh
qala backup create 42 --out /var/backups/qala/42-$(date +%F) --verify
qala backup restore /var/backups/qala/42-2026-12-13 --as-project shop-restored
qala backup drill 42          # backup + restore into a temporary project + timings, then deleted
```

For Storage files, give the CLI the same storage settings as the server (`QALA_STORAGE_DIR`, or the `QALA_S3_*`
variables for an S3 bucket). If neither is set, only the object records are backed up.

## What is included

| Scope | Contents |
| --- | --- |
| Schema | `qala db push` history (recorded since tenant migration 0007); replayed in order on restore |
| `auth.users` | id, email, password hash; users sign in with the same password |
| Storage | `storage.buckets`, `storage.objects` and the files under `files/` |
| Forms | `qala.forms`, `qala.form_submissions` |
| `public` | all tables, in foreign key order |

Everything is read in a single `REPEATABLE READ READ ONLY` transaction; the backup corresponds to one moment
(`snapshot_at` in `manifest.json`). Write traffic is not stopped.

Directory layout:

```
manifest.json     format, version, project, snapshot time, schema, table list (row counts, digest with --verify)
data/0001.bin     binary COPY per table
files/<uuid>      Storage files
```

`manifest.json` is written last and atomically: a directory without a manifest is an incomplete backup.

## What is not included

Keys (pk/sk), JWT signing keys, sessions and refresh tokens, webhooks, CORS settings, MFA records, privacy
requests and the event queue do not exist in the new project. These live in the meta database or are encrypted
with the master key; moving them to another project would be a security hole. After a restore, create keys with
`qala keys create <new-id>` and define webhooks again.

## Restore

A restore always goes into an **empty, new** project (`--as-project <slug>` creates and sets up the project).
Overwriting an existing project is not supported: to roll back, restore into a new project and point the
application at it.

All data is loaded in one transaction. If a row count or (when taken with `--verify`) a table digest does not
match, the transaction rolls back and the project stays empty; delete it with `qala project delete <id> --now`
and try again. Table and column names in the manifest must really exist in the target, and file names can only
be `data/NNNN.bin`; a hand-edited backup is rejected. Identity counters continue from the largest value.

## Drill (RPO / RTO)

`qala backup drill <id>` takes a verified backup, restores it into a `drill-<id>-<time>` project and prints a JSON
report: table and row counts, bytes, files, `backup_secs`, `restore_secs` (the data part of RTO). RPO is your
backup interval. `--keep` leaves the temporary project in place for inspection.

## Archives: encrypted, compressed, kept in a target

`qala backup run` takes the same backup, packs it into one file (tar + gzip), encrypts it with
[age](https://age-encryption.org) and stores it in a backup target, then keeps only the newest archives:

```sh
# once, on a machine that is NOT the server: the identity (secret key) is needed only to restore
qala backup keygen --out ~/qala-backup-identity.txt      # prints the recipient, age1...

# on the server (e.g. in /etc/qala/env)
QALA_BACKUP_RECIPIENTS=age1...            # one or more, comma separated
QALA_BACKUP_DIR=/var/backups/qala         # or QALA_BACKUP_S3_ENDPOINT, _BUCKET, _ACCESS_KEY_ID, ...

qala backup run 42 --keep 14              # one project; --all for every active project
qala backup run --all --every 6h --keep 28   # scheduler: runs until stopped
qala backup list 42
qala backup restore backups/42/20261213T030000Z-1a2b3c4d.tar.gz.age --as-project shop-restored \
    --identity ~/qala-backup-identity.txt
```

- **Target:** `QALA_BACKUP_DIR` (a directory) or an S3-compatible bucket with `QALA_BACKUP_S3_ENDPOINT`,
  `QALA_BACKUP_S3_BUCKET`, `QALA_BACKUP_S3_ACCESS_KEY_ID`, `QALA_BACKUP_S3_SECRET_ACCESS_KEY` (and the optional
  `_REGION`, `_PREFIX`, `_PATH_STYLE`, the same meaning as the Storage `QALA_S3_*` settings). Use a different
  bucket (or at least different credentials) from Storage, so a leaked Storage key cannot delete backups; a bucket
  with object versioning or object lock protects against deletion further. Archives are named
  `backups/<project>/<UTC time>-<id>.tar.gz.age`. Work files go to `QALA_BACKUP_TMP` (default: the system
  temporary directory) and are deleted afterwards; it needs room for one uncompressed backup.
- **Encryption:** age X25519, the standard format: `age -d -i identity.txt FILE | tar xz` opens an archive without
  Qala, and archives made with `age` are read back. The server only holds the public recipient, so a stolen
  server cannot read old backups. Without recipients `run` refuses to start unless `--unencrypted` is given.
- **Retention:** `--keep N` (default 7) keeps the newest N archives per project, at least one. Old archives are
  deleted only after the new one is stored.
- **Scheduler:** `--every 30m|6h|1d` runs a round immediately and then at that interval; a failing project is
  logged and the others continue. Run exactly one scheduler. As a systemd service:

```ini
# /etc/systemd/system/qala-backup.service
[Service]
EnvironmentFile=/etc/qala/env
ExecStart=/usr/local/bin/qala backup run --all --every 6h --keep 28 --verify
Restart=on-failure
[Install]
WantedBy=multi-user.target
```

- **Restore source:** `qala backup restore` takes a backup directory, a local archive file, or an archive key in
  the target. The identity comes from `--identity` or `QALA_BACKUP_IDENTITY_FILE`.

The master key file is not in a backup and must be backed up separately (see [deploy.md](deploy.md)).
Run a drill once a month and keep the report.

## Not yet available

- Retention by age or generations (daily / weekly / monthly); `--keep` counts archives only
- Archive drills: `qala backup drill` uses a fresh backup, not a stored archive
- Incremental backups and point-in-time recovery (PITR): these work at the cluster level
  (`pg_basebackup --incremental`, WAL archiving) and complement single-project backups rather than replace them
- Projects set up before migration 0007 have no schema history; for these, record the schema once with
  `qala db push` first
