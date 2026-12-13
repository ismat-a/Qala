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

## Scheduling

Qala does not schedule backups itself. A systemd example:

```ini
# /etc/systemd/system/qala-backup@.service
[Service]
Type=oneshot
EnvironmentFile=/etc/qala/env
ExecStart=/bin/sh -c 'qala backup create %i --out /var/backups/qala/%i-$(date +%%F-%%H%%M) --verify'

# /etc/systemd/system/qala-backup@.timer
[Timer]
OnCalendar=*-*-* 03:00
Persistent=true
[Install]
WantedBy=timers.target
```

`systemctl enable --now qala-backup@42.timer`. To delete old backups:
`find /var/backups/qala -maxdepth 1 -mtime +14 -exec rm -r {} +`. Run a drill once a month and keep the report.

The backup directory is not encrypted: keep it on an encrypted volume, or encrypt it before it leaves the
machine (e.g. `tar c DIR | age -r <recipient> > backup.tar.age`). The master key file is not in this backup and
must be backed up separately (see [deploy.md](deploy.md)).

## Not yet available

- Built-in encryption and compression, upload to a remote target such as S3
- Scheduler and retention policy (use systemd / cron as above)
- Incremental backups and point-in-time recovery (PITR): these work at the cluster level
  (`pg_basebackup --incremental`, WAL archiving) and complement single-project backups rather than replace them
- Projects set up before migration 0007 have no schema history; for these, record the schema once with
  `qala db push` first
