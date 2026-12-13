# Running multiple servers

Several `qala serve` processes can connect to the same meta database and run behind a load balancer. No extra
service (Redis, Valkey) is needed: nodes see each other through the meta database.

## What is shared

| Topic | How |
|---|---|
| API keys, signing keys, project state / CORS cache | Meta triggers send `NOTIFY` on the `qala_cluster` channel; every node runs `LISTEN` and evicts the affected project's entries from its cache. Key revocation on other nodes does not wait for the 60 s TTL. |
| Sign out, password change, user deletion | When a user's `token_version` goes up, the node publishes a `tv` event; other nodes reject the old access token at once (the 15 s TTL is only a last resort). |
| Sign-in and second-factor attempt limits | In the `rate_counters` (`UNLOGGED`) table, per `(project, email, client)`, `(project, email)` and `(project, user)`; however the wrong attempts are spread across nodes, the one over the limit gets `429`. |
| Per-project requests-per-second limit | In-process bucket; each node divides `QALA_PROJECT_RPS` by the number of live nodes, so the total stays roughly at the limit (if load is spread evenly). |
| Background jobs, webhook delivery, scheduled jobs | Already used `SKIP LOCKED` and a leader lock; no change. |
| Realtime | The change stream is read from the database; each node reads for its own subscribers. |

If the channel connection drops, the node empties its whole cache, since it may have missed events in between,
and reconnects (with backoff, at most 30 s).

## Nodes

Each `qala serve` takes an identity at startup (from `HOSTNAME`, or the name `qala`) and writes a heartbeat to the
`nodes` table every 10 s; a node silent for 30 s is not counted as live, and a record silent for an hour is
deleted. On a clean shutdown (Ctrl-C / SIGINT) the record is deleted at once.

```sh
qala nodes
```

## What is not shared

- **Per-IP request limits** are per node. If an attacker spreads requests across nodes, the limit loosens by the
  number of nodes; the real protection is the shared per-email / per-user counter.
- **Storage (local disk):** files are on the server's disk. With several nodes, the storage directory must be on a
  shared file system (NFS, EFS, etc.) or Storage must be routed to a single node. There is no S3-compatible
  backend yet.
- **Plugin module cache** is per node; when a module changes its digest changes, so the old cache entry is not
  used.

## Setup

After `qala migrate`, as `qala_mgmt`:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON nodes, rate_counters TO qala_app;
```

`LISTEN` / `NOTIFY` need no extra privileges. If PgBouncer is used, the meta connection of `qala serve` cannot hold
`LISTEN` in `transaction` pool mode: `QALA_META_URL` must point directly at Postgres or at a pool in `session`
mode.
