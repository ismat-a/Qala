# MCP server

`POST /p/{id}/mcp`: stateless Streamable HTTP (MCP 2026-07-28, 2025-11-25, 2025-06-18). Identity is the same as
the Data API: the `apikey` header and an optional `Authorization: Bearer <access token>`. Permissions, RLS and
rate limits are the same too. Requests from a browser (with an `Origin` header) are rejected.

## Read tools

| Tool | What it does |
| --- | --- |
| `list_tables` | tables, columns and privileges this identity can see |
| `select_rows` | filtered read, at most 100 rows; `select` shapes rows as in the Data API |

The schema can also be read as the `qala://schema/<table>` resource.

## Write tools

`insert_rows` (at most 100 rows), `update_rows`, `delete_rows`. They are **off** by default:

```sh
qala project mcp-writes <id> on     # to turn off: off
```

While off, the tools do not appear in the list. Even when on:

- An anonymous caller (publishable key only) cannot write: a signed-in user's token or the secret (`sk`) key is
  required. A user changes only the rows RLS allows.
- Updates and deletes need at least one filter.
- Every write takes two steps:
  1. The tool is called without `confirm`. The change is really attempted (RLS, constraints, triggers) but the
     transaction is rolled back. Response: `would_affect`, the first 20 rows and a `confirm` token.
  2. If the user reviews the rows and approves, the tool is called again with **the same arguments** and
     `confirm`. The change is applied and written to `qala.mcp_audit` (tool, table, caller, row count) in the
     same transaction.
- The confirmation token is single use, valid for 5 minutes and bound to tool + arguments + caller. If it comes
  with different arguments or another identity it fails and is spent; a new preview is needed.
- The tools are marked `destructiveHint: true`; MCP clients ask the user before running them.

Read the audit log with the secret key: `qala.mcp_audit` (`SELECT` granted to the `service` role, kept for
1 year).

### Limits

- Since the server is stateless, MCP **elicitation** (the server asking the user a question directly through the
  client) is not used. Showing the confirmation step to the user is the client's job; Qala enforces it with a
  preview + single-use token, but it cannot technically stop a model from making the second call without asking
  the user. So enable write tools only in clients you trust, and give agents a user token instead of a
  broadly privileged secret key.
- During a preview, `serial` / `identity` counters advance (PostgreSQL does not roll back sequences): ids may
  have gaps.
- There is no schema-changing (DDL) tool; the schema changes through `qala db push`.

After upgrading, run `qala project upgrade <id>` for existing projects (tenant migration 0009).
