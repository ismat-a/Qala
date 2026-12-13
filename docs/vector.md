# Vector search (pgvector)

Qala runs similarity searches on `vector` columns with the [pgvector](https://github.com/pgvector/pgvector)
extension. The extension is enabled per project; the Data API's RLS rules also apply to searches.

## Enabling

pgvector is not one of PostgreSQL's trusted extensions; installing it needs a superuser.

1. Install the package on the server (Debian / Ubuntu, PGDG repository): `apt install postgresql-19-pgvector`.
   On Docker, the `pgvector/pgvector:pg19` image ships with the extension.
2. `qala project vector <id>` installs the extension in the project. If the management role (`qala_mgmt`) is not
   a superuser, the command stops and prints the line to run as superuser:

   ```sh
   psql -d p_<id> -c 'CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public'
   ```

   After that, `qala project vector <id>` can be run again (it does nothing).

The extension is installed in the `public` schema; the type can also be written as `public.vector`.

## Table

```sql
CREATE TABLE public.documents (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  owner uuid NOT NULL DEFAULT auth.uid(),
  category text,
  body text,
  embedding vector(1536) NOT NULL
);
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;
CREATE POLICY own ON public.documents FOR ALL TO authenticated
  USING (owner = auth.uid()) WITH CHECK (owner = auth.uid());
-- Approximate search index for large tables:
CREATE INDEX ON public.documents USING hnsw (embedding vector_cosine_ops);
```

The Data API is enough to insert rows: the vector is sent as a JSON array or as the text `"[0.1,0.2,...]"`.
Generating embeddings is not Qala's job; the client or a backend job generates them with its own model.

## Search

```http
POST /p/{id}/v1/rest/documents/search
apikey: <pk>
Authorization: Bearer <access token>

{"column": "embedding", "vector": [0.01, ...], "k": 5, "metric": "cosine",
 "filter": {"category": "eq.notes"}, "max_distance": 0.4}
```

| Field | Meaning |
| --- | --- |
| `column` | A column of type `vector(n)`. Another type or a vector with the wrong dimension gives `400` |
| `vector` | The query vector (at most 16 000 dimensions) |
| `k` | How many rows (1–100, default 10) |
| `metric` | `cosine` (`<=>`, default), `l2` (`<->`), `inner_product` (`<#>`, negative inner product) |
| `filter` | Data API filters (`eq.`, `gt.`, `is.null` …), with the same syntax. No `order` / `limit` / `offset` |
| `max_distance` | Rows farther than this distance are not returned |

The response is a JSON array of rows, nearest first; the searched vector column is left out of the response (it is
large), and `_distance` is included instead. The role is the same as `GET /rest`: `user` with a Bearer token,
otherwise `anon` or `service` depending on the key. Only tables exposed to the Data API (RLS + FORCE RLS) can be
searched.

JS SDK: `client.from("documents").eq("category", "notes").search("embedding", v, { k: 5 })`.

The metric an index is built for matters: `vector_cosine_ops` speeds up only `cosine` searches.

## Branches and backups

Project branches (`qala project branch`) and restores from backup also install the source's extensions on the
target (`extensions` in the backup's `manifest.json`). If the management role is not a superuser, the operation
stops before replaying the schema and prints the psql line above; install the extension in the target project
and run the command again.
