# Local HTTP API v1

The `nx4 serve` command runs a small authenticated API over HTTP on
`127.0.0.1:7421` by default. It rejects non-loopback bind addresses. HTTP is
plaintext, so remote operator access requires an SSH tunnel; do not expose the
port directly.

The server opens one V2 database file and holds its exclusive owner lock until
shutdown. Stop the service before using the offline backup or restore
commands. Storage operations are serialized even though the server accepts
multiple clients. This API does not provide snapshot isolation or parallel
durable writes.

## Start the server

Create an auth file owned by the service account with mode `0600` or `0400`.
It must be a regular, non-symlink file no larger than 64 KiB. The configured
database path must exactly match the absolute path the server opens. Tokens
must be 32–128 visible ASCII bytes and must be unique. Keep tokens out of
command arguments, shell history, logs, source control, and support requests.

Auth file shape:

```json
{
  "version": 1,
  "database": "/absolute/path/data.nx4",
  "principals": [
    {
      "id": "local-reader",
      "token": "<provision a random token locally>",
      "permissions": ["read", "query"]
    }
  ]
}
```

Start with an explicitly protected local file:

```sh
nx4 serve --db /absolute/path/data.nx4 --auth-file /absolute/path/auth.json \
  --bind 127.0.0.1:7421 --max-clients 16
```

The auth file is loaded once at startup. Rotate tokens by stopping the service,
updating the file securely, and restarting it. There is no multi-database
routing or collection-specific authorization.

## Permissions and routes

Every route requires a bearer token. Permissions are exact and do not imply
each other.

| Permission | Routes |
| --- | --- |
| `read` | document GET, reference follow, health GET |
| `query` | indexed query POST (read-only) |
| `write` | document PUT/upsert |
| `delete` | document DELETE |
| `index_admin` | index creation POST |

| Method | Route | Result |
| --- | --- | --- |
| `GET` | `/v1/health` | Returns `api_version: 1` and `storage: "v2"`; requires `read` |
| `GET` | `/v1/collections/{collection}/documents/{id}` | A `Document` JSON value |
| `PUT` | `/v1/collections/{collection}/documents/{id}` | Upserts a `Document` JSON value |
| `DELETE` | `/v1/collections/{collection}/documents/{id}` | Deletes a document or returns `409` when referenced |
| `GET` | `/v1/collections/{collection}/documents/{id}/references/{index}` | Resolves one declared same-file reference |
| `POST` | `/v1/collections/{collection}/indexes` | Creates a sparse field index |
| `POST` | `/v1/collections/{collection}/query/index` | Exact indexed-value query, one document per page |

A document body is an object with a `body` object and optional `references`
array. Each reference names a collection and record ID in the same database:

```json
{
  "body": {"name": "Ada", "profile": {"city": "London"}},
  "references": []
}
```

Index creation takes `{"path":"profile.city"}`. Indexed query takes a
path, JSON scalar value, a limit of `1`, and an optional cursor:

```json
{"path":"profile.city","value":"London","limit":1,"cursor":null}
```

The query response has an `items` array and `next_cursor`; clients may follow
the cursor to request another page. Error responses use
`{"error":{"code":"...","message":"..."}}`. Missing or invalid
credentials return `401`; a valid principal without the required permission
returns `403`.

## Durable mutation retries

Document PUT and DELETE accept an optional `Idempotency-Key` of 1–64 ASCII
bytes from `A-Z`, `a-z`, `0-9`, `.`, `_`, `~`, and `-`. The key is scoped to
the open database and authenticated principal ID. The fingerprint includes
the exact method, raw request path, parsed content type, and exact body bytes.
To retry, resend the same request bytes and path spelling. Reusing a key for a
different request returns `409`.

Only successful document mutations reserve a key. The mutation and its
successful result are written in one V2 transaction. Results survive restart
and offline backup/restore. At most 4,096 distinct successful keys are kept
per database, with no expiry or eviction. At capacity, a new keyed successful
mutation returns `507`; existing keys can still replay. Index creation and
other routes are not covered. Older builds that do not understand the replay
records do not provide the retry guarantee; keep retries on a build that
supports it.

## Request and resource limits

- At most 64 configured principals and 64 active clients; the default active
  client limit is 16. A full client or memory budget returns `503` instead of
  waiting in an unbounded queue.
- Headers are limited to 16 KiB and JSON request bodies to 2 MiB. The complete
  request must arrive within 3 seconds; a slow partial request cannot extend
  the deadline. Chunked bodies and pipelined requests are rejected.
- Indexed query pages contain one document. Document reads support the V2
  document size limit.
- A shared 128 MiB reservation budget covers server-managed request and
  response allocations. It does not cap allocator overhead, engine index
  workspace, kernel buffers, thread stacks, or total process RSS.
- Successful mutations are reported only after the V2 durable commit returns.
  For an uncertain response after a connection failure, reopen and retry the
  same keyed request.

The local test service does not provide TLS, remote binding, multi-host
coordination, online backup, collection-level grants, or a long-term
idempotency retention policy. These limits should be reviewed before any
deployment beyond local synthetic testing.
