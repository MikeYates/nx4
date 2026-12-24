# NX4

**A Linux-first Rust database engine for structured documents and embedded storage.**

NX4 is an independently implemented Rust library and native command-line tool
for a versioned, single-file database. It supports raw byte records, JSON
documents, local field indexes, native record references, and a small
authenticated HTTP API that binds to loopback.

NX4 is in early development. The default database format is V2. The project
has been exercised with synthetic Linux data, including a local system-service
workflow, but it has not been evaluated for production use, multi-host service,
or remote TLS operation.

## Current capabilities

- Store deterministic binary keys and values with atomic durable batches.
- Create, read, update, and delete JSON documents with nested fields.
- Create sparse exact-value indexes over scalar JSON fields and query them in
  bounded pages.
- Store native same-file record references, follow them, and protect referenced
  records from deletion.
- Run the authenticated API v1 locally with distinct read, query, write,
  delete, and index-administration permissions.
- Make a verified offline backup or restore to a new path; restore does not
  replace an existing file.
- Retry successful document PUT and DELETE requests with a bounded persistent
  idempotency key.

## Quickstart

The verified target is Linux x86_64 with Rust 1.89 or newer. Build the CLI
from a source checkout:

```sh
cargo build --release --locked --bin nx4
```

Create and query a synthetic document:

```sh
DEMO_DIR="$(mktemp -d)"
cat > "$DEMO_DIR/ada.json" <<'JSON'
{
  "body": {
    "name": "Ada",
    "profile": { "city": "London" }
  },
  "references": []
}
JSON

./target/release/nx4 "$DEMO_DIR/people.nx4" doc-put people ada "$DEMO_DIR/ada.json"
./target/release/nx4 "$DEMO_DIR/people.nx4" index-create people profile.city
./target/release/nx4 "$DEMO_DIR/people.nx4" doc-find people profile.city '"London"'
./target/release/nx4 "$DEMO_DIR/people.nx4" verify
```

Raw keys and values are hexadecimal. `-` represents an empty byte sequence:

```sh
./target/release/nx4 "$DEMO_DIR/raw.nx4" put 616461 00ff
./target/release/nx4 "$DEMO_DIR/raw.nx4" get 616461
```

For the local HTTP API, protected auth-file format, exact routes, retry rules,
and limits, see [`docs/server-api-v1.md`](docs/server-api-v1.md). The HTTP
listener is loopback-only and plaintext; use an SSH tunnel for remote operator
access. For offline file handling, see
[`docs/backup-restore.md`](docs/backup-restore.md).

## Current limits

- Linux x86_64 is the actively verified target. Other operating systems and
  Linux architectures need separate validation.
- The verified x86_64 GNU/Linux binary requires glibc 2.34 or newer, the
  standard glibc loader, and `libgcc_s.so.1`; musl and ARM64 builds are not
  verified.
- One process owns a database file at a time. The V2 storage calls are
  serialized; multiple clients do not provide parallel durable writes or
  snapshot-isolated reads.
- The default V2 path rebuilds a bounded key index in memory. It supports at
  most 262,144 live raw keys and a tracked 64 MiB index budget. Files whose
  historical live-key peak exceeds those limits can fail to open. There is no
  automatic migration.
- Raw batches are limited to 32 MiB and 100,000 operations. Raw values are
  limited to 16 MiB. JSON document bodies are limited to 1 MiB; collection
  names and record IDs are limited to 128 UTF-8 bytes.
- The HTTP server accepts request bodies up to 2 MiB and has one document per
  indexed-query page. Its 128 MiB reservation budget covers server-managed
  request and response allocations, not total process RSS.
- The server supports one database file, binds only to loopback, and does not
  provide TLS. Remote use needs a separate secure tunnel.
- Successful idempotency outcomes are retained permanently, up to 4,096
  distinct keys per database. There is no expiry or eviction workflow. At
  capacity, new keyed successful mutations are rejected; do not downgrade or
  restore an older backup to bypass this limit.
- The default log is append-only and has no integrated compaction. An
  experimental V3 page-index module is isolated from the default database and
  CLI and is not a compatibility or migration path.
- Synchronization and recovery behavior depends on the filesystem and storage
  device. Passing tests does not prove universal power-loss recovery.

## Roadmap

Current development focuses on storage recovery, indexing, and space
management while preserving integrity checks. Later work may strengthen
transaction isolation, retention and deployment options. No performance claim
is made without a reproducible measurement for the described workload.

## License

NX4 engine, CLI, and API source in this copy is available under the GNU Affero
General Public License, version 3 only (`AGPL-3.0-only`); see
[`LICENSE`](LICENSE). It is an OSI-approved free and open-source license.
People may use, study, modify, fork, and redistribute this software under its
terms. If you modify the program and let users interact with it remotely over
a network, AGPLv3 requires you to offer those users the corresponding source
for the modified version. The license does not assign contributor copyright
to the project owner.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the contribution process and
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) for dependency notices.
