# Contributing to NX4

Focused issues and pull requests are welcome. Include a concise description
and relevant tests. For Rust changes, run:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-targets --locked
```

The engine, CLI, and API source in this repository are licensed under the GNU
Affero General Public License, version 3 only (`AGPL-3.0-only`). Read
[`LICENSE`](LICENSE) before contributing. Forks, modifications, redistribution,
and competing implementations are not prohibited by an anti-fork restriction;
all use and redistribution remain subject to the license's terms, including
its source-offer requirements for modified network services.

Accepted contributions are distributed under `AGPL-3.0-only`. Contributors
retain their copyright; this project does not require a copyright assignment
or contributor license agreement. Submitting a pull request does not transfer
ownership. Do not submit credentials, private data, or code you do not have
permission to share.
