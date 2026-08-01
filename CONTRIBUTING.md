# Contributing

Thanks for helping make crawlreplay safer and easier to operate.

## Development setup

Install Rust 1.86 or newer, then run:

~~~bash
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
~~~

The Docker image should also build and print its version:

~~~bash
docker build -t crawlreplay:local .
docker run --rm crawlreplay:local --version
~~~

## Fixtures and privacy

Use only synthetic or clearly redistributable log fixtures. Never commit a
production access log, credential, live session value, private hostname,
customer identifier, or real client address. Add a short provenance note when
a fixture is not obviously synthetic. The existing fixture policy is recorded
in [tests/fixtures/README.md](tests/fixtures/README.md).

## Compatibility contracts

Treat these as public interfaces:

- rule identifiers and their meaning;
- exit codes;
- JSON report fields and schema version;
- command names, flags, and defaults; and
- composite-action inputs.

Update tests, schemas, README examples, and the changelog together when one of
these contracts changes. A breaking machine-readable change needs a schema
version change and a clear migration note.

## Pull requests

Keep a change focused, add a regression test when behavior changes, and explain
any privacy or network impact. Do not weaken origin, redirect, DNS, response
size, or query-value protections without documenting the new trust model.

Report security-sensitive findings through [SECURITY.md](SECURITY.md), not a
public issue or pull request.
