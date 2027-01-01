# Development guide

## Rust

A regular Rust library workspace. Build and test with:

    make build
    make test

or `cargo build --workspace` / `cargo test --workspace` directly. `make lint` runs clippy and
checks formatting; `make fmt` formats. The development shell (toolchain, Python for the protocol
oracle, Postgres for the persistence tests) is managed by [devenv](https://devenv.sh): `devenv
shell`, or automatically through direnv (`.envrc`).

See `PROTOCOL-TESTING.md` for the protocol and interop test suites and the features they need.
