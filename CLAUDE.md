# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

librqbit is a BitTorrent engine library written in Rust, meant to be embedded in other clients.
There is no client binary and no HTTP server; `Session` is the entry point.

## Build Commands

```bash
# Build (release)
cargo build --release

# Run tests
cargo test                    # default members only
cargo test --workspace        # all workspace members

# Run a specific test
cargo test <test_name>
cargo test -p librqbit <test_name>   # test in specific crate

# Postgres persistence tests (`postgres` feature): need a server, so they fail without one.
# `devenv test` starts one (devenv.nix), sets RQBIT_TEST_POSTGRES_URL, runs them and stops it.
devenv test

# Lint
cargo fmt --all -- --check
cargo clippy --all-targets
```

## Tests

The protocol and interop test suites live under `crates/librqbit/tests`; see `PROTOCOL-TESTING.md`
and `DEV-GUIDE.md` for the features and environment they need (`protocol-linux-tests`,
`protocol-interop-tests`, the oracle Python, Postgres). `make test` runs the default suite.

**IMPORTANT:** NEVER read large log files directly - they can grow to many gigabytes. ALWAYS filter
with `rg` and limit output:
```bash
rg "192.168.1.100" some.log | head -50      # search for peer address
rg "ERROR" some.log | tail -100             # recent errors
rg "abc123" some.log | head -20             # search for torrent hash
```

## Architecture

### Core Library (`crates/librqbit`)
The engine library. Key components:

- **Session** (`session.rs`): Central coordinator managing torrents, DHT, peer connections, and persistence. Entry point for the library.
- **TorrentState** (`torrent_state/`): State machine for torrent lifecycle - initializing, live (downloading/seeding), paused
- **Storage** (`storage/`): Pluggable storage backends (filesystem, mmap) with middleware support (caching, timing)

### Supporting Crates
- `bencode` - Bencode serialization/deserialization
- `dht` - Distributed Hash Table (BEP-5)
- `peer_binary_protocol` - BitTorrent peer wire protocol
- `tracker_comms` - HTTP/UDP tracker communication
- `upnp` - Port forwarding
- `librqbit_mse` - Message stream encryption (MSE/PE)
- `librqbit_core` - Shared types (magnet links, torrent metainfo, peer IDs)
- `buffers` - Binary buffer utilities, small wrappers around bytes::Bytes and &[u8].
- `sha1w` - SHA1 wrapper (supports crypto-hash or openssl backends)

## Rust Development

### Warnings & Linting
- After making code changes in Rust, always run `cargo check` and `cargo clippy`
  before declaring work complete. Never claim compilation success without verifying.
- When fixing compiler warnings, batch all related warnings together and fix them
  in a single pass. Run `cargo check 2>&1` to capture the full list before editing.

## General Rules
- Never declare a task complete until tests actually pass and compilation is verified.
  If compilation cannot be verified due to pre-existing errors, explicitly state that caveat.
- When asked to create a plan or design document, present the plan for user review
  BEFORE starting implementation. Do not begin coding until the user explicitly approves.
- Prefer typed errors over anyhow for verification paths. This keeps error handling
  consistent and allows callers to distinguish recoverable from hard errors.

## Protocol & Spec Compliance
- When working on BEP 52 / torrent-related code, always use v2 (BEP 52) structures
  and info dicts, not v1. The spec explicitly requires BEP 52 compliance.

## Other directives
- If you need to resort to running shell commands, always use "rg" instead of "grep".
- Prefer using Serena MCP instead of searching / reading / writing raw files when makes sense.
