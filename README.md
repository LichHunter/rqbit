[![crates.io](https://img.shields.io/crates/v/librqbit.svg)](https://crates.io/crates/librqbit)
[![docs.rs](https://img.shields.io/docsrs/librqbit.svg)](https://docs.rs/librqbit/latest/librqbit/)

# librqbit — a BitTorrent engine library in Rust

**librqbit** is a BitTorrent engine written in Rust, meant to be embedded in other programs. It
provides the session, peer protocol, DHT, trackers, storage, web seeds and message stream
encryption as a library; there is no bundled client binary or HTTP server. Build your own client
on top of [`Session`](https://docs.rs/librqbit/latest/librqbit/struct.Session.html).

## Usage

Add a torrent to a session and drive it through its handle:

```rust
use librqbit::{AddTorrent, AddTorrentOptions, Session, SessionOptions};

let session = Session::new_with_opts(
    "~/Downloads".into(),
    SessionOptions::default(),
).await?;

let handle = session
    .add_torrent(
        AddTorrent::from_url("magnet:?xt=urn:btih:..."),
        Some(AddTorrentOptions::default()),
    )
    .await?
    .into_handle()
    .expect("the torrent was added");

handle.wait_until_completed().await?;
```

A handle exposes pause/resume, file selection, stats, web seeds and the torrent's identity
(`version()`, `info_hashes()`). See the [API docs](https://docs.rs/librqbit) and the integration
tests under `crates/librqbit/tests` for end-to-end examples.

## Features

- Sequential downloading, resume of files already on disk, and selective downloading.
- DHT (BEP 5/32), PEX (BEP 11), local service discovery (BEP 14) and HTTP/UDP trackers.
- Magnet links, including `btmh` (BEP 53) and file selection via `so`.
- uTP (BEP 29) alongside TCP, with IPv6/dualstack listeners (BEP 7).
- Message stream encryption (MSE/PE), see below.
- BEP 19 web seeds, BEP 47 padding files and extended attributes, BEP 52 (v2/hybrid) identity.
- UPnP port forwarding to your router.
- Fastresume (no rehashing), download/upload rate limiting.
- Session persistence (JSON on disk, or Postgres with the `postgres` feature).
- Streaming reads that block until the pieces are available, with seeking.

### Supported BEPs

- [BEP-3: The BitTorrent Protocol Specification](https://www.bittorrent.org/beps/bep_0003.html)
- [BEP-5: DHT Protocol](https://www.bittorrent.org/beps/bep_0005.html)
- [BEP-7: IPv6 Tracker Extension](https://www.bittorrent.org/beps/bep_0007.html)
- [BEP-9: Extension for Peers to Send Metadata Files](https://www.bittorrent.org/beps/bep_0009.html)
- [BEP-10: Extension Protocol](https://www.bittorrent.org/beps/bep_0010.html)
- [BEP-11: Peer Exchange (PEX)](https://www.bittorrent.org/beps/bep_0011.html)
- [BEP-12: Multitracker Metadata Extension](https://www.bittorrent.org/beps/bep_0012.html)
- [BEP-14: Local service discovery](https://www.bittorrent.org/beps/bep_0014.html)
- [BEP-15: UDP Tracker Protocol](https://www.bittorrent.org/beps/bep_0015.html)
- [BEP-19: Web seeds](https://www.bittorrent.org/beps/bep_0019.html)
- [BEP-20: Peer ID Conventions](https://www.bittorrent.org/beps/bep_0020.html)
- [BEP-23: Tracker Returns Compact Peer Lists](https://www.bittorrent.org/beps/bep_0023.html)
- [BEP-27: Private Torrents](https://www.bittorrent.org/beps/bep_0027.html)
- [BEP-29: uTorrent Transport Protocol](https://www.bittorrent.org/beps/bep_0029.html)
- [BEP-32: IPv6 extension for DHT](https://www.bittorrent.org/beps/bep_0032.html)
- [BEP-47: Padding files and extended file attributes](https://www.bittorrent.org/beps/bep_0047.html)
- [BEP-52: BitTorrent v2](https://www.bittorrent.org/beps/bep_0052.html)
- [BEP-53: Magnet URI extension - Select specific file indices for download](https://www.bittorrent.org/beps/bep_0053.html)
- [BEP-55: Holepunch](https://www.bittorrent.org/beps/bep_0055.html)

## Message stream encryption (MSE/PE)

MSE is the protocol obfuscation most clients support. It is configured per connection through
`PeerConnectionOptions::encryption` (`EncryptionOptions`):

- `Enabled` (default): accepts plain and MSE connections. Dials MSE first and, if that fails,
  connects again plain (`OutgoingFirst` reverses the order).
- `Required`: only MSE. Plain connections are refused, and peers that do not speak MSE are not
  connected to.
- `Disabled`: no MSE. A peer that starts MSE is closed.

`EncryptionLevel` (`Plaintext`, `Rc4`, `Both`) says how the stream is protected after the
handshake. The receiving side chooses; `prefer_rc4` picks RC4 unless turned off.

MSE hides BitTorrent from filters that look for its handshake. It is obfuscation, not security:
the key exchange is not authenticated (a man in the middle is not stopped), the keys are 768 bits
and the cipher is RC4. Per-peer stats report the negotiated `encryption` (`none`, `plaintext` or
`rc4`).

## Building and testing

A regular Rust library build:

```sh
cargo build --workspace
cargo test --workspace
```

`make build`, `make test`, `make lint` and `make fmt` wrap the same commands. The development
shell is managed by [devenv](https://devenv.sh) (`devenv shell`); see `DEV-GUIDE.md` and
`PROTOCOL-TESTING.md` for the protocol and interop test suites and the features they need.

## Code organization

- crates/librqbit — the engine library (session, storage, web seeds, persistence)
- crates/librqbit_core — torrent metainfo, magnets, hash ids
- crates/bencode — bencode serializing/deserializing
- crates/buffers — wrappers around binary buffers
- crates/clone_to_owned — a trait to make something owned
- crates/sha1w — wrappers around sha1 libraries
- crates/librqbit_mse — message stream encryption
- crates/peer_binary_protocol — the protocol to talk to peers
- crates/dht — Distributed Hash Table implementation
- crates/upnp — UPnP port forwarding
- crates/tracker_comms — HTTP/UDP tracker communication
- crates/librqbit_lsd — local service discovery
- [librqbit-utp](https://github.com/ikatson/librqbit-utp/) — uTP protocol
- [librqbit-dualstack-sockets](https://github.com/ikatson/librqbit-dualstack-sockets) — cross-platform IPv6+IPv4 listeners with canonical IPs

## Motivation

This project began purely out of the enjoyment of writing code in Rust — starting with the bencode
protocol, then the peer protocol, and gradually evolving into a full engine. This fork keeps the
engine as a library for embedding in other clients.
