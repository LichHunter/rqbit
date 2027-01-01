# Backlog

<!-- SECTION: ENTRIES -->

- [x] [P1] Set up commit-blocking linters (smells, clarity, duplication, file size) *(tags: infra lint, progress: 100, id: i-cdh9ul8c, created: 2026-12-30T16:53:15Z, updated: 2026-12-30T17:19:55Z)*
  > Commit-blocking lint gate via devenv git-hooks (`devenv.nix`, `devenv.yaml`).
  > 
  > **Gate**
  > - pre-commit: `rustfmt`; `cargo clippy --lib --bins --examples -- -D warnings` (production code, full clarity lints); `cargo clippy --tests -- -D warnings -A clippy::too_many_lines -A clippy::excessive_nesting` (scenario tests are long by nature).
  > - pre-push: PMD CPD at 150 tokens over `crates/`, test fixtures excluded (0 findings today).
  > - Workspace lints in `Cargo.toml`, thresholds in `clippy.toml` (100 lines, nesting 6). Every crate opts in with `[lints] workspace = true`.
  > - Existing production offenders are baselined with `#[expect(clippy::too_many_lines)]` per function and `#![expect(clippy::excessive_nesting)]` per file, so each turns into a warning once fixed. The debt is tracked in its own item.
  > 
  > **Also fixed:** the 11 small clippy smells, and `crates/librqbit/examples/ubuntu.rs`, which had been broken since BEP 52 slice 3 (`TorrentMetadata.info`).
  > 
  > **Tools rejected**
  > - lizard 1.24.1: Rust tokenizer bugs corrupt 29/220 files; `?`/`where` inflate complexity; duplication exits 0 with a fixed 70-token minimum; no file-size limit, no baseline.
  > - Qlty 0.683 (BSL): `qlty smells` never fails, file-granular, no smell suppression, telemetry on by default, own Rust toolchain breaks the OpenSSL crates.
  > - No tool enforces a Rust file-size limit; `too_many_lines` stands in for it.
- [ ] [P2] Open items from TODO.md *(tags: todo-md, priority: P2, id: i-b18bdoim, created: 2026-12-30T17:08:00Z, updated: 2026-12-30T17:20:01Z)*
  > Unchecked `- [ ]` entries from `TODO.md` (checked ones omitted).
  - [ ] [P1] Per-file stats *(id: i-zwnzsgp3, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
  - [ ] [P1] DHT: clean up announced peer cache *(tags: dht, id: i-2vspso5c, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
    > Sub-item: only send a token to torrents really close to us.
  - [-] [P1] Desktop: write logs to files, set RUST_LOG through API *(reason: The desktop app was removed (fa7c16a0); this fork is used as a library., tags: desktop, id: i-eqtt1lgd, created: 2026-12-30T17:08:10Z, updated: 2026-12-31T11:46:28Z)*
  - [ ] [P1] Persist total uploaded bytes across restarts *(tags: persistence, id: i-uapowk41, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
  - [ ] [P1] Forget old peers once a torrent is completed *(tags: efficiency, id: i-ub57qew4, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
  - [x] [P1] .rqbit-session.json ends up 0 bytes when disk is full *(tags: persistence bug, progress: 100, id: i-32v5m20v, created: 2026-12-30T17:08:10Z, updated: 2027-01-01T11:41:42Z)*
    > Fixed in 4b51f2de: session.json, the .torrent and the .bitv are written by write_atomically (sibling .tmp file, write_all, sync_all, rename over the target, .tmp removed on error) as one blocking task Session::stop() waits for. The target is never opened with truncate, so an interrupted or failed write cannot leave it empty.
    > 
    > Verified on a full disk 2027-01-01 (the check the item was left open for): a 64 KiB tmpfs in a rootless user+mount namespace, filled to 8 KiB free, then the exact write_atomically_blocking steps (a verbatim std-only copy) attempted a 32 KiB write over an existing 18-byte file. write_all failed mid-write with ENOSPC (os error 28); the target kept its old 18 bytes intact, the partial .tmp was removed, and the error was returned. With free space the same write succeeds and leaves no .tmp. So a full disk cannot produce a 0-byte session.json.
    > 
    > In-suite unit tests (json.rs) guard the create-failure and dropped-write paths; the full-disk case was verified out-of-suite because a full filesystem needs a private mount namespace. The earlier suspicion (fs::rename on disk full) is moot: rename only runs after a successful synced write, and on failure the old target is untouched.
  - [ ] [P3] Nit: avoid open write/read/write on first start *(tags: storage, priority: P3, id: i-vpjkeutn, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
  - [ ] [P1] File priority *(id: i-or40ckhx, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
  - [ ] [P1] Start/end priority pieces per selected file, not per torrent *(id: i-mn0su61f, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
  - [ ] [P1] Keepalive: send only if nothing was done recently *(tags: peers, id: i-htigps70, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:12:05Z)*
    > Current keepalive is useless: rqbit sends keep-alives every 120 s but drops a peer after 10 s without a message, so mutually idle rqbit peers (e.g. an idle relay) disconnect every 10 s. `keep_alive_interval` is also never passed to torrent peer connections (only connect and read/write timeouts are). Found by the BEP 55 NAT test, which raises the read timeout to work around it. Pre-existing.
  - [ ] [P1] Stop reopening files *(tags: storage, id: i-tmfvd532, created: 2026-12-30T17:08:10Z, updated: 2026-12-30T17:08:10Z)*
    > Even on Windows there should be no need to reopen them.
- [ ] [P2] In-code TODO / FIXME comments *(tags: code-todo, priority: P2, id: i-ce4aclzm, created: 2026-12-30T17:08:00Z, updated: 2026-12-30T19:45:02Z)*
  > Collected with `rg 'TODO|FIXME|XXX|HACK'` plus `todo!()`/`unimplemented!()`. File paths and line numbers are as of 2026-12-30, before the module splits: `session.rs`, `peer_connection.rs`, `torrent_state/live/mod.rs` and the tracker client moved code into sub-modules, so re-run the search for current locations.
  - [ ] [P1] Replace polling in torrent_state/mod.rs ("this polling is horrible") *(tags: code-todo refactor, id: i-nz91tapr, created: 2026-12-30T17:08:27Z, updated: 2026-12-30T17:08:27Z)*
    > `crates/librqbit/src/torrent_state/mod.rs:813` and `:837`.
  - [ ] [P1] Remove `.expect("TODO")` on metadata.load_full() *(tags: code-todo robustness, id: i-shqrix2h, created: 2026-12-30T17:08:27Z, updated: 2026-12-30T17:08:27Z)*
    > `crates/librqbit/src/torrent_state/mod.rs:676` and `crates/librqbit/src/session.rs:2110`. Both panic if metadata isn't resolved yet.
  - [ ] [P1] Replace todo!()/unimplemented!() panics with real handling *(tags: code-todo robustness, id: i-jbiaibem, created: 2026-12-30T17:08:28Z, updated: 2026-12-30T17:08:28Z)*
    > - `crates/librqbit/src/dht_utils.rs:162`: `ReadMetainfoResult::ChannelClosed` => `todo!`
    > - `crates/librqbit/src/read_buf.rs:512`: `unimplemented!("don't need this")`
    > - `crates/librqbit/src/tests/e2e.rs:256-257`: `AlreadyManaged` / `ListOnly` => `todo!()`
  - [x] [P0] HTTP API: constant-time compare for auth *(tags: code-todo security, priority: P0, progress: 100, id: i-r05ssi49, created: 2026-12-30T17:08:28Z, updated: 2026-12-31T10:43:19Z)*
    > Fixed in ecff3e03: `credentials_match` compares both halves with subtle's `ct_eq`; unit tests in `http_api::credentials_tests` (need `--features http-api`).
  - [ ] [P1] Listen: upgrade default to both TCP and uTP once uTP is stable *(tags: code-todo utp, id: i-5llthhh3, created: 2026-12-30T17:08:28Z, updated: 2026-12-30T17:08:28Z)*
    > `crates/librqbit/src/listen.rs:65`. Related: `stream_connect.rs:154` (validate other combinations; no way to disable TCP for now).
  - [ ] [P1] Live torrent: wait for notifications instead of polling; send cancellations; make config knob *(tags: code-todo peers, id: i-1xxb50fw, created: 2026-12-30T17:08:28Z, updated: 2026-12-30T17:08:28Z)*
    > In `crates/librqbit/src/torrent_state/live/mod.rs`:
    > - `:273` make a hard-coded value configurable
    > - `:3242` wait for a notification of interest (selected files updated, new streams, etc.) instead of polling
    > - `:3542` we might need to send cancellations here
  - [ ] [P3] Streaming: remove locking *(tags: code-todo streaming, priority: P3, id: i-yp013dl2, created: 2026-12-30T17:08:28Z, updated: 2026-12-30T17:08:28Z)*
    > `crates/librqbit/src/torrent_state/streaming.rs:332`.
  - [ ] [P3] Chunk tracker: file-based list of needed pieces; simplify a block *(tags: code-todo, priority: P3, id: i-u7m4nhzy, created: 2026-12-30T17:08:28Z, updated: 2026-12-30T17:08:28Z)*
    > `crates/librqbit/src/chunk_tracker.rs:176` (priority list based on needed files) and `:399` ("is there a better way to write this?").
  - [ ] [P1] Session persistence: Postgres flush async; key by info_hash first *(tags: code-todo persistence, id: i-xmor1zfg, created: 2026-12-30T17:08:28Z, updated: 2026-12-30T17:08:28Z)*
    > - `crates/librqbit/src/session_persistence/postgres.rs:228`: make flush async and don't spawn, to avoid allocations and capture the result
    > - `crates/librqbit/src/session_persistence/mod.rs:95`: make it info_hash first, ID second
  - [ ] [P1] DHT: re-query question, configuration, persist socket address *(tags: code-todo dht, id: i-0whe4ani, created: 2026-12-30T17:08:28Z, updated: 2026-12-30T17:08:28Z)*
    > - `crates/dht/src/lib.rs:28`: not sure whether we should re-query
    > - `crates/dht/src/dht.rs:96`: move hard-coded value to configuration
    > - `crates/dht/src/persistence.rs:1`: persistence stores only the routing table; also needs at least the same socket address
  - [ ] [P3] UPnP: IPv6 support (untested, no hardware) *(tags: code-todo upnp, priority: P3, id: i-fpoltnvb, created: 2026-12-30T17:08:28Z, updated: 2027-01-01T13:13:06Z)*
    > `crates/upnp/src/lib.rs:342`. (The upnp-serve stub-server vec-provider note was dropped with the UPnP media server crate.)
  - [ ] [P3] Small leftovers: lengths test, create_torrent heuristic *(tags: code-todo, priority: P3, id: i-czki5x9m, created: 2026-12-30T17:08:28Z, updated: 2027-01-01T13:13:06Z)*
    > - `crates/librqbit_core/src/lengths.rs:162`: add a test
    > - `crates/librqbit/src/create_torrent_file.rs:190`: "make this smarter or smth"
    > 
    > (The api_error boxing and playlist EXTINF leftovers were dropped with the HTTP API.)
- [ ] [P2] BEP and protocol follow-ups *(tags: protocol, priority: P2, id: i-88tw28uj, created: 2026-12-30T17:11:20Z, updated: 2026-12-30T17:20:01Z)*
  > Open follow-ups found while implementing the BEP phases (details in `PROTOCOL-TESTING.md`). Completed entries were not imported.
  - [x] [P1] BEP 16: superseed stalls on late availability *(tags: bep16 bug, progress: 100, id: i-7cwxarw7, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T21:35:56Z)*
    > Fixed in 44665974. A peer's first bitfield or HaveAll is now credited like a Have (same ambiguity rule for a witness the seed could have served itself), in both the legacy and Fast paths, so the owner's grant clears and it gets its next piece. Grants made and revoked within one pass are not announced. Tests: 7 unit tests and 2 end-to-end tests (legacy and Fast); the end-to-end ones fail with `never received its next HAVE` without the fix.
  - [ ] [P2] BEP 16: stop relying on the oracle workaround in superseed interop *(tags: bep16 interop, priority: P2, id: i-184380rr, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > Superseed interop runs libtorrent with `close_redundant_connections=false` to dodge its final-HAVE bug. Behaviour against default-config libtorrent peers is unproven.
  - [ ] [P3] BEP 6: allowed-fast set on IPv6 *(tags: bep6 ipv6, priority: P3, id: i-11kk7kpl, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > Fast negotiates on IPv6, but no allowed-fast set is generated (the spec only defines IPv4).
  - [ ] [P3] BEP 21: UDP tracker `paused` event *(tags: bep21 tracker, priority: P3, id: i-c2g3706l, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > BEP 15 has no paused event number; partial seeds signal `paused` over HTTP only (UDP sends event 0).
  - [ ] [P3] BEP 54: lt_donthave sender is never used *(tags: bep54, priority: P3, id: i-xvs0op1n, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > The codec exists, but the engine never evicts verified pieces, so the message is never sent.
  - [ ] [P2] BEP 5/32: widen the DHT interop matrix *(tags: bep5 interop dht, priority: P2, id: i-7pxtg2e3, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > Independent-client DHT covers IPv4 TCP only; add IPv6 and DHT+uTP cases.
  - [ ] [P2] BEP 31: end-to-end test of retry expiry *(tags: bep31 tests, priority: P2, id: i-cvryfs8j, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > One-minute retry expiry/recovery is only unit-tested with controlled state; E2Es don't wait it out. Needs a fake clock in E2E.
  - [ ] [P2] BEP 7/24/31/34: independent-client conformance tests *(tags: interop tests, priority: P2, id: i-g7flt5kw, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > Source binding, external-IP, retry and DNS-preference policies are only tested against our own fixtures.
  - [ ] [P3] BEP 34: Windows name-server discovery is untested *(tags: bep34 windows, priority: P3, id: i-5b2yebjc, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > Implemented but never run; acceptance was Linux only.
  - [ ] [P2] BEP 31: persist retry embargoes *(tags: bep31 persistence, priority: P2, id: i-7122cw4y, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > Embargoes (including the permanent `never`) live in memory and reset on process restart.
  - [ ] [P2] Listener teardown repeatability: keep watching *(tags: flake tests, priority: P2, id: i-nyap37qp, created: 2026-12-30T17:11:43Z, updated: 2026-12-30T17:11:43Z)*
    > The full-library 15 s cleanup failure stopped after the `task_listener` fix, but stability is backed only by repeated runs.
  - [ ] [P2] BEP 55: IPv6 holepunch scenarios and end-to-end interop *(tags: bep55 interop ipv6, priority: P2, id: i-94soaxrb, created: 2026-12-30T17:11:44Z, updated: 2026-12-30T17:11:44Z)*
    > No IPv6 holepunch scenarios, and no independent-client transfer through a holepunched connection (interop stops at the uTP SYN).
  - [x] [P1] No duplicate-connection resolution by peer ID *(tags: peers bug, progress: 100, id: i-ku8mpiba, created: 2026-12-30T17:11:44Z, updated: 2026-12-30T21:35:56Z)*
    > Fixed in 466d0598. The remote peer ID and the direction are stored on the live peer state. When a handshake completes and a live connection to the same peer ID exists in the opposite direction, the connection opened by the greater peer ID survives and the other gets a clean Disconnect (no retry). Same-direction duplicates are deliberately left alone, since the older one may be dead. Tests use a raw remote that accepts our dial and also dials us, for the remote ID greater and lower than ours; without the fix neither socket is closed. The full librqbit suite passed (534). Not covered: a handshake race between the two directions on both ends at once, which the symmetric rule should settle but is not tested.
  - [x] [P1] BEP 55: intermittent simultaneous-open loss *(tags: bep55 flake, progress: 100, id: i-cn0vzwbz, created: 2026-12-30T17:11:44Z, updated: 2027-01-01T11:35:05Z)*
    > Fixed in 9d6f3553. Root cause: the BEP 55 crossing resolution (`holepunch_resolve_duplicate`) let the greater-peer-ID incoming connection replace our dial only while that dial was still unconnected (`Admission::preempt_unconnected` refused a connected entry). When both dials finished their handshake before either side resolved the incoming, the lesser-ID side could not replace its connected dial and dropped the greater incoming, while the greater side dropped the lesser incoming by the ID rule (`remote_id <= our_id` -> Kept). Both dials were then closed by the peer: zero connections, transfer stalled. A uTP crossing has the same remote address on both connections, so the opposite-direction rule in `duplicate.rs` (which skips `peer.addr == addr`) never applied; only this path resolves it.
    > 
    > Fix: `preempt_unconnected` -> `preempt_dial`, which replaces the active dial whether or not it connected (an entry already retiring is left alone). The greater-ID-opened connection now survives every ordering. It is called only from the crossing resolution (guarded by `is_punching`), so established non-crossing connections are untouched.
    > 
    > Proven deterministically, not by repetition: a new admission test (`simultaneous_open_keeps_one_connection_in_every_ordering`) drives the real primitive through both ends for each ordering of "dial connected" vs "incoming resolved" and asserts one survivor. It failed before the fix (both-connected -> 0 survivors) and passes after. The existing admission test now asserts connected entries are replaced (cancelled, replacement waits for release).
    > 
    > Verification: lib unit suite 647 passed / 5 ignored; holepunch integration target 9/9; duplicate-connections integration 3/3; the simultaneous-open integration test passed 60 untraced runs (2 of 60 failed before the fix), crossings still exercised (2-6 preempted dials per run). fmt and clippy clean.
    > 
    > Context: under the MSE-first default the symptom had shifted from "rescued by a later TCP retry" (which still failed the `TCP dial made` assertion) to a hard 30 s transfer timeout; 0/60 with encryption Disabled vs 2/60 under the default pointed at the changed dial timing, but the gap itself predates MSE. Tracing (`RQBIT_HOLEPUNCH_TRACE=1`) masks the race, so the earlier traced reproduction campaigns could not catch it. Ruled out earlier: the shared-ephemeral-port bug (f7935308, i-r46bx78f) and the opposite-direction duplicate resolution (466d0598).
    > 
    > Not covered: the libtorrent interop suite was not re-run (its holepunch interop stops at the uTP SYN, so it does not exercise this resolution); the deterministic test models the peer-ID guard and links the two ends at the admission level rather than driving a full `TorrentStateLive`.
  - [ ] [P3] BEP 47: symlinks and `h` attribute not applied on Windows *(tags: bep47 windows, priority: P3, id: i-86fe04qv, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T17:12:05Z)*
    > Untested platform; both are logged no-ops.
  - [ ] [P3] BEP 47: `sha1` hint is unused *(tags: bep47, priority: P3, id: i-l32753ac, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T17:12:05Z)*
    > Exposed as `FileInfo::sha1_hint` for BEP 38 local reuse; never used for integrity.
  - [ ] [P2] BEP 47: create_torrent info hash depends on filesystem order *(tags: bep47 create, priority: P2, id: i-0yft11qv, created: 2026-12-30T17:12:05Z, updated: 2027-01-01T13:13:06Z)*
    > Creation keeps walkdir order, so a multi-file info hash depends on filesystem directory order. Sorting would change existing hashes.
  - [ ] [P2] BEP 47: independent-client interop for padded/symlinked torrents *(tags: bep47 interop, priority: P2, id: i-a2vocnyx, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T17:12:05Z)*
    > Tested against our own fixtures only; add a libtorrent-created padded torrent to the interop suite.
  - [x] [P1] Postgres persistence `get` query uses invalid placeholder syntax *(tags: persistence bug, progress: 100, id: i-5tprjj3w, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T21:35:56Z)*
    > Fixed in b49e7008: `get` now uses `$1`. With `?` Postgres answers `syntax error at end of input` (reproduced). `store` was split into `store_row` so the SQL is testable. New tests cover `get`, the upsert (it replaces only `torrent_bytes`), `stream_all`, `delete`, `next_id` and the bitfield load/flush/clear by id, v1 hash and v2 hash. They need a server in `RQBIT_TEST_POSTGRES_URL`, create and drop their own database, and do nothing when it is unset, so CI does not run them. Not covered: `update_metadata`, which still needs a live torrent handle.
  - [ ] [P3] BEP 52: hybrid creation has no tail pad after the last file *(tags: bep52 create, priority: P3, id: i-ln57n3ra, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T17:12:05Z)*
    > The reference creator and libtorrent add one. Valid either way; revisit if any client rejects rqbit hybrids.
  - [ ] [P2] BEP 52 hashes: untested per-peer request cap and upload rate limiting *(tags: bep52 tests, priority: P2, id: i-f2xidbpf, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T17:12:05Z)*
    > No integration test for the per-peer outstanding hash-request cap or for upload rate limiting of `hashes`.
  - [ ] [P2] BEP 52: use leaf hashes to blame the bad block of a failed piece *(tags: bep52, priority: P2, id: i-vpeh0gxw, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T17:12:05Z)*
    > Leaf-layer hashes are served but not used to find which block of a failed piece is bad (libtorrent does this to ban the sender).
  - [ ] [P3] BEP 52: hybrid without a file's piece layer rejects leaf requests needing a higher proof *(tags: bep52, priority: P3, id: i-npctq3hy, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T17:12:05Z)*
    > Even right after serving a chunk; a narrow deviation from the spec's MUST NOT.
  - [x] [P1] `http-api` + `upnp-serve-adapter` without `tracing-subscriber-utils` does not compile *(tags: build bug, progress: 100, id: i-8kwr17p2, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T21:35:56Z)*
    > Fixed in 0715975f: the `/stream_logs` handler and its route are now gated on `tracing-subscriber-utils`. Checked with clippy (warnings denied) for `http-api,upnp-serve-adapter` and for `http-api,tracing-subscriber-utils`. The route is simply absent (404) when the feature is off; the `GET /stream_logs` line in the API root listing still mentions it.
  - [ ] [P2] BEP 52 v2-only: magnet `so` indices differ from library file indices *(tags: bep52, priority: P2, id: i-wl530cwb, created: 2026-12-30T17:12:05Z, updated: 2027-01-01T13:13:06Z)*
    > Magnet `so` counts only data files, but the library's `only_files` and file lists (`file_infos`) for v2-only torrents include the virtual gap pads. Consider hiding virtual pads from the library's user-facing indices. libtorrent's file indexes also include pads; interop selection resolves files by path.
  - [x] [P3] BEP 52: live peer transiently reports `protocol_v2=false` *(tags: bep52, priority: P3, progress: 100, id: i-sgec6ot3, created: 2026-12-30T17:12:05Z, updated: 2026-12-31T10:10:39Z)*
    > Fixed in 90ef08e1: LivePeerState::{supports_v2, protocol_v2} are None until on_handshake sets them, so a snapshot never claims "not v2" for a connection that settles on v2.
    > 
    > It was the cause of the interop "peers not all v2 ... regressed: true" failures (both shapes: `last: {}` and `(Some(false), Some(true))`): rqbit redials a finished torrent's peer when the tracker announces it again, the redial is live with default flags for a moment, and the test's 1 ms peer watcher saw v2 -> not v2 -> v2. Proven by widening the window by 30 ms (the same scenario then failed every time with that peer view, and passes with the fix). Regression tests: peer::v2_flags_tests.
  - [x] [P1] Flake: `protocol_phase4_dht::metainfo_nodes_bootstraps_empty_dht_and_transfers_without_other_discovery` *(tags: flake tests, progress: 100, id: i-r46bx78f, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T21:50:56Z)*
    > Fixed in f7935308. Root cause: the DHT socket is bound with SO_REUSEADDR by librqbit-dualstack-sockets, and with that option bind(0) can return a port another such socket already holds (11 of 900 binds on IPv4 loopback; the kernel then delivers each datagram to only one of the two sockets). In this test file all nodes share 127.0.0.1, so another test's node could reach this downloader and be admitted to its table (`routing_table_size == 0 (1 vs 0)`, the failure in the original report), or keep a node's port occupied (`DHT socket ... was not released`, a second symptom of the same cause, seen once in 12 CPU-starved runs). The port is now chosen with a plain UDP socket, which is never given a port in use (`librqbit_core::udp_port::exclusive_udp_addr`, used by the DHT node and the UDP tracker client). The precondition is unchanged. Evidence: a unit test binds 600 SO_REUSEADDR sockets through the helper and finds no shared port (12 and 8 shared without it); the test file passed 36 of 36 concurrent runs pinned to two cores, against 1 failure in 12 before. The original `1 vs 0` failure was not itself reproduced; the second symptom was, and the mechanism is demonstrated.
  - [ ] [P1] Flake: `tracker_comms_udp::phase3_tests::local_default_dualstack_client_accepts_ipv4_response` *(tags: flake tests, id: i-ftkpwfeh, created: 2026-12-30T17:12:05Z, updated: 2026-12-30T22:33:35Z)*
    > Not reproduced in 20 concurrent runs of the tracker_comms lib suite (--test-threads=64), before the fixes below. Probable cause, not confirmed: this test's client binds [::]:0 with SO_REUSEADDR, so it could share its port with another socket in the process (13 of 900 dual-stack binds do) and lose its reply to it. 98017a6d removes that cause for every UDP socket by patching a vendored librqbit-dualstack-sockets (no SO_REUSEADDR on port 0). Leave open until it has gone a while without recurring; if it fails again, capture the failure message first, since the cause is then not this.
    > 
    > Separate finding, 2026-12-30: the probe-then-bind helper (f7935308) was itself racy. Tracing the interop suite under strace showed fork copying the probe fd into a child that had not exec'd yet, so the closed probe's port stayed bound for milliseconds and the rebind failed with EADDRINUSE. The helper was removed in b006c192. If this test fails with "error binding: Address already in use", that is a different cause from the shared-port one.
    > 
    > Follow-up: the vendored copy in vendor/librqbit-dualstack-sockets should be dropped once upstream (ikatson/librqbit-dualstack-sockets) makes the same change; an upstream issue or PR has not been opened.
  - [x] [P3] MSE/PE (protocol encryption) is not implemented *(tags: feature mse, priority: P3, progress: 100, id: i-mcol5sl3, created: 2026-12-30T17:12:05Z, updated: 2027-01-01T01:21:27Z)*
    > No Message Stream Encryption for v1 or v2; libtorrent falls back to plaintext with it. Work: DH key exchange, RC4 stream on TCP and uTP, required/preferred/off policy, matching incoming SKEY hashes against every 20-byte protocol id of a hybrid. Not a BEP; mainly useful against ISP throttling.
  - [x] [P2] Restore silently drops a torrent whose .torrent is empty and which has no peer source *(tags: persistence bug, priority: P2, progress: 100, id: i-3055mva3, created: 2026-12-31T10:10:39Z, updated: 2026-12-31T11:46:28Z)*
    > Fixed in 6fd373ea. Any persisted torrent that cannot be added back is now listed (same id and info hash) in the error state with the reason: the file problem (empty, unreadable) plus why the magnet fallback failed, or the decode error for a corrupt file. It has no metadata and nothing is persisted for it, so the stored entry stays: a repaired file restores the torrent at the next start, and deleting it removes the entry and its files. Starting it says why it cannot; delete skips files it cannot know. One unreadable entry no longer aborts the whole restore.
    > 
    > Tests: tests/restore_failures.rs (all four failed before the change; putting back either expect("TODO") fails the start/delete one).
    > 
    > The web UI and the desktop app, which were never checked with such an entry, have since been removed.
  - [x] [P2] Duplicate-connection rule trusts the unauthenticated peer ID: a stranger can evict a peer *(tags: security peers, priority: P2, progress: 100, id: i-5fa9xp83, created: 2026-12-31T10:43:19Z, updated: 2026-12-31T10:48:39Z)*
    > Found by reading `live/duplicate.rs` (466d0598). Confirmed with a test before the fix: a raw peer on 127.0.0.2 claiming the (greater) ID of a peer we had dialled made us drop the real peer's connection.
    > 
    > `resolve_duplicate_connection` matched rivals by `remote_peer_id` and direction only, so a stranger could evict a peer: the dropped connection ends in `NotNeeded` with no requeue, and the real peer was lost until it dialled us or was announced again.
    > 
    > Fixed: rivals must also come from the same host (`same_host`, compared canonically so an IPv4-mapped IPv6 address counts as the IPv4 one). A dual-stack peer that connects over v4 and v6 at once now keeps both connections, as peers with different IDs do. Test: `a_stranger_claiming_a_peers_id_does_not_evict_it` in tests/protocol_duplicate_connections.rs (its "not closed" checks use the file's 2 s `closed_by_peer` window: an absence cannot be awaited). Unit tests for `same_host` in duplicate.rs.
  - [x] [P2] Restore waits for every torrent: an unresolved magnet fallback can block Session::new *(tags: persistence bug, priority: P2, progress: 100, id: i-tl45fyg3, created: 2026-12-31T11:10:23Z, updated: 2026-12-31T11:37:01Z)*
    > Fixed. Persisted torrents without a usable saved file (restored from a magnet) now restore in the background: tracked by the session, dropped when it stops, and `Session::wait_for_restore()` waits for them. Restores from a saved file stay inline. A fallback that finds its metadata is added under its stored id (the stores hand out ids above the stored ones: JSON max+1, Postgres a never-repeating sequence, so nothing added meanwhile can take it); one that fails is listed in the error state (6fd373ea).
    > 
    > Tests (tests/restore_failures.rs): `startup_does_not_wait_for_a_magnet_that_cannot_resolve` (was: still starting after 10 s; fails again if the restore is put back inline) and `a_magnet_that_resolves_after_the_start_is_added_under_its_stored_id`.
    > 
    > Known behaviour, not changed: while the metadata is being looked for, the torrent is not in the list (it is not registered until it has metadata, the same as a magnet added by hand); and stopping the session during that drops the fallback, leaving the stored entry for the next start. Adding the same magnet by hand meanwhile is serialized behind the fallback by the per-hash add lock (read from the code, not tested).
  - [x] [P1] Trackers given at add time are lost on restart when the torrent is restored from its saved file *(tags: persistence bug, progress: 100, id: i-9tpplbgj, created: 2026-12-31T11:19:18Z, updated: 2026-12-31T11:26:13Z)*
    > Fixed. `into_add_torrent` now passes the stored trackers as the add options' trackers on the saved-file path too, and `tracker_tiers_of` skips custom trackers the file already lists (and adds no empty tier), so a restart does not add a duplicate tier or announce twice. Tests: `trackers_added_with_a_torrent_survive_a_restart` (failed before with `[]`) and three unit tests in session/add.rs.
    > 
    > Not tested directly: a magnet added with `tr=` that has since resolved. By code its trackers are the live torrent's, so they are stored and restored by the same path, but no test resolves a magnet. The Postgres store was not run; it builds the same entry from the live torrent, so it should behave the same.
  - [x] [P1] BEP 19: SSRF mitigation for web seed, tracker and .torrent URL requests *(tags: bep19 security, progress: 100, id: i-o59sfqyg, created: 2026-12-31T12:30:25Z, updated: 2026-12-31T19:42:15Z)*
    > Done. One address policy (`url_policy.rs`) now covers web seeds, HTTP(S) trackers, UDP trackers and `.torrent` URL fetches.
    > 
    > An earlier version of this item claimed that libtorrent blocks private and loopback web seeds. That was wrong. libtorrent's `ssrf_mitigation` only does this: a web seed on the local network may not have a query string (also after a redirect); a web seed on a global address may not redirect to a local-network address; an HTTP(S) tracker on loopback needs a path starting with `/announce` (also after a redirect). It does not block private or loopback web seeds.
    > 
    > What rqbit does:
    > - Web seeds: loopback, link-local (cloud metadata), unspecified, multicast and other reserved ranges are always refused. Private networks are allowed, with the query-string and global-to-local-redirect rules. `SessionOptions::allow_local_web_seeds` (CLI `--allow-local-web-seeds`) turns the address rules off for web seeds; scheme, redirect limit (5), loops and https-to-http stay on.
    > - Host names are judged by a lookup before each request and each redirect, and the connection is pinned to the judged class (a strict client for public hops, a normal one for local hops), so a name that moves into a private network between lookup and connect fails closed. Redirects are followed by `PolicyHttp::send` itself.
    > - Trackers and `.torrent` URLs: loopback and private networks stay allowed (local trackers are normal), blocked classes never are, a public address may not redirect to loopback or the local network. A loopback tracker needs a path with an `announce` or `scrape` segment: a deliberate relaxation of libtorrent's strict `/announce` prefix, because scrape URLs and keys in the path (`/<key>/announce`) are normal. No opt-out.
    > - `.torrent` URL downloads are capped at 64 MiB.
    > 
    > Remaining limit: a proxy that resolves names itself (`socks5h`, an HTTP proxy from the environment) cannot be pinned; IP literals and the rules that need no lookup still apply. rqbit's own configured proxy only accepts `socks5://`.
  - [x] [P2] BEP 19: end-to-end tests for v2-only and hybrid torrents, and for redirects and timeouts *(tags: bep19 tests, priority: P2, progress: 100, id: i-za8zrwyo, created: 2026-12-31T12:30:25Z, updated: 2026-12-31T19:42:15Z)*
    > Done. Covered by: `protocol_web_seeds_v2` (v2-only and hybrid, single file and folder, padding gaps never requested, empty files, percent-encoded and non-UTF-8 names, private torrents, web seed as option and as `url-list`), `protocol_web_seeds_lifecycle` (pause with a request in flight, finished and nothing-selected torrents, selecting files, 404/403/5xx, two seeds, streaming), `protocol_web_seeds_options` (timeouts, backoff, strikes, a trickling server, a body that stops mid-way), `protocol_web_seeds_memory` (a 1 GiB piece under an address-space limit), `protocol_web_seeds_mixed` (web seeds and peers in one download, stealing, ban, pause), redirect and rebinding tests against real servers in `web_seed_http`, and libtorrent interop scenarios.
  - [x] [P3] BEP 19: magnet ws= parameter, web seeds in the API, one request for several pieces *(tags: bep19 feature, priority: P3, progress: 100, id: i-k2haj6za, created: 2026-12-31T12:30:25Z, updated: 2026-12-31T22:57:03Z)*
    > Done. `ws=` of a magnet are web seeds (`protocol_web_seeds_magnet.rs`). Web seeds are in the API: `GET`, `POST`, `DELETE /torrents/{id}/web_seeds`, stats under `live.web_seeds`, creating with `--web-seed`. Consecutive pieces of one file are got with one range request (`WebSeedOptions::max_batch_bytes`, default 4 MiB; 64 requests and 144 ms became 4 requests and 40 ms on loopback). See PROTOCOL-TESTING.md, BEP 19.
  - [ ] [P3] BEP 19: a batch whose first piece was taken over before the request still asks for that piece *(tags: bep19 perf, priority: P3, id: i-ow1rt1pm, created: 2026-12-31T22:57:03Z, updated: 2026-12-31T22:57:03Z)*
    > If a peer takes the first piece of a batch before the web seed sends its request, the planned range still starts at that piece: it is read and dropped to get to the next ones. Correct, one piece of waste, in a narrow window. Fix: start the range after the pieces that are no longer ours when nothing was requested yet (`get_batch_from_web_seed`, `skip_rest_of_piece`).
  - [x] [P2] BEP 19: the add/remove web seed API returns full URLs, tokens included *(tags: bep19 security api, priority: P2, progress: 100, id: i-nqyubm6e, created: 2026-12-31T22:57:03Z, updated: 2027-01-01T12:12:42Z)*
    > Fixed in 9cc1594c. Decision: redact + remove by id (the secure option, consistent with the url_redact rule already used by stats, errors and logs).
    > 
    > The GET/POST/DELETE /torrents/{id}/web_seeds endpoints answered full URLs, tokens in signed-URL queries included. Now the list answers each web seed's stable id and its redacted URL (a query string becomes ?[redacted], the fragment is gone); POST also returns the id; DELETE takes {"id": <number>} instead of {"url": ...}, so a client that only ever saw the redacted URL can still remove it. The full URL is never answered.
    > 
    > The engine keeps working with full URLs: web_seeds(), add_web_seed(url) and remove_web_seed(url) are unchanged (the session store and the workers need the full URL). New id-based variants serve the API: web_seeds_with_ids(), add_web_seed_with_id(), remove_web_seed_by_id(); the container gained remove_by_id and ids_and_urls, and add returns the id. Redaction happens at the API boundary via url_redact::redact_url.
    > 
    > Breaking change to the HTTP contract: the response web_seeds is now [{id, url}] not [url], and DELETE keys on id. The README and the API root listing are updated to match.
    > 
    > Verification: the rewritten contract test (src/tests/http_api_web_seeds.rs, http-api feature) passes, including a new regression test that a signed URL's token never appears in the add answer or the list, two web seeds differing only in query are told apart by id, and removing one by id leaves the other's id unchanged. Lib suite with http-api: 662 passed / 5 ignored; web-seed runtime integration 6/6; fmt and clippy clean.
  - [ ] [P3] Tests with fixed deadlines fail when the CPUs are shared with busy loops *(tags: flake tests, priority: P3, id: i-9e75s0ya, created: 2026-12-31T22:57:03Z, updated: 2026-12-31T23:08:10Z)*
    > `tests::e2e::test_e2e_download_tcp` (32 peers, no web seeds) times out after 182 s with two CPUs shared by four busy loops, on a tree without batching; it passes alone and in every normal full run. `protocol_phase5_nat` has fixed sleeps (TARGET_HEAD_START 12 s, CONTROL_OBSERVATION 22 s) and failed 4 tests once, while the disk was filling (never reproduced, cause unproven). Hybrid LSD downloads time out once in a while at a load of about 40 (not explained); `libtorrent_discovers_rqbit_via_udp_tracker` oracle shutdown timed out once (hardened, never reproduced in about 60 runs). Look at each only if it comes back; do not lengthen timeouts.
    > 
    > Explained and fixed: `dns_preferences_order_...` failing with "Address already in use" (the DNS test server bound UDP to a system-chosen port and then TCP to the same number; it now retries with another port; 1 failure in 30 runs before, 0 in 60 after).
  - [ ] [P3] File names from torrents: Windows is untested, and two gaps *(tags: windows security, priority: P3, id: i-m0q1h2f0, created: 2026-12-31T22:57:03Z, updated: 2026-12-31T22:57:03Z)*
    > The Windows rewrite rules (`librqbit_core::path_safety`) are tested through a platform flag, never on Windows. Not handled: component length and MAX_PATH. A v2 symlink target is not remapped after `make_unique` renamed a path (predates the web seed work). A UTF-8 BOM in a name is kept.
  - [ ] [P3] Address policy: proxies that resolve names, tracker peer hosts *(tags: bep19 security, priority: P3, id: i-g137laf8, created: 2026-12-31T22:57:03Z, updated: 2027-01-01T13:13:06Z)*
    > A proxy that resolves names itself (`socks5h`, an HTTP proxy from the environment) cannot be pinned to the address that was judged; rqbit's own proxy option accepts `socks5://` only. Host names in a tracker's response are not filtered (at most 50 are used). Failed-restore torrents answer `NotResolved` to add/remove; a failed persist of the web seed list only warns.
    > 
    > (Web seeds of a running torrent are managed through the library; there is no CLI or HTTP surface.)
  - [ ] [P2] MSE: a hybrid torrent dialed over MSE stays a v1 connection to libtorrent *(tags: mse bep52 interop, priority: P2, id: i-ttd9hcfw, created: 2027-01-01T01:21:27Z, updated: 2027-01-01T01:21:27Z)*
    > libtorrent 2.1.2 answers a plain hybrid dial (v1 hash + v2 bit) with the truncated v2 hash (upgrade) but answers the same dial inside MSE with the v1 hash: no hash requests, no piece layers, v2_verified false. Pinned by `hybrid_over_mse_is_not_upgraded_by_libtorrent`. Options: dial hybrids over MSE with the v2 id (libtorrent accepts it as SKEY and handshake id), at the cost that a client that knows only the v1 id of a hybrid refuses the MSE attempt (then plain fallback, two connects). Decide with measurements against other clients.
  - [ ] [P3] MSE: no memory of peers that do not speak it; DH cost and RC4 read path unmeasured *(tags: mse perf, priority: P3, id: i-s60akqsx, created: 2027-01-01T01:21:27Z, updated: 2027-01-01T01:21:27Z)*
    > - A peer that does not speak MSE costs two connections on every dial, and a peer that ignores the key exchange costs the MSE timeout (5 s) first. libtorrent keeps no memory either; a per-peer "no MSE" memory is possible.
    > - The handshake is a 768-bit modular exponentiation (about 1 ms, not constant time) on the async task: measure under load, spawn_blocking only if needed.
    > - The listener's lookup iterates every torrent's protocol ids per MSE handshake.
    > - MseReader loses vectored reads on the RC4/prefix path: measure before changing.
    > - uTP/SOCKS refused-attempt cases of the libtorrent table are not run (no deterministic end-of-attempt signal on uTP).
- [x] [P2] Pay down the clippy clarity baseline *(tags: lint refactor, priority: P2, progress: 100, id: i-rpxzn1dd, created: 2026-12-30T17:19:55Z, updated: 2026-12-30T19:45:02Z)*
  > Done. All 27 `#[expect(clippy::too_many_lines)]` and 11 `#![expect(clippy::excessive_nesting)]` baselines are removed; `rg 'expect\(clippy::(too_many_lines|excessive_nesting)\)' crates` finds nothing. The five largest files were split into modules: `torrent_state/live/mod.rs` (3816 to 599 lines), `session.rs` (2867 to 302), `create_torrent_file.rs` (1987 to 162), `tracker_comms/src/client.rs` (1884 to 164) and `peer_connection.rs` (1821 to 240).
  > 
  > Still over 1,500 lines and not split: `tracker_comms/src/tracker_comms_udp.rs`, `dht/src/dht.rs`, `tracker_comms/src/dns.rs`, `librqbit_core/src/torrent_metainfo.rs`, plus test files.
- [x] [P1] Flake: `protocol_phase1_pex::pex_only_discovery_reaches_a_seed_and_verifies_content` *(tags: flake tests, progress: 100, id: i-nxq9j1nf, created: 2026-12-30T19:45:02Z, updated: 2026-12-30T21:09:59Z)*
  > Root cause: a stale assertion in the test, not a product bug. When PEX tells the seed about the downloader, the seed can dial first. The downloader then keys that peer by the seed's ephemeral source port, so `peers.contains_key(seed_address)` failed even though the content arrived from the PEX-discovered seed (54 pieces, 884736 bytes in the captured failure). Fixed in 20b2aab8 by dropping the racy lookup; the `from_seed > 0` check covers PEX discovery. Passed 5 of 5 afterwards. Not caused by the refactor.
- [x] [P1] Flake: `client::peer_host_tests::hostname_dict_peers_are_capped_per_response` *(tags: flake tests, progress: 100, id: i-xjz78dig, created: 2026-12-30T19:45:02Z, updated: 2026-12-30T21:09:59Z)*
  > Root cause: a real bug in the DNS client. `UdpSocket::bind_udp` (librqbit-dualstack-sockets 0.7.0, socket.rs:140) sets SO_REUSEADDR on every UDP socket on Unix, so Linux can give two ephemeral binds the same port (18 duplicate ports in 900 binds, 0 without the option). A reply then reaches only one of the two sockets, the other lookup waits out QUERY_TIMEOUT (1 s) and repeats the query without EDNS. That second query is the duplicate in the fixture log. Seen in logs: host1 queried with EDNS at 21 ms and again without EDNS at 1.02 s, while the other 49 names were answered within 29 ms. Fixed in 28e928f0 by binding the per-query socket with socket2 and no reuse, plus a regression test that fails when reuse is turned back on. 24 of 24 concurrent suite runs passed afterwards. The same load made `udp_truncation_retries_over_tcp_for_a_and_aaaa` fail once before the fix, with the same likely cause. Upstream: ephemeral UDP binds in librqbit-dualstack-sockets should not set SO_REUSEADDR.
- [ ] [P2] Tech debt and test infrastructure *(tags: tech-debt, priority: P2, id: i-7ba09p6q, created: 2026-12-30T22:02:56Z, updated: 2026-12-30T22:02:56Z)*
  > Follow-ups left by the lint-gate, refactor and flaky-test work (2026-12-30).
  - [ ] [P1] Run the protocol-interop-tests suite and review the live/ and peer_connection refactor *(tags: tests interop refactor, id: i-oxfams6c, created: 2026-12-30T22:03:10Z, updated: 2026-12-31T10:43:19Z)*
    > 2026-12-31: the full suite incl. protocol-interop-tests is green (1405 passed, 0 failed, 6 ignored); the interop part of this item is done. `live/duplicate.rs` reviewed: the rule and the handshake race are sound (see the peer-ID finding under i-88tw28uj). Still unreviewed by a human: the rest of `live/` (about 11k lines incl. tests; start with peer_admission.rs, death.rs, peer_tasks.rs, handler.rs) and the peer_connection refactor diff.
    > 
    > Original: the `live/` and `peer_connection` refactor diffs were produced by a subagent and have not been reviewed by a human.
  - [ ] [P2] Upstream the port-0 SO_REUSEADDR fix, then drop the vendored dualstack-sockets *(tags: upstream tech-debt sockets, priority: P2, id: i-je9xr9mr, created: 2026-12-30T22:03:10Z, updated: 2026-12-30T22:33:35Z)*
    > `vendor/librqbit-dualstack-sockets` is 0.7.0 plus one change (no SO_REUSEADDR on a UDP socket bound to port 0), wired in through `[patch.crates-io]` in the root `Cargo.toml` (commit 98017a6d). Open an issue or PR at ikatson/librqbit-dualstack-sockets (public, so ask first). Evidence to include: 11 of 900 `bind(0)` calls with SO_REUSEADDR returned a port already in use on IPv4 loopback; datagrams then reach only one of the two sockets. When a release has it: delete `vendor/`, the `[patch]` and the `exclude` entry, and bump the dependency. Note that librqbit-dht and librqbit-tracker-comms depend on the fix through the patch only; consumers of the published crates get the unpatched dualstack-sockets until upstream releases it. The probe helper `exclusive_udp_addr` that was meant to cover that was removed in b006c192 because it was racy (fork inheritance), so there is no stopgap for them.
  - [ ] [P2] Test the duplicate-connection race with both ends resolving at once *(tags: tests peers, priority: P2, id: i-ysb32s7m, created: 2026-12-30T22:03:10Z, updated: 2026-12-30T22:03:10Z)*
    > 466d0598 resolves an opposite-direction duplicate by peer ID. The tests use a raw remote that dials and accepts; they do not cover two real sessions whose handshakes complete at the same moment on both sides. The rule is symmetric, so it should converge, but this is untested. Also untested: same-direction duplicates (deliberately left alone).
  - [ ] [P2] Run the Postgres persistence tests in CI *(tags: tests persistence ci, priority: P2, id: i-mojezi5i, created: 2026-12-30T22:03:10Z, updated: 2026-12-30T22:03:10Z)*
    > The 6 tests in `session_persistence/postgres.rs` do nothing unless `RQBIT_TEST_POSTGRES_URL` is set, so nothing runs them automatically and the `$1` placeholder bug (fixed in b49e7008) went unnoticed. Add a CI job or devenv service with a Postgres server. `update_metadata` has no test yet because it needs a live torrent handle. The clippy hooks also do not enable the `postgres` feature, so that code is not linted on commit.
  - [ ] [P3] Split the files still over 1,500 lines *(tags: refactor, priority: P3, id: i-dbdz1b44, created: 2026-12-30T22:03:10Z, updated: 2026-12-30T22:03:20Z)*
    > `tracker_comms_udp.rs` (1775 lines), `dns.rs` (1641), `dht.rs` (1648) and `torrent_metainfo.rs` (1606) were left out of the five-file split. Inline tests are about 55% of `tracker_comms_udp.rs` (from line 807), 60% of `dns.rs` (from 655) and 43% of `torrent_metainfo.rs` (from 912), so moving tests out is the cheap first step for those three. `dht.rs` has no inline tests; it needs a real split of the worker, bootstrap and routing code.
  - [-] [P3] API root listing mentions /stream_logs when the feature is off *(reason: The HTTP API was removed in the engine-only refactor; the root listing no longer exists., tags: http-api nit, priority: P3, id: i-m6l3cwxe, created: 2026-12-30T22:03:11Z, updated: 2027-01-01T13:13:06Z)*
    > `crates/librqbit/src/http_api/handlers/mod.rs` (the root listing text, near line 48) still lists `GET /stream_logs` when `tracing-subscriber-utils` is off, although the route is gated out (0715975f) and returns 404.
  - [ ] [P2] Interop suite at 12 concurrent runs: superseed and uTP rendezvous failures still untraced *(tags: flake tests, priority: P2, id: i-qm3dujns, created: 2026-12-30T22:33:47Z, updated: 2026-12-31T10:36:25Z)*
    > With 12 full protocol_interop runs at once (each takes 55-65 s instead of ~15 s) some runs fail. Status 2026-12-31, by group:
    > 
    > - Restart / final-have group: fixed. final-have in dc29c029; the restart failure had a root cause: Session::stop() cancelled the task writing the .torrent between truncate and write, leaving a 0-byte file (4b51f2de, must-finish tracker).
    > - "peers not all v2 ... regressed: true" (udp_v2_rqbit_downloads..., http_hybrid_rqbit_downloads..., udp_hybrid_rqbit_downloads...): fixed in 90ef08e1, see i-sgec6ot3.
    > - `bep52::trackers::http_hybrid_libtorrent_downloads_from_rqbit` "libtorrent did not end with `stopped` ... [Started, Completed]": fixed in 1108c741. Not an rqbit bug. The oracle called force_recheck right after completion; libtorrent drops the stop that the recheck issues when the `completed` announce is still in flight, and then sends no announce at all (no restart `started`, no final `stopped`). Whether the completed answer had come back was a race; the serial test tracker widens it. Evidence: traces of a failing run (tracker saw v1 Completed 1 ms before the v2 Stopped, no v1 Stopped, no later libtorrent announce); delaying the tracker's completed answer by 300 ms made the test fail every time with the same signature; with the gate (recheck waits until no endpoint has `updating`) all 12 tracker scenarios pass even with that delay. Tracing is env-gated: RQBIT_ORACLE_TRACKER_TRACE, RQBIT_TRACKER_TRACE (35d3b0c9).
    > - New, seen once in the traced stress (run of 12): `libtorrent_relays_rendezvous_and_rqbit_target_dials_over_utp` failed with "relay kept refusing the rendezvous for 127.0.0.1:<port>". Not reproduced in the 36 runs after, not investigated.
    > - Still untraced: superseed `uploaded == grants` (prints both sets when it fails), uTP rendezvous "oracle never connected".
  - [ ] [P3] Tests fail after a suspend: wall-clock deadlines and CPU-cycle clocks *(tags: tests flake, priority: P3, id: i-nqfe7b9w, created: 2026-12-31T10:10:39Z, updated: 2026-12-31T10:10:39Z)*
    > A full suite run that spans a laptop suspend fails in whatever test is running (seen 2026-12-31: protocol_phase2_fast, a rate-limited upload that never arrived). The rate limiter part is fixed (d79784fd: MonotonicClock instead of governor's CPU-cycle quanta clock). Tests with real-time deadlines (5 s frame timeouts, 45 s DEADLINE) can still be hit by a suspend through other clocks, so a failure whose run duration is hours is not a test failure: check `journalctl -g suspend` first.

<!-- SECTION: HISTORY -->

| Timestamp | Item ID | Action | Details |
|-----------|---------|--------|---------|
| 2027-01-01T13:13:06.728Z | i-0yft11qv | item_edited | title |
| 2027-01-01T13:13:06.650Z | i-fpoltnvb | item_edited | body |
| 2027-01-01T13:13:06.572Z | i-g137laf8 | item_edited | title, body |
| 2027-01-01T13:13:06.492Z | i-wl530cwb | item_edited | title, tags, body |
| 2027-01-01T13:13:06.414Z | i-czki5x9m | item_edited | title, body |
| 2027-01-01T13:13:06.332Z | i-m6l3cwxe | item_edited | reason |
| 2027-01-01T13:13:06.332Z | i-m6l3cwxe | status_changed | open → cancelled |
| 2027-01-01T12:12:42.302Z | i-nqyubm6e | item_edited | body |
| 2027-01-01T12:12:42.302Z | i-nqyubm6e | status_changed | open → done |
| 2027-01-01T11:41:42.241Z | i-32v5m20v | item_edited | body |
| 2027-01-01T11:41:42.241Z | i-32v5m20v | status_changed | open → done |
| 2027-01-01T11:35:05.712Z | i-cn0vzwbz | item_edited | body |
| 2027-01-01T11:35:05.712Z | i-cn0vzwbz | status_changed | open → done |
| 2027-01-01T01:21:27.770Z | i-s60akqsx | item_created | MSE: no memory of peers that do not speak it; DH cost and RC4 read path unmeasured |
| 2027-01-01T01:21:27.703Z | i-ttd9hcfw | item_created | MSE: a hybrid torrent dialed over MSE stays a v1 connection to libtorrent |
| 2027-01-01T01:21:27.672Z | i-mcol5sl3 | status_changed | open → done |
| 2026-12-31T23:08:10.838Z | i-9e75s0ya | item_edited | body |
| 2026-12-31T22:57:03.513Z | i-g137laf8 | item_created | Address policy: proxies that resolve names, tracker peer hosts, no CLI for runtime web seeds |
| 2026-12-31T22:57:03.447Z | i-m0q1h2f0 | item_created | File names from torrents: Windows is untested, and two gaps |
| 2026-12-31T22:57:03.380Z | i-9e75s0ya | item_created | Tests with fixed deadlines fail when the CPUs are shared with busy loops |
| 2026-12-31T22:57:03.314Z | i-nqyubm6e | item_created | BEP 19: the add/remove web seed API returns full URLs, tokens included |
| 2026-12-31T22:57:03.247Z | i-ow1rt1pm | item_created | BEP 19: a batch whose first piece was taken over before the request still asks for that piece |
| 2026-12-31T22:57:03.218Z | i-k2haj6za | item_edited | body |
| 2026-12-31T22:57:03.218Z | i-k2haj6za | status_changed | open → done |
| 2026-12-31T19:42:15.432Z | i-za8zrwyo | item_edited | body |
| 2026-12-31T19:42:15.432Z | i-za8zrwyo | status_changed | open → done |
| 2026-12-31T19:42:15.414Z | i-o59sfqyg | item_edited | title, body |
| 2026-12-31T19:42:15.414Z | i-o59sfqyg | status_changed | open → done |
| 2026-12-31T12:30:25.500Z | i-k2haj6za | item_created | BEP 19: magnet ws= parameter, web seeds in the API, one request for several pieces |
| 2026-12-31T12:30:25.434Z | i-za8zrwyo | item_created | BEP 19: end-to-end tests for v2-only and hybrid torrents, and for redirects and timeouts |
| 2026-12-31T12:30:25.409Z | i-o59sfqyg | item_created | BEP 19: decide SSRF mitigation for web seed URLs |
| 2026-12-31T11:46:28.953Z | i-3055mva3 | item_edited | body |
| 2026-12-31T11:46:28.913Z | i-eqtt1lgd | item_edited | reason |
| 2026-12-31T11:46:28.913Z | i-eqtt1lgd | status_changed | open → cancelled |
| 2026-12-31T11:37:01.772Z | i-tl45fyg3 | item_edited | body |
| 2026-12-31T11:37:01.772Z | i-tl45fyg3 | status_changed | open → done |
| 2026-12-31T11:26:13.596Z | i-9tpplbgj | item_edited | body |
| 2026-12-31T11:26:13.596Z | i-9tpplbgj | status_changed | open → done |
| 2026-12-31T11:19:18.168Z | i-9tpplbgj | item_created | Trackers given at add time are lost on restart when the torrent is restored from its saved file |
| 2026-12-31T11:19:18.130Z | i-tl45fyg3 | item_edited | body |
| 2026-12-31T11:10:23.389Z | i-tl45fyg3 | item_created | Restore waits for every torrent: an unresolved magnet fallback can block Session::new |
| 2026-12-31T11:10:23.355Z | i-3055mva3 | item_edited | body |
| 2026-12-31T11:10:23.355Z | i-3055mva3 | status_changed | open → done |
| 2026-12-31T10:48:39.645Z | i-5fa9xp83 | item_edited | body |
| 2026-12-31T10:48:39.645Z | i-5fa9xp83 | status_changed | open → done |
| 2026-12-31T10:43:19.219Z | i-r05ssi49 | item_edited | body |
| 2026-12-31T10:43:19.219Z | i-r05ssi49 | status_changed | open → done |
| 2026-12-31T10:43:19.152Z | i-oxfams6c | item_edited | body |
| 2026-12-31T10:43:19.125Z | i-5fa9xp83 | item_created | Duplicate-connection rule trusts the unauthenticated peer ID: a stranger can evict a peer |
| 2026-12-31T10:36:25.539Z | i-qm3dujns | item_edited | title |
| 2026-12-31T10:28:45.506Z | i-qm3dujns | item_edited | body |
| 2026-12-31T10:10:39.545Z | i-nqfe7b9w | item_created | Tests fail after a suspend: wall-clock deadlines and CPU-cycle clocks |
| 2026-12-31T10:10:39.481Z | i-3055mva3 | item_created | Restore silently drops a torrent whose .torrent is empty and which has no peer source |
| 2026-12-31T10:10:39.413Z | i-32v5m20v | item_edited | body |
| 2026-12-31T10:10:39.345Z | i-qm3dujns | item_edited | body |
| 2026-12-31T10:10:39.323Z | i-sgec6ot3 | item_edited | body |
| 2026-12-31T10:10:39.323Z | i-sgec6ot3 | status_changed | open → done |
| 2026-12-30T22:33:47.016Z | i-qm3dujns | item_created | Interop suite fails at 12 concurrent runs; causes not found |
| 2026-12-30T22:33:35.877Z | i-je9xr9mr | item_edited | body |
| 2026-12-30T22:33:35.844Z | i-ftkpwfeh | item_edited | body |
| 2026-12-30T22:03:20.441Z | i-dbdz1b44 | item_edited | body |
| 2026-12-30T22:03:11.006Z | i-m6l3cwxe | item_created | API root listing mentions /stream_logs when the feature is off |
| 2026-12-30T22:03:10.941Z | i-dbdz1b44 | item_created | Split the files still over 1,500 lines |
| 2026-12-30T22:03:10.875Z | i-mojezi5i | item_created | Run the Postgres persistence tests in CI |
| 2026-12-30T22:03:10.808Z | i-ysb32s7m | item_created | Test the duplicate-connection race with both ends resolving at once |
| 2026-12-30T22:03:10.742Z | i-je9xr9mr | item_created | Upstream the port-0 SO_REUSEADDR fix, then drop the vendored dualstack-sockets |
| 2026-12-30T22:03:10.716Z | i-oxfams6c | item_created | Run the protocol-interop-tests suite and review the live/ and peer_connection refactor |
| 2026-12-30T22:02:56.708Z | i-7ba09p6q | item_created | Tech debt and test infrastructure |
| 2026-12-30T22:00:45.173Z | i-ftkpwfeh | item_edited | body |
| 2026-12-30T21:52:40.576Z | i-cn0vzwbz | item_edited | body |
| 2026-12-30T21:50:56.406Z | i-ftkpwfeh | item_edited | body |
| 2026-12-30T21:50:56.376Z | i-r46bx78f | item_edited | body |
| 2026-12-30T21:50:56.376Z | i-r46bx78f | status_changed | open → done |
| 2026-12-30T21:35:56.230Z | i-ku8mpiba | item_edited | body |
| 2026-12-30T21:35:56.230Z | i-ku8mpiba | status_changed | open → done |
| 2026-12-30T21:35:56.165Z | i-7cwxarw7 | item_edited | body |
| 2026-12-30T21:35:56.165Z | i-7cwxarw7 | status_changed | open → done |
| 2026-12-30T21:35:56.100Z | i-5tprjj3w | item_edited | body |
| 2026-12-30T21:35:56.100Z | i-5tprjj3w | status_changed | open → done |
| 2026-12-30T21:35:56.075Z | i-8kwr17p2 | item_edited | body |
| 2026-12-30T21:35:56.075Z | i-8kwr17p2 | status_changed | open → done |
| 2026-12-30T21:09:59.164Z | i-xjz78dig | item_edited | body |
| 2026-12-30T21:09:59.164Z | i-xjz78dig | status_changed | open → done |
| 2026-12-30T21:09:59.140Z | i-nxq9j1nf | item_edited | body |
| 2026-12-30T21:09:59.140Z | i-nxq9j1nf | status_changed | open → done |
| 2026-12-30T19:45:02.535Z | i-ce4aclzm | item_edited | body |
| 2026-12-30T19:45:02.470Z | i-xjz78dig | item_created | Flake: `client::peer_host_tests::hostname_dict_peers_are_capped_per_response` |
| 2026-12-30T19:45:02.416Z | i-nxq9j1nf | item_created | Flake: `protocol_phase1_pex::pex_only_discovery_reaches_a_seed_and_verifies_content` |
| 2026-12-30T19:45:02.396Z | i-rpxzn1dd | item_edited | body |
| 2026-12-30T19:45:02.396Z | i-rpxzn1dd | status_changed | open → done |
| 2026-12-30T17:20:01.731Z | i-88tw28uj | item_edited | body |
| 2026-12-30T17:20:01.706Z | i-b18bdoim | item_edited | body |
| 2026-12-30T17:19:55.961Z | i-rpxzn1dd | item_created | Pay down the clippy clarity baseline |
| 2026-12-30T17:19:55.935Z | i-cdh9ul8c | item_edited | body |
| 2026-12-30T17:19:55.935Z | i-cdh9ul8c | status_changed | in-progress → done |
| 2026-12-30T17:12:05.929Z | i-htigps70 | item_edited | body |
| 2026-12-30T17:12:05.870Z | i-mcol5sl3 | item_created | MSE/PE (protocol encryption) is not implemented |
| 2026-12-30T17:12:05.808Z | i-ftkpwfeh | item_created | Flake: `tracker_comms_udp::phase3_tests::local_default_dualstack_client_accepts_ipv4_response` |
| 2026-12-30T17:12:05.750Z | i-r46bx78f | item_created | Flake: `protocol_phase4_dht::metainfo_nodes_bootstraps_empty_dht_and_transfers_without_other_discovery` |
| 2026-12-30T17:12:05.691Z | i-sgec6ot3 | item_created | BEP 52: live peer transiently reports `protocol_v2=false` |
| 2026-12-30T17:12:05.633Z | i-wl530cwb | item_created | BEP 52 v2-only: magnet `so` indices differ from API file indices |
| 2026-12-30T17:12:05.575Z | i-8kwr17p2 | item_created | `http-api` + `upnp-serve-adapter` without `tracing-subscriber-utils` does not compile |
| 2026-12-30T17:12:05.517Z | i-npctq3hy | item_created | BEP 52: hybrid without a file's piece layer rejects leaf requests needing a higher proof |
| 2026-12-30T17:12:05.466Z | i-vpeh0gxw | item_created | BEP 52: use leaf hashes to blame the bad block of a failed piece |
| 2026-12-30T17:12:05.413Z | i-f2xidbpf | item_created | BEP 52 hashes: untested per-peer request cap and upload rate limiting |
| 2026-12-30T17:12:05.355Z | i-ln57n3ra | item_created | BEP 52: hybrid creation has no tail pad after the last file |
| 2026-12-30T17:12:05.301Z | i-5tprjj3w | item_created | Postgres persistence `get` query uses invalid placeholder syntax |
| 2026-12-30T17:12:05.242Z | i-a2vocnyx | item_created | BEP 47: independent-client interop for padded/symlinked torrents |
| 2026-12-30T17:12:05.188Z | i-0yft11qv | item_created | BEP 47: `rqbit share` info hash depends on filesystem order |
| 2026-12-30T17:12:05.129Z | i-l32753ac | item_created | BEP 47: `sha1` hint is unused |
| 2026-12-30T17:12:05.106Z | i-86fe04qv | item_created | BEP 47: symlinks and `h` attribute not applied on Windows |
| 2026-12-30T17:11:44.190Z | i-cn0vzwbz | item_created | BEP 55: intermittent simultaneous-open loss |
| 2026-12-30T17:11:44.115Z | i-ku8mpiba | item_created | No duplicate-connection resolution by peer ID |
| 2026-12-30T17:11:44.051Z | i-94soaxrb | item_created | BEP 55: IPv6 holepunch scenarios and end-to-end interop |
| 2026-12-30T17:11:43.987Z | i-nyap37qp | item_created | Listener teardown repeatability: keep watching |
| 2026-12-30T17:11:43.949Z | i-7122cw4y | item_created | BEP 31: persist retry embargoes |
| 2026-12-30T17:11:43.847Z | i-5b2yebjc | item_created | BEP 34: Windows name-server discovery is untested |
| 2026-12-30T17:11:43.821Z | i-g7flt5kw | item_created | BEP 7/24/31/34: independent-client conformance tests |
| 2026-12-30T17:11:43.759Z | i-cvryfs8j | item_created | BEP 31: end-to-end test of retry expiry |
| 2026-12-30T17:11:43.668Z | i-7pxtg2e3 | item_created | BEP 5/32: widen the DHT interop matrix |
| 2026-12-30T17:11:43.595Z | i-xvs0op1n | item_created | BEP 54: lt_donthave sender is never used |
| 2026-12-30T17:11:43.531Z | i-c2g3706l | item_created | BEP 21: UDP tracker `paused` event |
| 2026-12-30T17:11:43.466Z | i-11kk7kpl | item_created | BEP 6: allowed-fast set on IPv6 |
| 2026-12-30T17:11:43.426Z | i-184380rr | item_created | BEP 16: stop relying on the oracle workaround in superseed interop |
| 2026-12-30T17:11:43.373Z | i-7cwxarw7 | item_created | BEP 16: superseed stalls on late availability |
| 2026-12-30T17:11:20.845Z | i-88tw28uj | item_created | BEP and protocol follow-ups |
| 2026-12-30T17:08:28.560Z | i-czki5x9m | item_created | Small leftovers: lengths test, create_torrent heuristic, api_error boxing, playlist EXTINF |
| 2026-12-30T17:08:28.506Z | i-fpoltnvb | item_created | UPnP: IPv6 support (untested, no hardware) |
| 2026-12-30T17:08:28.454Z | i-0whe4ani | item_created | DHT: re-query question, configuration, persist socket address |
| 2026-12-30T17:08:28.397Z | i-xmor1zfg | item_created | Session persistence: Postgres flush async; key by info_hash first |
| 2026-12-30T17:08:28.340Z | i-u7m4nhzy | item_created | Chunk tracker: file-based list of needed pieces; simplify a block |
| 2026-12-30T17:08:28.282Z | i-yp013dl2 | item_created | Streaming: remove locking |
| 2026-12-30T17:08:28.225Z | i-1xxb50fw | item_created | Live torrent: wait for notifications instead of polling; send cancellations; make config knob |
| 2026-12-30T17:08:28.169Z | i-5llthhh3 | item_created | Listen: upgrade default to both TCP and uTP once uTP is stable |
| 2026-12-30T17:08:28.112Z | i-r05ssi49 | item_created | HTTP API: constant-time compare for auth |
| 2026-12-30T17:08:28.053Z | i-jbiaibem | item_created | Replace todo!()/unimplemented!() panics with real handling |
| 2026-12-30T17:08:27.997Z | i-shqrix2h | item_created | Remove `.expect("TODO")` on metadata.load_full() |
| 2026-12-30T17:08:27.981Z | i-nz91tapr | item_created | Replace polling in torrent_state/mod.rs ("this polling is horrible") |
| 2026-12-30T17:08:10.926Z | i-tmfvd532 | item_created | Stop reopening files |
| 2026-12-30T17:08:10.872Z | i-htigps70 | item_created | Keepalive: send only if nothing was done recently |
| 2026-12-30T17:08:10.861Z | i-mn0su61f | item_created | Start/end priority pieces per selected file, not per torrent |
| 2026-12-30T17:08:10.848Z | i-or40ckhx | item_created | File priority |
| 2026-12-30T17:08:10.837Z | i-vpjkeutn | item_created | Nit: avoid open write/read/write on first start |
| 2026-12-30T17:08:10.780Z | i-32v5m20v | item_created | .rqbit-session.json ends up 0 bytes when disk is full |
| 2026-12-30T17:08:10.767Z | i-ub57qew4 | item_created | Forget old peers once a torrent is completed |
| 2026-12-30T17:08:10.755Z | i-uapowk41 | item_created | Persist total uploaded bytes across restarts |
| 2026-12-30T17:08:10.743Z | i-eqtt1lgd | item_created | Desktop: write logs to files, set RUST_LOG through API |
| 2026-12-30T17:08:10.686Z | i-2vspso5c | item_created | DHT: clean up announced peer cache |
| 2026-12-30T17:08:10.669Z | i-zwnzsgp3 | item_created | Per-file stats |
| 2026-12-30T17:08:00.585Z | i-ce4aclzm | item_created | In-code TODO / FIXME comments |
| 2026-12-30T17:08:00.571Z | i-b18bdoim | item_created | Open items from TODO.md |
| 2026-12-30T16:55:16.602Z | i-cdh9ul8c | item_edited | body |
| 2026-12-30T16:55:16.602Z | i-cdh9ul8c | progress_changed | 0% → 40% |
| 2026-12-30T16:53:15.826Z | i-cdh9ul8c | item_created | Set up commit-blocking linters (smells, clarity, duplication, file size) |

<!-- SECTION: INTEGRITY -->

<!-- saved: 2027-01-01T13:13:06Z | checksum: sha256:2b5a45d0f5b123f66668e6ae8e9889d2439a73d37cd12a74bdaab3d5b3a8de2f | entries: 82 | history: 154 -->
