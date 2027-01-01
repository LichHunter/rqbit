# Protocol acceptance

This implements the foundation and the first three phases of the approved BEP roadmap.
It does **not** claim that the roadmap's 40 outstanding BEPs are implemented.
Later phases remain gated on their predecessors and their own packet acceptance.

AI assistance was used for the engine changes, fixtures, acceptance tests and
documentation in these packets.

## Packet boundaries

| Packet | Implementation | Acceptance evidence |
| --- | --- | --- |
| P0.1 | Stable seeded content, independently encoded v1 torrents, byte verification, temporary seed storage, bounded child cleanup and timeouts | `unit` job |
| P0.2 | Transcript-recording scripted TCP peer with named barriers; local recording HTTP and UDP trackers | `unit` job, including deliberately malformed requests |
| P0.3 | Real TCP and uTP transfers, metadata-only magnet acquisition over each transport, HTTP and UDP compact tracker discovery | `loopback` job |
| P0.4 | Pinned Python/libtorrent process controller; TCP/uTP downloads in both directions and metadata acquisition | `oracle` provisioning and `interop` job |
| P0.5 | Independent unit, loopback, Linux namespace and interoperability acceptance entry points | Each corresponding job must pass; job availability is not evidence of success |

The support crate is unpublished and has no dependency on `librqbit` or any
engine codec. It computes fixture hashes with an established digest library
and encodes test messages independently so implementation mistakes cannot be
hidden by shared encoders. It is only a development dependency of the engine.
Existing v1 engine interfaces remain available through compatibility adapters;
new tracker controls and extension-state operations are additive.

## Phase 1 packets

| BEP | Implementation | Acceptance target |
| --- | --- | --- |
| 3 | Availability-driven interest, remote not-interested, generation-safe queued upload cancellation; one-shot tracker completion and bounded graceful stop | `protocol_phase1_peer`, `protocol_phase1_trackers` |
| 10 | Per-connection additive extension maps, explicit disable/re-enable, merged optional fields and retained metadata pieces | `protocol_phase1_extensions`, `protocol_phase1_pex` |
| 53 | Inclusive bounded selection ranges, duplicate-add union before metadata resolution, saved selection and restart | `protocol_phase1_selection` |
| 12 | Metainfo tier preservation, randomized intra-tier order, successful-tracker promotion and sequential fallback through one shared HTTP/UDP scheduler | Tracker scheduler units, `protocol_phase1_trackers` |
| 27 | Sticky private tracker policy, tracker-only initiation, old-peer retirement on failover; no global trackers, DHT, LSD or PEX | `protocol_phase1_trackers`, `protocol_linux` |
| 11 | Added/dropped validation, optional per-family flags, bounded deltas, one sender per connection and minute pacing | Protocol/runtime units, `protocol_phase1_pex` |

Tracker tasks have independent lifetimes and bounded stop controls rather than
depending on the consumer continuously polling a peer stream. Known metainfo
waits for disk initialization before announcing; metadata-only magnets can
still discover peers before a managed torrent exists. Initial seeds do not
announce a download completion. Tracker tiers survive JSON restart through the
saved original metainfo without changing the existing persistence schema.

The local UDP fixture accepts independently decoded BEP 41 URL-data options
because the pinned oracle sends them; the engine's sender is covered separately
by Phase 3.

## Phase 2 packets

| BEP | Implementation | Acceptance target |
| --- | --- | --- |
| 6 | Opt-in mutual Fast negotiation, strict codecs, initial availability, IPv4 allowed-fast sets, exact request/reject/cancel accounting and legacy fallback | Protocol/runtime units, `protocol_phase2_fast`, `protocol_interop` |
| 54 | Independently negotiated `lt_donthave` receiver, immediate availability removal, legacy implicit cancellation versus Fast explicit rejection and alternate-peer recovery | Codec/runtime units, `protocol_phase2_donthave` |
| 21 | Selected versus whole-torrent completion, changing `upload_only` on existing connections, HTTP `event=paused`, positive whole-torrent remaining bytes and continued verified uploads | Scheduler/runtime units, `protocol_phase2_partial`, `protocol_interop` |
| 3 | Choking: peers start choked, per-torrent upload slots ranked by download/upload rate, optimistic unchoke rotation, anti-snubbing, immediate slot hand-over on disconnect or loss of interest, `upload_slots = 0` legacy mode; with Fast (BEP 6) choke-time `RejectRequest` except for allowed-fast pieces | Pure ranking units, `protocol_phase2_choke` |
| 16 | Opt-in fully verified superseeding, empty initial availability, controlled per-peer advertisements, redistribution evidence and disconnected-owner reassignment | Policy units, `protocol_phase2_superseed`, `protocol_interop` |

`AddTorrentOptions::enable_fast` and `AddTorrentOptions::super_seeding` both
default to false. Superseeding requires complete, verified content; initialization
failures remain visible in the managed torrent error state. Ordinary upload and
storage implementations remain shared with normal seeding. Partial-seed uploads
read exactly the requested chunk, including at the boundary of a selected file
followed by an unavailable file.

Superseeding hides `upload_only` in both initial and subsequent extended
handshakes: advertising upload-only with deliberately empty availability causes
independent clients to disconnect before the next directed piece advertisement.
Legacy peers may omit their initial bitmap; provisional grants are repaired when
their first availability arrives, without treating existing pieces as new
redistribution evidence. Previously advertised pieces remain uploadable after a
peer advances to its next grant.

BEP 6 defines its canonical allowed-fast algorithm for IPv4 only. IPv6 connections
can negotiate Fast without this implementation inventing an IPv6 allowed-fast
set. BEP 15 defines no UDP `paused` event number: partial UDP announces retain
the actual whole-torrent remaining bytes and use event zero; BEP 21's explicit
`paused` signaling is provided over HTTP. The engine does not routinely evict
verified pieces, so BEP 54's receiver is integrated; its sender codec is available
without adding a speculative piece-eviction policy.

## Phase 3 packets

| BEP | Implementation | Acceptance target |
| --- | --- | --- |
| 15 | Correlated UDP connect/announce/scrape, expiring connection IDs, exponential retransmission and cancellation | UDP transport units, `protocol_phase3_trackers` |
| 48 | Bounded HTTP multihash scrape, binary keys, unsigned counters and typed failures | HTTP codec units, `protocol_phase3_trackers` |
| 31 | Positive-minute retry embargoes and permanent `never`, respected by the shared scheduler and explicit scrape requests | HTTP/client/scheduler units, `protocol_phase3_trackers` |
| 24 | Packed external address decoding and bounded per-infohash/tracker/source observations, without routing changes | HTTP/client units, `protocol_phase3_trackers` |
| 41 | UDP URLData chunking preserving encoded path, query and passkeys; sanitized transport diagnostics | UDP/client units, `protocol_phase3_trackers` |
| 7 | Per-configured-address HTTP/UDP routes, IPv6 peer decoding and stable peer ID/key across addresses | Transport units, `protocol_phase3_trackers` |
| 34 | Ordered DNS TXT preferences, explicit denial, TTL caching and original-URL fallback on absent or failed preferences | DNS units, `protocol_phase3_trackers` |

`Session::scrape_tracker` queries statistics without adding a torrent or joining
a swarm. It shares the tracker transport client and its retry embargoes. The
existing announce scheduler still owns tier selection and lifecycle events.
HTTP requests and bodies are bounded; UDP retransmission starts at 15 seconds,
doubles through exponent eight, and remains cancellable. Session shutdown keeps
the existing two-second tracker deadline rather than awaiting retransmissions.
Explicit scrapes accept at most 64 distinct hashes. Retry guards retain at most
256 active or embargoed endpoints; capacity exhaustion rejects new endpoints
rather than forgetting a permanent `never` response.
Embargoes live with the shared tracker client/session; they are not persisted
across a process restart.

`SessionOptions::tracker_bind_addresses` explicitly selects tracker source IPs;
each route retains the configured device policy. An empty list uses a concrete
listener address when available, otherwise the existing OS-selected source.
Wildcard listeners do not enumerate or publish unrelated interfaces. Resolver
injection through `tracker_dns_resolver` supports controlled DNS environments;
the default reads the platform's configured name servers. No public DNS fallback
is hardcoded. IPv4-only policy excludes IPv6 tracker routes and peers.

`Session::tracker_external_addresses` returns observations with their torrent,
tracker and local-source provenance. Reports never modify listeners, DHT node
identity, peer routing or announced IP parameters. Unspecified, multicast and
IPv4 broadcast hints are ignored. URL paths, credentials and queries are omitted
from automatic tracker failure diagnostics.

## Acceptance jobs

From the rqbit directory, with Python 3 and Rust available (and Nix for the
`oracle` job):

```sh
python3 scripts/protocol_acceptance.py unit
python3 scripts/protocol_acceptance.py loopback
python3 scripts/protocol_acceptance.py phase1
python3 scripts/protocol_acceptance.py phase2
python3 scripts/protocol_acceptance.py phase3
python3 scripts/protocol_acceptance.py phase4
python3 scripts/protocol_acceptance.py phase5
python3 scripts/protocol_acceptance.py phase5-linux
python3 scripts/protocol_acceptance.py check
python3 scripts/protocol_acceptance.py clippy
python3 scripts/protocol_acceptance.py component-regressions
python3 scripts/protocol_acceptance.py linux
python3 scripts/protocol_acceptance.py oracle
python3 scripts/protocol_acceptance.py interop --oracle-python /nix/store/RESOLVED-python3-env/bin/python3
```

The runner starts each command from the engine root in its own process group,
streams its output, and returns nonzero for failed commands, missing tools and
interrupted runs. An interrupted job's whole process group is terminated before
the runner exits. It ends with a one-line JSON summary of the job.
The `oracle` job prints the interpreter path used by the `interop` job. Nix
provisioning uses the nixpkgs revision and content hash pinned in
`scripts/protocol-oracle.nix`, not a moving package version.

The `linux` job requires Linux, `unshare`, `iproute2`, and permission to create
unprivileged user/network namespaces. It re-executes the test binary inside a
new namespace with only loopback enabled. It never requires sudo and fails,
rather than skipping, when namespace setup is unavailable. The private-swarm
case enables real locally bootstrapped DHT and multicast LSD in that isolated
namespace. Packet and multicast captures must first observe a public torrent's
get-peers, announce-peer and BT-SEARCH traffic, then observe no private torrent
discovery traffic during a tracker-discovered transfer. NAT scenarios remain
gated on their later BEPs.

The `interop` job requires the pinned oracle interpreter; it never substitutes
an arbitrary system installation or a running external client. Capability
status lives in `scripts/protocol-oracle-capabilities.json`; only successful
independent-client scenarios justify marking a capability demonstrated.

Portable tests are independent of the opt-in `protocol-linux-tests` and
`protocol-interop-tests` features. Each scenario generates its own deterministic
torrent, uses temporary directories and ephemeral ports, disables DHT and LSD,
and verifies the downloaded bytes. Tracker-discovery scenarios provide no
explicit peer addresses. Session cancellation guards and bounded waits clean
up failures as well as successful runs. Tracker announces use the actual bound
listener port, including loopback tests, while the existing loopback suppression
of public DHT/LSD port advertisement remains unchanged outside explicit test
configuration.

Component regressions select library unit tests; they do not try to build
unrelated examples with disabled default features.

## Scope and gates

Foundation tests alone do not establish the Phase 1 milestones. Run the dedicated
`phase1` job, component regressions, namespace capture tests and pinned-oracle
interop scenarios together before accepting the Phase 1 gate.
Do not weaken assertions to accommodate an engine regression. The oracle demonstrates supported negotiation, HTTP/UDP tracker
discovery and private transfers; scripted peers cover extension renegotiation
and local trackers cover tier ordering and private failover. No independent-client
extension-renegotiation, tier-failover or private-uTP conformance claim is made.

## Recorded validation

Local acceptance on 2026-12-20, using the pinned libtorrent 2.1.2 oracle:

| Check | Result |
| --- | --- |
| Support fixtures | 51 passed, no skips |
| Portable protocol transfers | 6 passed, no skips |
| Independent TCP/uTP transfers and metadata | 6 passed, no skips |
| Unprivileged namespace transfer | Passed, including child-process execution |
| Core, peer, tracker and DHT component units | 80 passed; 1 pre-existing ignored test |
| Existing engine library units | 27 passed; 2 ignored, 6 filtered |
| Check, all new test targets | Passed |
| Clippy, all new test targets | Passed; existing engine/DHT warnings remain |
| Acceptance-runner interruption cleanup | Passed; detached child reached terminal state |

The engine-library unit command explicitly excludes legacy E2Es and the
public-URL test. New isolated E2Es run in the separate acceptance targets;
none of their cases are ignored. These results establish the P0 foundation,
not Phase 1 or full conformance of any outstanding BEP.

## Phase 1 validation

The six Phase 1 packets pass their accumulated acceptance gate on 2026-12-20:

| Check | Result |
| --- | --- |
| Phase 1 scripted/loopback scenarios | 21 passed, no skips: 2 peer, 3 extension, 5 selection, 9 tracker/private, 2 PEX |
| Support fixtures | 64 passed, no skips |
| Existing P0 portable transfers | 6 passed, no skips |
| Core, peer, tracker and DHT component units | 158 passed; 1 pre-existing ignored test |
| Engine library units | 45 passed; 2 pre-existing ignored, 6 legacy/public-network cases filtered |
| Unprivileged Linux namespace scenarios | 2 passed, including real private transfer and positive-control discovery captures |
| Independent libtorrent interoperability and oracle safety | 16 passed, no skips |
| Check, all protocol targets | Passed |
| Clippy, all protocol targets | Passed; existing engine/DHT warnings only |

The tracker scenarios include a never-replying HTTP tracker: session stop must
return within three seconds, and repeated stop within one second. A separate
private failover scenario requires immediate re-connection to a contact shared
by both trackers, without waiting for a repeated advertisement. PEX scenarios
require bytes from the independently discovered seed and an untouched
dropped-contact canary after repeated/unrelated extension updates.

Namespace capture evidence also passes independently: the public control produces two get-peers queries, one
announce-peer and one LSD BT-SEARCH; all corresponding private counters are zero.
The implementation does not claim full conformance beyond these tested Phase 1
scenarios, nor completion of any later roadmap phase.

## Phase 2 validation

The four Phase 2 packets pass their accumulated acceptance gate on 2026-12-20:

| Check | Result |
| --- | --- |
| Phase 2 scripted/loopback scenarios | 30 passed, no skips: 9 Fast, 2 availability withdrawal, 2 partial-seed, 17 superseed |
| Independent libtorrent interoperability and oracle safety | 23 passed, no skips; includes Fast transfers in both directions, partial uploads and two-leecher superseeding with Fast enabled and disabled |
| Independent interoperability repeat | All 23 passed again, no skips |
| Engine library units | 85 passed; 2 pre-existing ignored, 6 legacy/public-network cases filtered |
| Core, peer, tracker and DHT component units | 194 passed; 1 pre-existing ignored test |
| Accumulated Phase 1 scenarios | 21 passed, no skips |
| Support fixtures | 64 passed, no skips |
| Existing P0 portable transfers | 6 passed, no skips |
| Unprivileged Linux namespace scenarios | 2 passed, including private discovery suppression with public positive controls |
| Check, all protocol targets | Passed |
| Clippy, all protocol targets | Passed; existing engine/DHT warnings remain |

Fast tests check exact negotiated frames, exclusive initial availability,
choke/reject/cancel accounting, unavailable-piece rejection and legacy fallback.
Availability-withdrawal tests require an actual pending request and recovery
through a second real seed; Fast retains that reservation until an exact reject.
Partial-seed tests verify selected-file uploads, positive whole-torrent tracker
remaining bytes, repeated HTTP paused events, existing-connection upload-only
transitions and exactly one whole-torrent completion.

Superseed tests include known pieces, disconnect/reconnect, old-piece re-requests
and quiet BEP 10 peers waiting for grants before expressing interest. Independent
tests use two separate pinned libtorrent processes, disjoint directed grants and
real bidirectional inter-leecher Piece payloads. Both outputs must finish, undergo
independent disk rechecks and match every fixture byte and hash. Recording links
are finalized only after verified completion; only normal transport closure
errors are accepted at that stage, never framing errors, timeouts or transcript
bound violations.

These results cover the implemented Phase 2 behavior, not universal BEP
conformance or completion of any later roadmap phase. The IPv6 allowed-fast,
UDP paused-event and availability-eviction boundaries stated above remain explicit.

## Phase 3 validation

The seven tracker-capability packets have local acceptance evidence on
2026-12-22, using the same pinned libtorrent 2.1.2 oracle:

| Check | Result |
| --- | --- |
| Phase 3 engine tracker scenarios | 12 passed, no skips |
| Phase 3 repeatability | Five complete runs, 60 passed |
| Tracker codec, client, scheduler and DNS units | 141 passed; 1 existing public-tracker test ignored |
| Bencode bounds and unsigned-count regressions | 26 passed, no skips |
| Support fixtures, including independent HTTP/UDP/DNS | 75 passed, no skips |
| Pinned independent-client interoperability | 25 passed, including both new scrape comparisons |
| Accumulated Phase 1 scenarios | 21 passed, no skips |
| Accumulated Phase 2 scripted scenarios | 30 passed, no skips |
| Bencode, core, peer, tracker and DHT component units | 298 passed; 1 existing ignored |
| Existing engine library units | 85 passed; 2 existing ignored, 6 legacy/public-network cases filtered |
| Portable protocol transfers | 6 passed, no skips |
| Linux namespace scenarios | 2 distinct scenarios passed, including reexecuted child checks |
| Check, all protocol test targets | Passed |
| Clippy, all protocol test targets | Passed; existing engine/DHT warnings remain |
| Standalone tracker and bencode Clippy | Passed without warnings, including test targets |

The scrape comparisons verify all three counters against paused independent
clients and assert no swarm announces before or after shutdown. Their validated
loopback-only mode disables libtorrent's SSRF path restriction because it would
otherwise reject its own generated loopback `/scrape` URL. The previous 23
interop cases retain their original settings and assertions.

Retry expiry/recovery and positive DNS TTL expiry are covered with controlled
unit state. Engine E2Es prove no premature one-minute retry, permanent suppression,
real fallback transfers, retained positive TTL entries, zero-TTL queries and fresh
DNS denial. They do not wait a full minute for retry expiry. Simultaneous
multi-address source/identity checks use HTTP, while native IPv6 UDP discovery
has its own real-byte transfer gate. No independent-client retry, external-IP,
DNS-preference or source-binding policy conformance is claimed. Windows name
server discovery is implemented but this acceptance was run on Linux.

Earlier full interop attempts exposed intermittent failures in unchanged Phase 2
superseed cases: a final cross-peer transfer timeout and
overlapping lifetime grants after completed transfers. Both
modes then passed three targeted repetitions, followed by the
complete passing gate above. No Phase 2 production policy, deadlines or assertions
were changed to obtain that result; these observations are retained rather than
claimed as a resolved stability defect.

### Superseed root-cause investigation

Investigation on 2026-12-22 reproduced both failure shapes. The initiating
failure is in the pinned **libtorrent 2.1.2 oracle's redundant-connection
handling**, not an unsolicited `upload_only=1` update from rqbit.

When an otherwise idle downloader receives the HAVE for its last missing piece,
libtorrent's `peer_connection::incoming_have()` marks the remote peer as a seed
and calls `disconnect_if_redundant()` **before** updating local interest for that
new piece. `upload_only()` is true for a seed even without an extended handshake.
If local interest was false, the connection is closed as
`libtorrent:38: uninteresting upload-only peer`. The final piece is never
requested on that link. The relevant pinned upstream code is
[`incoming_have` and `disconnect_if_redundant`](https://github.com/arvidn/libtorrent/blob/v2.1.2/src/peer_connection.cpp)
and [`upload_only`](https://github.com/arvidn/libtorrent/blob/v2.1.2/include/libtorrent/aux_/peer_connection.hpp).

An isolated two-piece, ordinary legacy-wire probe reproduced this without
rqbit: announce only piece 0, serve its verified bytes, wait for NotInterested,
then announce piece 1. With the default redundant-connection policy, libtorrent
disconnects without requesting piece 1. Changing only
`close_redundant_connections=false` makes it request piece 1 and finish with
exact file bytes. Three paired repetitions gave the same result.

The downstream symptoms depend on rqbit's existing superseed state:

- **Duplicate final piece:** `task_peer_chunk_requester()` disconnects a full,
  uninterested peer at its next five-second poll. `peer_disconnected_filtered()`
  intentionally releases that peer's unconfirmed piece and assigns it to a
  waiting peer. The captured final-piece upload occurs again at that exact
  disconnect, failing the test's lifetime-disjointness assertion. This is
  legitimate disconnect recovery, not two simultaneous owners.
- **Timeout:** the second oracle can receive piece 0 over the crosslink before
  its seed connection opens. Its initial Bitfield then contains piece 0 rather
  than HaveNone. Initial availability deliberately does not earn redistribution
  credit, so the first owner's grant of piece 0 stays outstanding. When the
  completed second owner disconnects after the broken final relay, the first
  peer is not a grant-free waiter and receives no replacement grant. A controlled
  delayed second handshake reproduced the original `{0}` / `{1,2,3,4,5}` upload
  split and the 30-second timeout. The initial-empty crosslink gate does not
  guarantee initial-empty seed connections.

| Investigation | Result |
| --- | --- |
| Unmodified superseed repetition | Duplicate piece 5 on repetition 3 |
| Timestamped rqbit and oracle trace | Both modes: final-HAVE oracle disconnect, then five-second rqbit cleanup and duplicate piece 5 |
| Isolated two-piece oracle A/B probe | Three default-policy failures and three exact-byte control completions, all expected assertions passed |
| Delayed second seed handshake, default oracle policy | Fast case times out; initial Bitfield `80`, final piece never relayed |
| Same delayed handshake, only oracle redundant cleanup disabled | Fast case finishes and independently rechecks |
| Both original modes with only oracle redundant cleanup disabled | 15 repetitions, 30 passes with original transfer/grant/recheck assertions |
| Original settings restored, recorder diagnostics retained | 17 scripted superseed cases and all 25 interop cases pass once; not a stability fix |
| Interop-target check and Clippy | Passed; existing engine/DHT warnings only |

At the close of that investigation these controls identified the trigger, but
were **not a shipped fix**. Temporary oracle settings, peer logging and
handshake-delay instrumentation were removed.
Only bounded timestamp/EOF/Bitfield diagnostics were retained in the wire
recorder, including both seed and crosslink summaries on overlap failures. At
that point production superseed policy, oracle defaults, test assertions and
deadlines had not changed. The follow-up below explicitly scopes the pinned-oracle
workaround and keeps real disconnect recovery; blindly forbidding regrants or
extending deadlines would hide the failure rather than address it. The rqbit
late-initial-availability liveness case still needs its own policy/regression
decision before being changed.

*Decision, 2026-12-30 (commit 44665974):* a peer's first Bitfield or HaveAll now
earns redistribution credit like a Have, under the same ambiguity rule (no credit
when the witness could have received the piece from the seed itself). The first
owner's grant of piece 0 therefore clears and it receives another piece. The two
late-initial-bitfield interop cases changed accordingly: they used to assert that
the first owner's grants stayed `{0}`, and now assert that they grow beyond piece 0.

### Scoped superseed oracle workaround

The follow-up adds explicit `--superseed-leecher` mode to the pinned oracle.
Only this mode sets the concrete libtorrent option
`close_redundant_connections=false`, preventing its final-HAVE interest-ordering
bug from severing redistribution links. It requires TCP download mode, explicit
numeric loopback peers, plaintext recording and deferred independent disk
verification. Tracker discovery, scraping and selected-file priorities cannot
be combined with it. Invalid combinations fail before readiness or peer contact.
The existing superseed cases opt in for both leechers; ordinary transfers,
partial seeds and tracker cases retain libtorrent's default cleanup policy.

Readiness reports the mode and actual session cleanup setting, which Rust
checks against the requested scope. Two new legacy/Fast probes reproduce the
exact idle-to-final-HAVE sequence: piece 0 is served, NotInterested is observed,
then piece 1 is revealed and must be requested, downloaded and independently
rechecked with exact bytes. Two more graph regressions deliberately delay the
second seed connection until its leecher has verified relayed piece 0, require
its initial Bitfield `80`, and retain all disjoint-grant, bidirectional payload
and full-file recheck assertions. A scope-validation matrix covers eight invalid
mode combinations and verifies that none becomes ready or contacts a peer.

This is a harness-side workaround for the pinned independent client, not a
change to rqbit's superseed algorithm or a repair of libtorrent itself. Production
disconnect recovery, grant rules, transfer assertions and deadlines are unchanged.
It does not claim to solve the separate rqbit liveness case for real peers that
disconnect before redistribution is confirmed.

Validation on 2026-12-22:

| Check | Result |
| --- | --- |
| Targeted workaround and regression cases | 7 passed, no skips |
| Repeatability, including both original modes and all new regressions | 20 runs of 7 cases, 140 passes, no failures or skips |
| Existing raw/scripted superseed scenarios | 17 passed, no skips |
| Complete independent-client suite, all previous 25 cases preserved | 30 passed, no skips |
| Interop-target check and Clippy | Passed; existing engine/DHT warnings only |

The repeat and complete suites use the checked-in explicit mode, not temporary
environment overrides. The final complete suite verifies ordinary oracle
readiness still reports `close_redundant_connections=true` and superseed mode
reports `false`. Earlier failing runs remain recorded above as historical
evidence rather than being overwritten by this workaround.

## Phase 4: discovery and DHT foundations

Discovery acceptance uses only local bootstrap nodes. `phase4` runs portable DHT
and constrained-peer admission tests; `phase4-linux` separately requires an
unprivileged user/network namespace with multicast loopback. Missing namespace
tools or permissions fail that explicit job rather than silently skipping it.
Run both through `scripts/protocol_acceptance.py`.

- BEP 14 uses one session-wide scheduler: at most one multicast batch per minute,
  five-minute torrent targets, bounded replies/deduplication, round-robin batches
  no larger than 1400 bytes, opaque cookies and generation-safe deregistration.
- BEP 5 adds negotiated DHT handshake/PORT messages, bounded validated metainfo
  bootstrap nodes, and correlated lookup/announce handling. Bootstrap responses
  admit the actual responding node; empty explicit bootstrap configurations
  remain serving nodes. Recursive requests no longer send duplicate queries.
- BEP 32 validates compact IPv4/IPv6 records and caps packets at 1280 bytes.
  Concrete source sockets reject cross-family destinations. Local tests require
  hash-only magnet metadata acquisition and full verified transfers on IPv4,
  IPv6 and independently configured dual-family nodes.
- BEP 43 read-only nodes signal outgoing queries, ignore incoming queries and
  are not admitted from their read-only requests. They can still discover peers.
- BEP 45 exposes additive `SessionOptions.dht_nodes`, `get_dht_nodes`,
  `add_dht_node` and `remove_dht_node`. Each source owns its socket, ID, routing
  tables, transactions and cancellation lifetime. Existing discovery streams
  refresh on membership changes and reject removed-node results. Legacy
  `DhtSessionConfig` and single-node `get_dht` remain source-compatible.
- BEP 42 generation/validation uses established CRC32C and all five published
  functional vectors. IPv4 hashes four masked bytes; IPv6 hashes eight. The
  final random byte is preserved, with its low three bits selecting the mask,
  following the specification's sample and vectors rather than contradictory
  prose. Only the five explicitly listed private/local IPv4 ranges are exempt.
- BEP 40 priorities use the published CRC32C vectors, family masks and sorted
  same-address port rule. Admission coverage must additionally demonstrate
  bounded selection and replacement; utility vectors alone are not the gate.
  Incoming and outgoing peers share the per-torrent connection budget and a
  bounded pending set. Only a strictly higher known priority retires a connected
  incumbent; the new connection waits for the old lease to release its slot.
  Equal priorities are stable. Unknown canonical local addresses retain bounded
  FIFO behavior rather than guessing an external address or changing routing.

Private torrents exclude LSD, DHT, bootstrap-node hints and peer-wire DHT
advertisements. Tracker external-IP observations do not change routing policy.
Multi-address DHT configuration is explicit and independent of the legacy
single-socket persistence API; this is not a rewrite of persisted DHT formats.

Initial validation on 2026-12-22 (later final gates are recorded separately):

| Check | Result |
| --- | --- |
| Core utilities and metainfo regressions | 57 passed |
| DHT codecs, node IDs, coordinator and raw-wire regressions | 62 passed |
| Peer codecs including PORT and unchanged legacy frames | 71 passed |
| LSD parser, pacing and registration units | 30 passed |
| Local DHT-only transfer, read-only and address lifecycle | 8 passed |
| Isolated multicast plus LSD-only magnet metadata and bytes | Parent and child passed, no skips |

Independent-client testing exposed a pre-existing BEP 5 decoder defect:
`announce_peer.implied_port` was treated as mandatory. Pinned libtorrent
legitimately omitted that optional zero-valued field, so the root discarded
otherwise valid announcements. The decoder now defaults it to zero, with a
named wire regression preserving the explicit peer port and accepting unrelated
extension fields. The fix is in the engine, not an injected peer, delayed test
or oracle workaround. Both genuine DHT-only directions and the unsafe/mixed
discovery rejection matrix pass.

Final portable Phase 4 runner passes all 13 DHT/PORT and
constrained-swarm scenarios. Earlier protocol phases and loopback tests pass
all 69 cases. Existing private-discovery namespace capture
still observes public DHT get_peers, announce_peer and LSD traffic, with zero
private-hash packets.

| Final gate | Result |
| --- | --- |
| DHT components, including cancellation cleanup and omitted implied_port | 66 passed |
| Frozen per-connection DHT negotiation | 5 passed |
| Complete pinned independent-client suite | 33 passed, no failures or skips |
| All affected targets: check | Passed, no compiler warnings |
| All affected targets: Clippy | Passed, style warnings remain |
| Complete engine library | 98 passed, five pre-existing ignored tests |

One earlier complete-library run transferred and verified
content but failed the legacy TCP test's final task-count assertion: 32 tasks
were still alive after its existing 15-second cleanup deadline. The isolated
unchanged test passed, and the unchanged complete library
passed. No teardown fix, timeout extension or assertion
relaxation is claimed; retain this observation if auditing repeatability.
Two further unchanged complete-library repetitions passed 98 tests each, with
the same five existing ignored tests (8.19s and 9.76s).
Independent DHT interoperability currently covers public IPv4 TCP torrents,
including rqbit magnet metadata acquisition; IPv6-oracle and DHT/uTP combinations
remain explicit untested matrix extensions rather than claimed coverage.

### Legacy listener teardown investigation

The cleanup failure is reproducible, not merely a slow-transfer observation.
With temporary named task tracing, passed five complete-library
iterations, then the sixth TCP E2E transferred and verified its content but
failed the unchanged 15-second cleanup check with 256 surviving tasks. A
filtered post-transfer snapshot identifies 32 TCP listeners, 64 UDP tracker
workers, 32 session speed estimators, and 32 each of the torrent fatal-error,
upload, peer-admission and speed-estimator workers. These are whole retained
seed sessions, not just slow peer disconnections.

The root cause is `Session::task_listener` matching only
`Some(Ok((live, checked)))` from `futs.next()` inside `tokio::select!`. A failed
handshake produces `Some(Err(_))`, which disables that select branch until the
select expression is re-entered. If no further connection arrives, the listener
waits on accept and never polls its remaining handshake checks, including their
timeouts. Those checks own strong session references. The session therefore
cannot drop, and its drop-triggered cancellation cannot stop the listener or
the other session/torrent workers. This branch already exists in upstream
commit `65c69f57` (2023-12-05); it was not introduced by Phase 4's DHT, LSD or
peer-admission changes.

A temporary deterministic loopback regression starts three pending handshake
checks, closes one and waits for its EOF to be consumed, then closes the other
two and drops the external session reference without making another connection.
The uncorrected listener retains two session references after the regression's
two-second observation window. Accepting `Some(result)` and
handling success/error inside the branch makes the same regression pass ten
consecutive times, without changing the legacy cleanup
deadline or assertions. The original run has no named task
snapshot, so its exact 32 task identities cannot be recovered retrospectively;
the later full-library reproduction and deterministic regression establish the
listener lifetime defect independently.

The temporary correction also passed eight complete-library repetitions: each passed the existing 98 tests plus the new regression
(99 passed, five existing ignored), including both legacy TCP/uTP teardown
assertions. Candidate `cargo check` and `cargo clippy` passed; existing style warnings remain. Repetition is supporting
evidence, not a claim of universal teardown stability.

Restoring the original listener reproduces the identical two-retained-reference
failure, completing the before/correction/revert control.
At the end of that investigation, the temporary correction, reproducer and named
tracing were removed. The following implementation now applies the verified fix
and retains broader regression coverage.

### Listener teardown fix

`Session::task_listener` now consumes both successful and failed handshake
results before continuing its select loop. Failed checks retain the existing
debug logging; successful checks retain the existing live-peer handover. No
cleanup deadline, task-count assertion or handshake validation was relaxed.

Seven real-loopback tests in `crates/librqbit/src/session/listener_tests.rs` cover:

- EOF and malformed handshakes followed by other EOFs, with no new connections.
- Remaining handshake timeouts after an earlier check fails.
- Capacity recovery with one slot and with a full two-slot listener.
- Successful handover of an already-pending valid handshake after another fails.
- Explicit stop while handshake checks are still pending.

The tests observe actual accept counts and session references, join the listener
task, and require the existing zero-background-task assertion at teardown. All
connections use numeric loopback addresses, with DHT, LSD and trackers disabled.
Before the correction, six regression tests fail; the
explicit-stop control passes. Both full-capacity cases also expose the old
`select!` panic when its success-only completion arm and its full-capacity
accept arm are both disabled.

Post-fix validation:

| Gate | Result |
| --- | --- |
| Seven listener regressions, five repetitions | 35 passed, no failures or skips |
| Complete engine library, three repetitions | 105 passed each, five existing ignored |
| Final retained state, including stronger explicit-stop assertions | 105 passed, five existing ignored |
| Library and tests: check and Clippy | Passed; existing style warnings, none in the new listener tests |

The explicit-stop regression requires listener completion and release of all
handshake references while the client sockets remain open. The full-library
runs retain both legacy TCP/uTP cleanup assertions and their original deadlines.

## Phase 5: BEP 55 holepunch (engine)

Implemented against the full BEP 55 text and checked against libtorrent 2.1.2's
`bt_peer_connection::on_holepunch` and `write_holepunch_msg`. `phase5` runs the
portable scenarios; the independent-client scenarios run in `interop`.

| Requirement (BEP 55) | Implementation |
| --- | --- |
| `ut_holepunch` in the BEP 10 `m` dictionary | Advertised only when `AddTorrentOptions::enable_holepunch` is set (default false), a uTP listener socket exists, no SOCKS proxy is configured and the torrent is public. Not part of `PeerExtendedMessageIds::my()`. |
| Payload `msg_type`, `addr_type`, `addr`, `port`, `err_code` | Always encoded with `err_code` (0 outside errors). The decoder also accepts non-error messages without `err_code`, because libtorrent omits it; error messages must carry it. Unknown message or address types are ignored, never answered. |
| Relay sends `connect` to both peers | The target is found by connection address or advertised listen address. The initiator is introduced by its observed address over uTP (its uTP mapping), or its advertised listen port over TCP. |
| Error replies echo the rendezvous endpoint | NoSuchPeer (invalid, the initiator itself, local/non-local bridging), NotConnected, NoSupport, NoSelf. |
| Ignore messages from peers that did not negotiate the extension | Counted and dropped, no reply. |
| A target that declines stays silent; already-connected peers ignore `connect` | Every refusal is silent: invalid endpoint, local endpoint from a non-local relay, own endpoint, an existing or opening connection, rate limits, private torrents. |
| `connect` starts a uTP connection | uTP-only dial from the shared listener socket (`StreamConnector::connect_utp`), never TCP. |
| Both uTP attempts may succeed | As in libtorrent, the peer with the greater peer ID is the one allowed to initiate. An incoming connection from an endpoint being holepunched replaces our still-unconnected dial when the remote ID is greater (`Admission::preempt_unconnected`); otherwise the incoming connection is dropped. |

Initiation is local policy, matching libtorrent: when an outgoing connection
to a contact fails before its transport connects, and a live peer that
negotiated `ut_holepunch` introduced that contact through PEX with flag `0x08`,
a rendezvous is sent to that peer. Holepunch dials are not retried through
another rendezvous. PEX now sets flag `0x08` for contacts that negotiated the
extension when the sending torrent has holepunching enabled.

All state is bounded and expires: 32 pending rendezvous (30 s), one attempt per
target per 5 minutes, 512 PEX introductions (30 minutes), 32 concurrent
holepunch dials (60 s), 16 unsolicited `connect` per minute, and 64 relayed
rendezvous per minute with 8 per initiator. Counters are exposed through
`TorrentStateLive::holepunch_stats()`.

Validation on 2026-12-22:

| Check | Result |
| --- | --- |
| Codec units, including exact layouts, both families, libtorrent's short form and truncation | 78 peer-protocol units passed (7 new) |
| Phase 5 scenarios: advertisement gating, relay connect/errors, ignored non-negotiating peer, uTP-only target dial, initiator rendezvous and error paths, simultaneous open for both peer-ID orders | 8 passed, no skips; dials crossed and were resolved in 3 of 6 simultaneous-open runs |
| Tie-break control: preemption disabled | Simultaneous open fails: both holepunch dials are lost and only a later direct TCP retry completes the transfer; the temporary switch was removed |
| Independent client: rqbit relays, libtorrent target | libtorrent accepts rqbit's 12-byte `connect` and sends a uTP SYN to the initiator |
| Independent client: libtorrent relays, rqbit target | libtorrent sends its 8-byte `connect`; rqbit sends a uTP SYN to the initiator |
| Complete independent-client suite | 35 passed (33 existing, 2 new), no skips |
| Engine library units, check and Clippy | 116 passed (11 new), five existing ignored; warnings unchanged from the 13-warning baseline |
| Phases 0–4 plus Phase 5 scenarios | 90 passed, no skips |
| Component units; Clippy over all protocol test targets | 398 passed, one existing ignored; no new warnings |

### Restrictive NAT acceptance

`phase5-linux` re-executes the test binary in an unprivileged user and network
namespace and builds five network namespaces with sleeper processes, `veth`
pairs, `nsenter` and nft: a public network with the relay, and two hosts behind
NAT routers. Each router masquerades outbound traffic and admits only conntrack
replies, both forwarded and to itself (`input` policy drop, as on a home
router). Masquerade keeps the host's source port, so mappings are
endpoint-independent: the topology class BEP 55 can traverse. No sudo is used.

The target (a seed) connects first; the initiator only after the relay's
first PEX to the target, so the target cannot open its NAT by an accidental
direct dial. The relay is limited to one 16 KiB chunk per second, so it
cannot replace the target as the payload source. A control runs the same
topology without holepunching on the initiator.

Building it found and fixed one engine defect, and exposed two pre-existing
issues and one topology mistake:

- **BEP 10 `p` was never sent.** Peers that connected to a session (always the
  case from behind NAT) had no known listen endpoint, so PEX skipped them and
  a relay could not introduce them. Live torrents now advertise the same port
  they announce to trackers. This also changes PEX between rqbit sessions:
  incoming peers are now advertised, so either side may dial first. Phase 1's
  `pex_only_discovery_reaches_a_seed_and_verifies_content` attributed payload
  only to the seed's listen-address entry; it now counts every non-relay peer
  (the only other peer is the seed), keeps the discovery check, and prints the
  peer table on failure.
- **Idle peers time out (pre-existing).** Keep-alives are sent every 120 s but
  silent peers are dropped after the 10 s read timeout, and torrents ignore
  `keep_alive_interval`. The test raises the read timeout instead.
- **Rate limit below chunk size (test mistake).** A 2 KiB/s limit failed every
  transfer instead of slowing it.
- **Router without an input filter (topology mistake).** Unsolicited packets
  to the router confirmed a conntrack entry, masquerade then remapped the
  target's port, and the punch missed. Real routers drop these; the topology
  now does too. This is a documented case where holepunching cannot succeed.

| Check | Result |
| --- | --- |
| Holepunch through two filtering NATs | Passed: 4,194,304 of 4,194,381 bytes from the NATed target over uTP; rendezvous, relay, both dials and one simultaneous-open preemption recorded; ASSURED conntrack flow on both routers |
| Control without holepunching | Passed: direct dial dropped by NAT B, no target payload, no rendezvous |
| Repeatability | Three runs, both scenarios passed each time |
| Independent-client suite after the `p` change | 35 passed |
| Existing Linux namespace scenarios | Passed |
| Engine library units | 116 passed, five existing ignored |
| Phases 0–5 scenarios | 88 passed; two failures analysed below |
| Clippy, protocol test targets | No new warnings |

The two failures:

- `tracker_priority_replacement_downloads_real_bytes_without_connecting_lower_peer`
  (Phase 4) fails intermittently with a tracker fixture background error,
  "truncated HTTP request header". It fails 1 of 6 runs on the committed
  baseline and independently of `p`. It predates Phase 5.
- `simultaneous_open_keeps_one_connection_for_both_peer_id_orders` failed once:
  both holepunch dials were lost and a TCP retry completed the transfer. It
  then passed 6 and 20 traced
  repetitions. Observed rate about 1 in 200 dial crossings; the race is not
  identified yet.

Not covered yet, and not claimed:

- **Port-remapping (symmetric) NATs.** Traversal depends on the NAT keeping
  the source port. No relay-assisted port prediction is attempted.
- **IPv6 holepunch scenarios** and an independent-client transfer through a
  holepunched connection.

## BEP 52: v2 and hybrid interoperability (slice 7b)

Slices 1-6 built v2 and hybrid support and tested it between rqbit peers and
scripted peers. This slice runs it against the pinned libtorrent 2.1.2 oracle,
over TCP, with torrents made by rqbit and by libtorrent. The tests are the
`bep52` module of `crates/librqbit/tests/protocol_interop.rs`
(`tests/protocol_interop/bep52.rs`) and run with the same `interop` job.

### What the oracle gained

- **Identity.** Every readiness message (also the scrape-only one) reports
  `info_hash_v1`, `info_hash_v2` (hex or null) and `files` (libtorrent's own
  layout), so each test compares libtorrent's identity with the maker's and
  rqbit's.
- **Metadata from peers.** `--info-hash-v1 HEX40` and/or `--info-hash-v2 HEX64`
  replace `--torrent`: libtorrent is added by hashes only and has to resolve
  the metadata, and for v2 the piece layers, from rqbit. It then emits a
  `metadata` event with the identity it derived from what it received. The mode
  is download, TCP, explicit loopback peers, no trackers, DHT, scraping,
  superseeding, selection or deferred verification.
- **`--make-torrent OUTPUT`** with `--torrent-version v2|hybrid` and
  `--piece-length` writes a torrent with `lt.create_torrent`, without a session
  or a listener, and reports its identity and file layout. It accepts no other
  option and refuses to overwrite.
- `oracle_v2_modes_reject_unsafe_and_incompatible_arguments` checks 24
  rejected argument combinations, none of which touches a peer canary. All
  existing loopback and isolation checks are unchanged.

### Scenarios (35 tests, all passing)

| Scenario | Tests |
| --- | --- |
| 1. Transfer from a `.torrent`, v2-only and hybrid, torrent made by rqbit and by libtorrent, both directions, and both dial directions | 12 `v2_*`/`hybrid_*` transfer tests |
| 2. Metadata and layers from peers: rqbit from a `btmh` magnet (v2-only, hybrid) and from a v1 magnet of a hybrid; libtorrent by hashes (v2 hash, both, v1 hash) | 3 + 4 |
| 3. Hybrid upgrade, in both dial directions | the 4 hybrid transfer tests with libtorrent- and rqbit-made torrents, and the Fast ones |
| 4. Selection of two files, v2-only and hybrid, both directions | 4 |
| 5. Restart from persistence, then a fresh libtorrent by hashes | 2 |
| 6. Dual swarm through a local HTTP tracker, both roles | 2 |
| 7. Fast on v2-only and upgraded hybrid connections, plus a v1 control | 6 + 1 |
| 8. v1 regression | the 35 existing tests, unchanged |

Every transfer goes through a recording loopback proxy (one record per
connection), so the evidence is on the wire:

- both identities agree between rqbit, libtorrent and the maker;
- a v2-only link uses the truncated v2 hash on both sides; a hybrid link is
  dialled with the v1 hash and the v2 bit and answered with the truncated v2
  hash, whoever dials;
- rqbit reports `v2_verified = true` and no missing layers, and its peers settle
  on `protocol_v2 = true`;
- from a `.torrent` with layers no hash message crosses; from a magnet, rqbit
  sends hash requests that libtorrent answers (and the reverse), on v2
  connections only. For a v1 magnet of a hybrid the metadata comes over a v1
  connection and the layers over a second, upgraded one.

### rqbit bugs found

1. **Allowed-fast set on upgraded connections.** rqbit made the BEP 6 set from
   the torrent's primary id (v1 for a hybrid) even on a v2 connection.
   libtorrent hashes the id of the connection: v1 on a v1 connection, the
   truncated v2 hash on a v2 or upgraded one. This was the open question of
   `rqbit-bep-todo.md`. Fix: `on_handshake` in
   `crates/librqbit/src/torrent_state/live/mod.rs` uses the truncated v2 hash
   when the connection is v2. Regression (hermetic, scripted dialler):
   `allowed_fast_set_is_made_from_the_hash_of_the_connection` in
   `protocol_phase6_bep52_swarms`, which failed before the fix. Interop
   evidence: the six `*_fast_*` tests.

No other rqbit bug was found. Two fixture and observation notes:

- The Phase 3 HTTP tracker fixture rejected libtorrent's announces:
  libtorrent sends `key` as eight hexadecimal digits, the fixture only accepted
  decimal. It now accepts both (unit test
  `http_announce_key_is_decimal_or_the_hexadecimal_libtorrent_sends`).
- A live peer exists a moment before its handshake is processed and shows
  `protocol_v2 = false` until then. Harmless (nothing is sent in that window),
  so the tests judge the state a peer settles in and that it never goes from v2
  back to not v2, not every sample.

### libtorrent behaviour recorded, not bugs

- libtorrent keeps padding entries in its file layout even for v2-only torrents,
  whose metainfo has none, so its file indexes differ from a naive count. The
  selection tests resolve indexes by path from the oracle's own file list.
- libtorrent computes the allowed-fast set from the whole IPv4 address, without
  BEP 6's `0xffffff00` mask, and sends 5 pieces in no particular order (rqbit
  sends 10, masked). A peer cannot check the other's set, so this does not break
  interoperability. The tests compare libtorrent's set with its own algorithm
  and rqbit's with BEP 6.
- libtorrent announces a hybrid under both hashes, each as its own HTTP announce.

### Not proven

- That libtorrent honours rqbit's allowed-fast set for a request made while
  choked on an upgraded connection (closed by slice 8a below). libtorrent does
  not verify a peer's set, and the 7b transfers finish by normal unchoking.
- uTP, DHT-only and UDP-tracker v2 or hybrid interop, private hybrids (out of
  scope of 7b; closed by slice 8a below), and clients other than libtorrent.

### Recorded runs (2026-12-30)

Oracle: libtorrent 2.1.2 from `nix-build scripts/protocol-oracle.nix`.

| Check | Result |
| --- | --- |
| Baseline, before any change | 35 passed |
| First full run with the 35 new tests | 70 passed |
| Full interop job, 5 consecutive runs, final tree | 70 passed each, no flake |
| Earlier 5 consecutive runs | 70 passed each |
| `bep52` module, 4 concurrent runs (CPU contention) | 35 passed each |
| Regression test before the rqbit fix | failed as intended |
| `protocol_phase6_bep52_swarms` after the fix | passed |
| librqbit lib and tests, without interop | 461 passed, 5 ignored |
| `librqbit-protocol-test-support` | 76 passed |
| Clippy, protocol test targets | no new warnings in touched files (13 existing in the librqbit lib) |

## BEP 52 slice 8a: the gaps 7b left open

Same pinned oracle, same `interop` job (`protocol_interop`: 70 tests before, 111
now) and the `linux` job (`protocol_linux`). Every scenario is hermetic
(loopback, ephemeral ports, local fixtures).

### What the harness gained

- **`UtpProxy`** (`tests/protocol_interop/utp_proxy.rs`): a UDP relay that
  forwards every datagram unchanged and keeps a copy, then rebuilds each uTP
  connection's byte stream per direction (data packets by sequence number,
  retransmissions dropped) and parses the BitTorrent handshake and messages from
  it into the same `RecordedWire` the TCP proxy fills. All the handshake, hash
  message and AllowedFast evidence of the TCP scenarios is available over uTP.
- **`RecordingDhtRoot`** (`tests/common/dht_root.rs`): a bootstrap DHT node that
  answers `ping`, `find_node`, `get_peers` and `announce_peer` and records every
  query (sender, hash, port, token validity). The rqbit DHT node can only say
  whether one given hash is stored, not which hashes were announced.
- **Oracle**: the metadata-from-peers mode (`--info-hash-v1/--info-hash-v2`)
  now also accepts `--transport utp` (it was TCP only). Nothing else in the
  oracle changed; its isolation checks are as strict as before (the rejection
  test swaps its one `--transport utp` case for `--superseed-leecher`, which is
  still rejected). DHT readiness needed no extension: the existing
  `--dht-bootstrap` mode works for v2 and hybrid torrents unchanged.

### Scenarios (41 new interop tests, 3 new namespace tests, 5 new rqbit-only swarm tests)

| Gap | Tests (module of `protocol_interop` / file) |
| --- | --- |
| 1. v2 over uTP | `bep52::utp`: 12 transfers (v2 and hybrid, torrent made by rqbit and by libtorrent, both directions, both dial directions), 4 Fast ones (AllowedFast set of the connection's id), `btmh` magnet over uTP (v2, hybrid) and a v1 magnet of a hybrid, libtorrent by hashes from rqbit over uTP (v2, hybrid by both and by v2) |
| 2. v2 over DHT only | `bep52::dht`: rqbit finds libtorrent by a `btmh` magnet (v2, hybrid) and by a v1 magnet (hybrid), libtorrent finds rqbit (v2, hybrid) |
| 3. v2 over a UDP tracker | `bep52::trackers`: UDP and HTTP, v2-only and hybrid, both directions (8 tests); rqbit to rqbit: `lifecycle_is_announced_under_every_id_of_v2_and_hybrid_torrents` (HTTP and UDP) |
| 4. Private hybrids | `bep52::trackers`: HTTP and UDP, both directions (4 tests); rqbit to rqbit: 4 `*_through_*_tracker_*` tests in `protocol_phase6_bep52_swarms` (2 public controls, 2 private) |
| 5. Local discovery only | `protocol_linux`: `v2_only_magnet_is_found_through_local_discovery_alone`, `hybrid_btmh_magnet_is_found_through_local_discovery_alone`, `private_hybrid_is_not_multicast_over_local_discovery_under_either_id` |
| 6. libtorrent and the allowed-fast set | `bep52::allowed_fast`: hybrid (upgraded connection) and v2-only |

What each proves:

1. **uTP.** Every 7b transfer runs again with uTP on both sides and no TCP. The
   wire evidence is the same as over TCP: a v2-only link on the truncated v2
   hash on both sides, a hybrid link dialled with the v1 hash and the v2 bit and
   answered with the v2 hash, no hash messages when both have the layers, hash
   requests answered by libtorrent for a magnet.
2. **DHT.** Nothing but a local DHT node connects the two clients. libtorrent
   announces exactly the torrent's ids: the truncated v2 hash for a v2-only
   torrent, and that plus the v1 hash for a hybrid. rqbit announces exactly the
   same ids. rqbit searches for the id of its magnet (and, once it has the
   identity, the other id of a hybrid); libtorrent as a downloader searches for
   every id of the torrent.
3. **Trackers.** The tracker hands out a recording proxy in front of the other
   side. Under every id, rqbit announces `started` first, periodically (the
   tracker asks for one second), `completed` once as a downloader, and `stopped`
   last; the same stats under both ids; nothing under any other id. libtorrent
   announces `started` under every id and `completed` as a downloader, and over
   HTTP `stopped` last.
4. **Private hybrids.** Peers come from the tracker alone. Both sides announce
   both ids. rqbit's DHT node (bootstrapped from the recording root) neither
   searches for nor announces either id, while it announces both ids for a
   public torrent in the same session (the positive control). A canary initial
   peer is never contacted. On the wire rqbit's extended handshake has no
   `ut_pex` and it sends no PEX message to libtorrent; for the public control it
   does advertise `ut_pex`. The LSD part is the namespace test of gap 5: a
   private hybrid is multicast under neither id while a public hybrid in the
   same session is multicast under both.
5. **Local discovery.** Two sessions with LSD on the loopback device and no DHT,
   no trackers and no peers. The downloader holds a `btmh` magnet only and
   multicasts the truncated v2 hash alone (the magnet cannot resolve before a
   seed exists); the seed is created afterwards and multicasts its ids (v2 only,
   or v1 and v2); the magnet resolves and downloads through that announce. The
   identity, `v2_verified` and the bytes are checked.
6. **Allowed fast.** rqbit seeds with one upload slot (`ChokeConfig`
   `upload_slots = 1`, no rotation), held by a raw interested peer, so
   libtorrent is never unchoked (no Unchoke frame to it is recorded). On a
   64-piece torrent rqbit advertises its 10-piece set (the BEP 6 set of the
   connection's v2 id, also on the upgraded hybrid connection). libtorrent says
   it is interested and requests, as 2 blocks each, exactly the 10 pieces of
   that set and no other; rqbit serves every request with the right bytes, and
   rejects none.

### rqbit bug found

**An unpause during the initial check was lost.** A torrent added from a `.torrent` with complete data, `paused: true` and
`overwrite: true`, then `session.unpause(&handle)`, never completed. Cause: a
torrent added paused runs its initial check and stays paused, and every
`ManagedTorrent::start` that found the torrent still initializing spawned its
own check task. The task of the paused start (the first one) finished first,
moved the torrent to Paused and returned; the task of the unpause then found
the state no longer initializing and quit. Nothing was left to make the torrent
live, although `is_paused()` was false. Fix
(`crates/librqbit/src/torrent_state/mod.rs`): one check runs per
initialization, a `start` during it only records its request (peers and paused
flag) and the check applies the latest request when it ends. It is a race: an
unpause after the check ended always worked, which is why it only showed when
the unpause came right after the add. Regression:
`protocol_phase8_pause` (v1, v2 and hybrid, unpaused right after the add; the
same three after the check as controls). The three race tests fail before the
fix and pass after it.

### libtorrent behaviour recorded, not bugs

- libtorrent sends `get_peers` for random targets (routing table refresh), so
  what it searched for is checked to include the torrent's ids, while what it
  announced is checked to be exactly them.
- libtorrent holds to its own announce interval whatever the tracker asks for
  (a tracker interval of one second), so its periodic announces are not
  observable; rqbit's are. Its `completed` and (over HTTP) `stopped` are.
- Over UDP libtorrent does not get its `stopped` announce out before the
  oracle process exits (observed for every UDP scenario), unlike over HTTP.
  rqbit's `stopped` is observed over both.
- A libtorrent downloader that finishes pauses and rechecks the torrent in the
  oracle (the completion recheck), so its announces read `started`,
  `completed`, `stopped`, `started`. That is the oracle's doing.
- When the tracker gives both clients the same address (a proxy), libtorrent
  opens a connection per swarm of a hybrid to it and closes the redundant ones at
  once, some before rqbit processed their handshake. Those connections never
  settle on a protocol in the peer snapshots, so the tracker scenarios judge
  every link on the wire and use the snapshots only as far as a peer settled.
- rqbit's `create_torrent` of a directory holding one file makes a single-file
  torrent; a test dataset must have two files for the multi-file layout.

### Not proven

- Clients other than libtorrent (no automatable independent v2 client exists:
  qBittorrent and Deluge use libtorrent, Transmission has no BEP 52).
- libtorrent's periodic announces and its `stopped` over UDP (see above).
- IPv6, encrypted (MSE) links and holepunching for v2 and hybrid.

### Recorded runs (2026-12-30)

| Check | Result |
| --- | --- |
| uTP tests, first run | 22 passed |
| DHT tests | 5 passed |
| UDP and HTTP tracker tests | 12 passed |
| Allowed-fast tests | 2 passed |
| `protocol_linux` (namespace job, 5 tests with the 3 new), final tree | passed |
| Full interop job, first run with everything | 111 passed |
| Full interop job, 4 consecutive runs | 111 passed each |
| Full interop job, 5 consecutive runs, final tree | 111 passed each, no flake |
| Full interop job, 5 consecutive runs, before the last harness fixes | 111 passed each |
| Full job, then 4 rounds of 4 concurrent `bep52` runs (CPU contention), final tree | 111 passed, then 16 runs of 76 passed |
| librqbit lib and tests, without interop, final tree | passed (472 passed, 5 ignored on an earlier run) |
| `protocol_phase8_pause` before the fix | 3 failed (race tests), 3 passed |
| `protocol_phase8_pause` after the fix | 6 passed |
| Clippy, protocol test targets, final tree | no warnings in the touched test files (13 existing in the librqbit lib, 10 in librqbit-dht, unchanged) |

Flakes met under contention and fixed in the harness (not rqbit bugs): the
oracle reported a downloader ready before libtorrent's initial check ended, and
libtorrent drops peers that connect meanwhile (the oracle now waits for the
check); a reserved-then-released listener port taken by another concurrent
process (sessions retry); `PeerWatch` started after the other side had
connected in short transfers (now started before); libtorrent's shutdown with
a UDP tracker takes up to its 5 s tracker timeout (tracker scenarios allow 20
s). One flake in a test slice 8a did not touch was seen once on the normal
suite and not on its rerun:
`metainfo_nodes_bootstraps_empty_dht_and_transfers_without_other_discovery`
(`protocol_phase4_dht`), "Condition failed: node.stats().routing_table_size == 0
(1 vs 0)"; suspected cause: the node learns a peer
before the test's precondition check.

One flake during development, fixed: a private-hybrid tracker scenario finished
before the peer snapshots caught a settled peer (3 tiny files), so the
snapshot assertion saw no peer. Such scenarios now accept an empty snapshot
(links are judged on the wire) but still fail on a peer that regressed or did
not settle on v2.

## BEP 52 slice 9: IPv6 and holepunching

Tests only; no rqbit source change was needed.

- `protocol_phase9_holepunch_v2` (7): BEP 55 rendezvous through hybrid and
  v2-only relays for all 9 mixes of v1, upgraded and v2 relay connections;
  NotConnected/NoSupport errors; holepunched connections that upgrade to v2 and
  transfer, with the real downloader as target and as initiator. The relay
  matches peers by endpoint within one live torrent, not by hash.
- `protocol_phase9_ipv6` (21): v2-only and hybrid over `[::1]`; HTTP and UDP
  tracker lifecycles under every id; real and recording DHT on `::1`
  (announce and lookup under every id); no BEP 6 allowed-fast set over IPv6.
- `protocol_interop/bep52_ipv6` (24): libtorrent 2.1.2 over IPv6 TCP, v2-only
  and hybrid, both directions, Fast, magnet resolution both ways. The oracle
  accepts exactly `[::1]:PORT` and reports `address_family`; IPv6 with uTP,
  trackers or DHT is rejected by the oracle.

libtorrent 2.1.2 sends a 5-piece allowed-fast set to IPv6 peers, although BEP 6
defines the set for IPv4 only; rqbit accepts it.

Not covered: holepunching with all three peers behind real NAT, uTP over IPv6,
IPv6 trackers/DHT with libtorrent as the peer.

### Recorded runs (2026-12-30)

| Check | Result |
| --- | --- |
| Holepunch v2/hybrid | 7 passed |
| IPv6 rqbit-to-rqbit | 21 passed |
| Interop job, merged tree | 135 passed |
| Linux namespace job, merged tree | 5 passed |
| `dual_family` tracker test, 10 repeats after a port clash during parallel runs | 10 passed |

## BEP 19: web seeds

A torrent's `url-list` (a string or a list) and `AddTorrentOptions::web_seeds` name HTTP
servers that have the torrent's files. Each one gets a task that reserves pieces from the
piece tracker as a peer would (under a made-up address, so stealing and releasing work), reads
them with `Range` requests (one request for a run of consecutive pieces of one file, see
"Batches") and hands them to the code that handles a peer's chunks, which writes them and checks
the hash. Private torrents may use web seeds. A web seed never takes a piece from a peer, and a
peer can take a piece over from a web seed that is slow with it.

| Requirement | Implementation | Test |
| --- | --- | --- |
| URLs: single file as is, or with the name when the URL ends in `/`; folder = URL + name + path, percent-encoded from the raw bytes of the metainfo | `web_seed.rs` (`file_url`, `WebSeedLayout`) | unit tests; libtorrent 2.1.2 requests the same paths (`protocol_interop/web_seeds.rs`) |
| A piece may span files; padding (BEP 47, v2 gaps) is zero-filled and never requested | `web_seed.rs` (`segments`) | `a_folder_torrent_downloads_file_by_file_and_never_asks_for_padding`; libtorrent never asks for padding either |
| Only `206` with the `Content-Range` that was asked for and the file size of the torrent is used | `torrent_state/live/web_seed.rs` | unit tests; `a_web_seed_that_ignores_range_is_dropped_after_one_request` |
| Wrong bytes: the piece fails its hash, three strikes and the web seed is not used again, the pieces go back | `CorruptPiece` in `piece_receive.rs` | `a_web_seed_that_sends_wrong_bytes_is_banned_after_three_pieces` (without the ban the bad seed was asked 211 times, not 3) |
| `404` skips the file, `401`/`403` or a server that ignores `Range` drops the web seed, other failures back off (1 s doubling to 60 s) | `FetchError::remedy` | `each_failure_has_the_remedy_that_fits_it` (fails if an ignored range becomes a retry) |
| Download limits and counters | `wait_for_download_ratelimits`, fetched bytes of the torrent and the session | `a_single_file_torrent_downloads_from_a_web_seed_alone` |
| Options and restarts | `AddTorrentOptions::web_seeds`, `SerializedTorrent::web_seeds` (JSON; Postgres column `web_seeds`) | `web_seeds_survive_a_restart_and_are_used_after_it` (fails with `[]` if the list is not stored) |
| Timers and limits | `WebSeedOptions` (`first_byte_timeout`, `read_timeout`, `min_rate`, backoff, `max_strikes`, `idle_recheck`, `max_batch_bytes`); a request may take `first_byte_timeout` plus bytes asked / `min_rate` in all | `protocol_web_seeds_options.rs`: a trickling server, a body that stops half way, strikes, backoff |
| Memory | The body is cut into chunks as it arrives and each chunk is written at once: a chunk and one network read are held, never a piece or a batch | `protocol_web_seeds_memory.rs` (a 1 GiB piece) and `protocol_web_seeds_batch_memory.rs` (a batch larger than the address space the test allows), both under `RLIMIT_AS`; a mutant that collects the body aborts them |
| v2 and hybrid | Padding (v2 gaps, BEP 47 `.pad` files) is zero-filled, never requested, and ends a run of pieces; names are the raw bytes of the metainfo | `protocol_web_seeds_v2.rs` (single file, folders, empty files, odd names, private, as option and as `url-list`) |
| Magnet links | `ws=` parameters of a magnet are web seeds of the torrent | `protocol_web_seeds_magnet.rs` (v1, v2-only and hybrid magnets, across a restart, metadata from a peer) |
| Creating | `CreateTorrentOptions::web_seeds`, `rqbit share --web-seed URL` (repeatable) and `POST /torrents/create?web_seeds=` write a `url-list` | `protocol_web_seeds_create.rs` (v1, v2 and hybrid torrents, single file and folder, are downloaded from the web seed alone; a bad web seed creates nothing) |
| Adding and removing while the torrent runs | `ManagedTorrent::add_web_seed` / `remove_web_seed`; `GET`, `POST` and `DELETE /torrents/{id}/web_seeds` (JSON body `{"url": "..."}`); at most 32 per torrent; a removed web seed stays removed after a restart | `torrent_state/web_seeds/tests.rs` (a removal abandons the request and gives every reserved piece back; ids are never reused), `protocol_web_seeds_runtime.rs` (restarts; seeds from a magnet and from the `url-list`) |
| Stats | `GET /torrents/{id}/stats/v1`, `live.web_seeds`: per web seed `id`, `url` (a query is written `?[redacted]`, there is no fragment), `state` (`{"type": "idle" or "fetching" or "backing_off" or "disabled" or "banned", ...}`), `requests` (every HTTP request that was sent, each hop of a redirect included), `fetched_bytes`, `pieces_ok`, `failures`, `strikes`, `last_error` | `protocol_web_seeds_stats.rs`, including a test that no token of a URL reaches a log line at TRACE |
| Web seeds and peers in one download | One piece tracker: reservation, stealing, bans and pauses work the same for both | `protocol_web_seeds_mixed.rs`: a peer takes a piece over from a web seed, a peer that leaves gives its piece back for the web seed, a web seed that sends wrong bytes is banned and the peer completes the torrent, pause and unpause with both sources |

The test server (`librqbit_protocol_test_support::web_seed::WebSeedServer`) records every
request and injects faults (ignored range, 404, 403, 500, wrong bytes, truncation, redirect,
held responses).

### Batches

One request gets several consecutive pieces of one file. `WebSeedOptions::max_batch_bytes`
(default 4 MiB; at most one piece, or `0`, is one request per piece) bounds how many bytes of
pieces a web seed reserves for one request. On loopback, a file of 64 pieces of 256 KiB took 64
requests and 144 ms with a request per piece, and 4 requests and 40 ms with 4 MiB (60 ms with
1 MiB).

- A run ends at the end of a file, at padding that separates two files, at a piece that holds the
  end of one file and the start of the next (that piece is got on its own), at a file that the
  server cannot give, and at a piece that is not waiting in the queue (reserved, had, or not
  selected). Nothing is stolen to fill a run.
- The answer is cut into pieces as it arrives. Each piece goes through what a single piece goes
  through: written chunk by chunk, checked when the last chunk is written.
- A piece that fails its check is one strike and the rest of the batch goes on (the answer is
  where the next piece starts); the last strike bans the web seed and gives the rest back.
- A server may answer with less of the range than was asked (RFC 9110). If it starts at the
  right byte, the pieces that are complete are kept, the rest is given back and asked for again,
  and there is no strike. An answer that starts anywhere else, or one that is shorter than the
  first piece, is the wrong range.
- A piece that a peer takes over, or completes, while the batch is on its way is read and dropped
  without being written or counted, and the rest goes on. A pause, a removal of the web seed, or
  any failure gives every piece that was not completed back.
- A file that is deselected in the middle of a batch is not got on with. A piece that is given
  back after its file was deselected is not queued again (a bug that was found here: it was).
- The time a request may take is for all the bytes of the batch.
- The state of a web seed, `fetching {piece}`, is the piece that the answer is at.

Tests: `protocol_web_seeds_batch.rs` (request counts and exact ranges for single files, padding,
folders, empty files and the short last piece; strikes and bans in the middle of a batch; short
and broken answers; pause; two web seeds; deselection; steals and completions in the middle),
`torrent_state/live/web_seed/batch_tests.rs`, `piece_tracker.rs` and `chunk_tracker.rs` unit tests.

### Which addresses may be asked

One policy (`url_policy.rs`, `policy_http.rs`) judges the addresses of web seeds, HTTP and HTTPS
trackers, UDP trackers and `.torrent` URLs. A host name is looked up before each request and each
redirect, and the connection is made to the address that was judged.

- Web seeds: loopback, link-local (cloud metadata), unspecified, multicast and other reserved
  addresses are refused. Private networks are allowed, but a web seed on one may not have a query
  string, and a web seed on a public address may not redirect to a private or local one.
  `SessionOptions::allow_local_web_seeds` (`--allow-local-web-seeds`, `RQBIT_ALLOW_LOCAL_WEB_SEEDS`)
  turns the address rules off for web seeds; the scheme, the limit of 5 redirects, loops and
  https-to-http redirects stay checked.
- Trackers and `.torrent` URLs: loopback and private networks are allowed (a tracker on the local
  network is normal), the always-blocked classes are not, and a public address may not redirect to
  a loopback or private one. An HTTP tracker on loopback needs a path that has an `announce` or
  `scrape` segment. There is no opt-out. A `.torrent` fetched from a URL is limited to 64 MiB.
- Query strings and fragments of a web seed URL are not written to stats, errors or logs (a
  query is `?[redacted]`): signed URLs carry their token there.

libtorrent's `ssrf_mitigation` does less than this, and is not "block private and loopback":
a web seed on the local network may not have a query string, a web seed on a global address may
not redirect into the local network, and an HTTP tracker on loopback needs a path that starts
with `/announce`. rqbit relaxes the last rule, because scrape URLs and keys in the path
(`/<key>/announce`) are normal and existing users have them.

Tests: `url_policy.rs`, `policy_http/tests.rs` and `session/web_seed_http/tests.rs` (classes,
redirects, names that move between the lookup and the connection, real servers), and
`protocol_web_seeds_lifecycle.rs`.

### File names from a torrent

A web seed makes rqbit write the files of a torrent, so the names in a torrent matter as much as
its URLs. `librqbit_core::path_safety` refuses a torrent that has an empty component, `.`, `..`, a
path separator or a NUL byte in a name, on every platform. Names that only Windows cannot have
(device names, characters it forbids, trailing dots and spaces, drive prefixes) are rewritten by
a function of the name alone, as libtorrent does, so every code path agrees on the name on disk.
The storage layer checks the joined path again.

### rqbit bugs found while doing this

| Bug | Fix |
| --- | --- |
| File names that start with a byte order mark (`FF FE 2E 00 2E 00` and the like) decoded to `..`: a torrent could create files outside the output folder (shown end to end at the base commit) | `decode_without_bom_handling`; structural problems refused; a gate in `TorrentMetadata::new` |
| v1 metadata: a piece length of any size, a `pieces` string of the wrong length, `.` and empty path components, unchecked sums | `MAX_PIECE_LENGTH`, typed `Lengths::new` errors, checked sums |
| Creating a torrent from a file with a non-UTF-8 name failed; the create endpoint set the wrong headers | Both fixed (`protocol_web_seeds_create.rs`) |
| A torrent that the session stopped at shutdown was stored as paused by the user, and started paused after a restart (about 1 run in 20 of the hybrid restart tests) | `Session::stop` marks the pause as a shutdown; the stores persist the user's pause only (`src/tests/shutdown_persistence.rs`) |
| The info hashes of a hybrid torrent were registered with LSD one at a time | `LocalServiceDiscovery::announce_all` |
| A v2 or hybrid peer that sends no bitfield was not asked for piece layers | Layers are requested after `BITFIELD_WAIT` (1 s) |
| A `.torrent` fetched from a URL had no size limit | 64 MiB, typed `TorrentFileTooLarge` |
| Adding a `.torrent` logged the whole file at TRACE, with every URL and token in it | The dump is gone; a test fails if a token reaches the log |
| A piece given back after its file was deselected was queued again | `mark_piece_broken_if_not_have` queues only a selected piece |

### Not proven, not done

- Windows: the rules for names that only Windows cannot have are tested through a platform flag,
  not on Windows. Component length and `MAX_PATH` are not handled. A v2 symlink target is not
  remapped after a name was made unique (this predates the web seed work).
- A proxy that resolves names itself (`socks5h`, an HTTP proxy from the environment) cannot be
  pinned to the address that was judged. rqbit's own proxy option accepts `socks5://` only.
- Host names in a tracker's response (peers) are not filtered; at most 50 are used.
- The HTTP API returns the full URLs of web seeds (a client needs them to remove one); stats,
  errors and logs have the redacted form.
- If a peer takes the first piece of a batch before the request is sent, the request still asks
  for that piece and drops it: one wasted piece in a narrow window.
- There is no CLI subcommand to add or remove a web seed of a running torrent; the API has it.
- Hybrid LSD downloads time out once in a while under extreme load (about 40 busy tasks): not
  explained. `protocol_phase5_nat` has fixed sleeps of 12 s and 22 s and failed once in a run
  while the disk was full: not explained. `tests::e2e::test_e2e_download_tcp` times out when two
  CPUs are shared with four busy loops (it does without web seeds or batching): a 32-peer test
  with a fixed deadline. All of these are in the backlog.

### Recorded runs (2026-12-31)

| Check | Result |
| --- | --- |
| Whole workspace with the Linux and interop features, a Postgres database and the oracle | 1977 passed, 0 failed, 7 ignored (six that were ignored before, and the batching `measure`, which is a measurement that is run by name) |
| Six of the web seed test files (web seeds, magnet, create, v2, options, batch), 10 runs with 4 busy loops on the 4 CPUs they ran on | 76 passed in each run |
| libtorrent 2.1.2 downloading from the test server alone | passed, in the full run above |

## Message stream encryption (MSE/PE)

MSE (the Vuze/libtorrent protocol encryption, not a BEP) is obfuscation: a Diffie-Hellman key
exchange (768-bit, the prime of the specification, generator 2) derives two RC4 keys from the
shared secret and the torrent's id (the stream key, SKEY), after random padding, and the
BitTorrent handshake travels inside it. It hides the protocol from filters that look for the
handshake. It does not authenticate anyone (a man in the middle is not stopped), the keys are
weak, and RC4 is RC4. `--encryption` chooses the policy, see the README.

The exchange is in the `librqbit-mse` crate (no dependency on librqbit: the handshakes for both
sides, RC4, the stream wrappers). The session side is `session/listener.rs` (incoming),
`peer_connection/dial.rs` (outgoing, with the fallback), `peer_encryption.rs` (what a finished
handshake is put on the connection's halves with).

| Requirement | Implementation | Test |
| --- | --- | --- |
| The prime, RC4 (first 1024 bytes of the stream dropped), the key derivation, the handshake bytes | `librqbit_mse` `dh`, `rc4`, `keys`, `handshake` | byte-exact wire vectors generated by an independent Python implementation (`tests/reference_vectors.py`); RFC 6229 RC4 vectors |
| Limits: pad at most 512 bytes, sync windows 532 and 520 bytes, initial payload at most 65535, degenerate keys (0, 1, P-1, at least P) refused, every read under the handshake timeout | `handshake.rs`, `dh.rs` | the crate's tests with a paused clock; a mutant for each bound fails one (window and pad bounds off by one, key 1 accepted, no timeout) |
| The stream wrappers keep the key stream aligned across partial reads and writes, and decrypt the bytes that came with the handshake | `stream.rs` | one-byte reads and writes, a write that is cut off; mutants for leftover bytes not decrypted and a dropped partial write |
| A peer that starts MSE is recognised at the first wrong byte of the BitTorrent handshake's 20-byte start; what was read is given back | `Handshake::check_prefix`, `MseReader::replay`, `listener.rs` | `mse_tests.rs` (the handshake in steps of 1, 7, 19, 20, 21 and 68 bytes), `protocol_mse_incoming.rs` |
| `ReadBuf::read_handshake` reads a handshake that arrives in several reads, and refuses a stream that is not one at its first wrong byte | `read_buf.rs` | five tests with a reader that hands out bytes in steps |
| Policy: `Disabled` refuses MSE, `Required` refuses plain connections, and a refused connection is sent nothing | `listener.rs` | `the_policy_decides_which_starts_are_accepted`, `required_refuses_a_plain_handshake_and_sends_nothing`, `disabled_refuses_mse_and_sends_nothing_but_accepts_plain` (mutants: the `Disabled` arm and the `Required` arm removed) |
| Incoming: every protocol id of every torrent is a possible stream key (the v1 hash, the truncated v2 hash, both for a hybrid); the handshake has to name the torrent MSE asked for | `receive_mse`, `HandshakeIsNotTheMseTorrent` | `protocol_mse_incoming.rs` for v1, v2-only and hybrid (a mutant that looks up the v1 id only fails three); a handshake for another torrent gets a typed error and nothing is sent |
| Outgoing: MSE first, a second, plain connection if it fails (`Enabled`), plain first (`--encryption-first plain`), never a plain byte under `Required`; `on_connected` once; the stream key is the id the peer is dialed with | `dial.rs` | `peer_connection/tests/mse_outgoing.rs` (24 tests; mutants: `Required` falls back, `Disabled` retries with MSE, no fallback, the wrong stream key, `on_connected` on every connect, a dead stream reused, the MSE timeout not applied) |
| Timeouts: a peer that starts MSE and goes quiet is dropped after the MSE timeout, and cannot take more slots than the limit of pending handshakes | `listener.rs`, `EncryptionOptions::handshake_timeout` | `mse_tests.rs` with a paused clock (`silent_mse_connections_never_take_more_slots_than_the_limit`) |
| Per-peer stats `encryption` (`none`, `plaintext`, `rc4`; absent until the handshake is processed) and the counters `mse_incoming`, `mse_incoming_failed`, `mse_outgoing`, `mse_fallbacks`, `mse_outgoing_failed` (JSON and Prometheus) | `on_encryption_negotiated`, `session_stats` | `the_peer_stats_say_how_each_connection_is_protected` (three connections at once, each found by its address), the four `the_stats_of_a_peer_...` tests against a seeder that holds the connection, a unit test for the JSON |
| Two real sessions transfer a torrent, for v1, v2-only and hybrid, with every pairing of policies that matters | | `protocol_mse_sessions.rs` |
| rqbit against libtorrent 2.1.2: policy, level and `prefer_rc4` on both sides, rqbit dialing and dialed, leeching and seeding, TCP and uTP, with the raw bytes of the connection tapped | `protocol_interop/mse.rs` (a table of 12 rows, 58 cases) | passes, see below |

### What libtorrent 2.1.2 does (recorded with a test peer built from `librqbit-mse`)

`protocol_interop/mse_behaviour.rs`, `mse_libtorrent.rs`; TCP and uTP agree.

| libtorrent dials (its `out_enc_policy`, `allowed_enc_level`) | What it does |
| --- | --- |
| Defaults (enabled, both, `prefer_rc4` false) | MSE first, offering plain data and RC4; `prefer_rc4` changes nothing about the offer |
| `rc4` or `plaintext` level | Offers only that |
| Enabled, and the peer closes the MSE attempt or refuses its offer | A second connection, plain |
| Forced, and the offer is refused | The handshake fails |
| Disabled | A plain handshake, no MSE |

| libtorrent is dialed | Outcome |
| --- | --- |
| Defaults, offered both | Chooses plain data (RC4 with `prefer_rc4`, or when only RC4 is allowed) |
| Offered only what it allows | Takes it |
| Forced with RC4 and offered plain data only, or the other way round | Refuses ("unsupported encryption mode") |
| Disabled, and the peer starts MSE | Refuses ("incoming encrypted connections disabled") |
| Enabled, a plain handshake | Answers it, at any level |
| Forced, a plain handshake | Refuses ("incoming regular connections disabled") |

The stream key (SKEY) libtorrent uses, asked of it directly:

| Torrent | When libtorrent dials | When libtorrent is dialed |
| --- | --- | --- |
| v1 | the v1 hash | the v1 hash |
| v2-only | the first 20 bytes of the v2 hash (`InfoHashes::v2_truncated`) | the first 20 bytes only |
| hybrid | the v1 hash | either the v1 hash or the first 20 bytes of the v2 hash |

The last 20 bytes of the v2 hash, and anything else, are refused ("invalid info-hash"). The hash
in the handshake inside the MSE stream is the stream key. rqbit's listener therefore looks for
every protocol id of every torrent, and dials with the id the peer is dialed with.

On the wire: a plain connection starts with the BitTorrent header in both directions; with RC4
neither direction has the header or the payload; with the plain-data level the receiver's
handshake and the payload are in the clear (the initiator's handshake is the initial payload,
which is always RC4), after an obfuscated key exchange.

### What the baseline of the whole suite found

With MSE first as the default, 47 tests failed. Every one is a test that scripts a peer's
handshake byte by byte and now reads a key exchange where it expects the BitTorrent handshake.
Their session builders set the policy to `Disabled` (one helper per test binary with the
reason: `common::plain_peer_opts`, `peer_connection::tests::no_encryption`); no assertion was
changed.

| Finding | What was done |
| --- | --- |
| **libtorrent does not upgrade a hybrid connection that started with MSE.** rqbit dials a hybrid with its v1 hash and the v2 bit. A plain connection is answered with the truncated v2 hash (the upgrade: hash requests, piece layers, `v2_verified`); inside an MSE handshake libtorrent answers with the v1 hash, and the connection stays v1. The download is complete and checked with the v1 hashes, the v2 hashes are not verified. | Pinned by `hybrid_over_mse_is_not_upgraded_by_libtorrent` and `hybrid_over_a_plain_connection_is_upgraded_by_libtorrent`. The interop tests that need the v2 layers from libtorrent for a hybrid torrent use encryption disabled (`peer_opts_for`). Not fixed: see "Not proven, not done" |
| A plain stream whose first byte is not `0x13` is now taken for MSE: under the default policy it is held until the MSE timeout instead of failing at once | A listener test that sent 68 zero bytes runs with the policy `Disabled` (its subject is the handshake check, not MSE) |
| The oracle's events were read before they arrived | `wait_report` before the checks of a connected case |

### Not proven, not done

- MSE is not authentication. Nothing here makes a connection secret.
- `--encryption enabled` with `--encryption-level rc4` is not a guarantee of RC4: a peer that
  cannot take an RC4-only offer is dialed again plain. `required` with `rc4` is the guarantee.
- A peer that does not speak MSE costs two connections every time it is dialed: there is no
  memory of peers that failed (libtorrent has none either). A peer that ignores the key
  exchange and waits for a handshake costs the MSE timeout (5 s) as well.
- A hybrid torrent dialed over MSE by rqbit stays a v1 connection to libtorrent. A remedy would
  be to dial hybrids with the v2 id (libtorrent accepts it), but a client that only knows the v1
  id of a hybrid would then refuse the MSE attempt.
- uTP and SOCKS are exercised by the interop table (uTP) and by the shared code path (both use
  the same boxed streams); the uTP cases where the connection is refused are not run, as there is
  no deterministic signal that an attempt is over.
- The handshake costs about a millisecond of CPU (a 768-bit modular exponentiation, not constant
  time): not measured under load, not moved to a blocking thread.
- The read path through the RC4 wrapper does not use vectored reads.
- The oracle's `peer_info` flags for encryption are best effort (a short connection can end
  before the oracle looks); the checks use its log lines.
