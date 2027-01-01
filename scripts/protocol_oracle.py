import argparse
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import select
import sys
import threading
import time
import warnings
from urllib.parse import urlsplit


EXPECTED_VERSION = "2.1.2"
CONTROL_LIMIT = 4096
POLL_INTERVAL = 0.05
# With --report-peers the loop looks at the peers' flags this often: a connection that carries a
# small torrent is over in a few tens of milliseconds.
REPORT_POLL_INTERVAL = 0.005
IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
# libtorrent's `enc_policy` (pe_forced, pe_enabled, pe_disabled) and `enc_level` (pe_plaintext,
# pe_rc4, pe_both); checked against the binding at startup.
ENCRYPTION_POLICIES = {"forced": 0, "enabled": 1, "disabled": 2}
ENCRYPTION_LEVELS = {"plaintext": 1, "rc4": 2, "both": 3}
# The lines of libtorrent's peer log that tell how a connection was set up: the MSE steps
# (`*** ENCRYPTION [ crypto provide : [ plaintext rc4 ] ]`) and the plain handshake.
PEER_LOG_SETUP = re.compile(r"(?<![A-Z_])(ENCRYPTION|HANDSHAKE) \[")
# The alert queue is large in --report-peers mode: the peer log says a line per message.
REPORT_ALERT_QUEUE_SIZE = 1_000_000


class OracleError(Exception):
    pass


def parse_timeout(value):
    try:
        seconds = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be a positive number") from error
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("timeout must be finite and positive")
    return seconds


def parse_port(port_text):
    if not port_text.isascii() or not port_text.isdecimal():
        raise argparse.ArgumentTypeError("peer must be HOST:PORT")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("peer port must be between 1 and 65535")
    return port


def parse_ipv4_peer(value):
    """A numeric IPv4 loopback HOST:PORT. Used for trackers and DHT bootstrap nodes."""
    host, separator, port_text = value.rpartition(":")
    if not separator or not host or not port_text.isascii() or not port_text.isdecimal():
        raise argparse.ArgumentTypeError("peer must be HOST:PORT")
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError as error:
        raise argparse.ArgumentTypeError(
            "peer HOST must be a numeric IPv4 loopback address; DNS is not allowed"
        ) from error
    if not address.is_loopback:
        raise argparse.ArgumentTypeError("peer HOST must be an IPv4 loopback address")
    return str(address), parse_port(port_text)


def parse_peer(value):
    """An explicit peer: a numeric IPv4 loopback HOST:PORT, or exactly [::1]:PORT.

    No DNS, no scope ids, no IPv4-mapped IPv6 and no other IPv6 address.
    """
    if not value.startswith("["):
        return parse_ipv4_peer(value)
    host, separator, port_text = value.rpartition("]:")
    host = host[1:]
    if not separator or not host or not port_text.isascii() or not port_text.isdecimal():
        raise argparse.ArgumentTypeError("peer must be [IPV6]:PORT")
    try:
        address = ipaddress.IPv6Address(host)
    except ipaddress.AddressValueError as error:
        raise argparse.ArgumentTypeError(
            "peer HOST must be the numeric IPv6 loopback address ::1; DNS is not allowed"
        ) from error
    if "%" in host or address != IPV6_LOOPBACK:
        raise argparse.ArgumentTypeError("peer HOST must be the IPv6 loopback address ::1")
    return str(address), parse_port(port_text)


def peer_is_ipv6(peer):
    return ":" in peer[0]


def parse_hex_hash(length):
    def parse(value):
        if len(value) != length or not value.isascii() or any(
            character not in "0123456789abcdef" for character in value
        ):
            raise argparse.ArgumentTypeError(
                f"info hash must be {length} lowercase hexadecimal characters"
            )
        return value

    return parse


def parse_piece_length(value):
    if not value.isascii() or not value.isdecimal():
        raise argparse.ArgumentTypeError("piece length must be a decimal integer")
    length = int(value)
    if not 16384 <= length <= 16 * 1024 * 1024 or length & (length - 1):
        raise argparse.ArgumentTypeError(
            "piece length must be a power of two between 16384 and 16777216"
        )
    return length


def parse_only_files(value):
    indexes = value.split(",")
    if len(value) > CONTROL_LIMIT or any(
        not index.isascii() or not index.isdecimal() for index in indexes
    ):
        raise argparse.ArgumentTypeError("only-files must be comma-separated file indexes")
    return sorted({int(index) for index in indexes})


def validate_local_web_seed(value):
    """A BEP 19 web seed URL: HTTP, numeric IPv4 loopback, explicit port, printable ASCII."""
    if not isinstance(value, str) or any(not 33 <= ord(character) <= 126 for character in value):
        raise OracleError("web seed URL must contain printable ASCII without whitespace")
    try:
        parsed = urlsplit(value)
        if parsed.scheme != "http":
            raise ValueError("only HTTP web seeds are supported")
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError("web seed credentials and fragments are not allowed")
        parse_ipv4_peer(parsed.netloc)
    except (ValueError, argparse.ArgumentTypeError) as error:
        raise OracleError(
            f"web seed must be an HTTP numeric IPv4 loopback URL with an explicit "
            f"port between 1 and 65535: {value!r}: {error}"
        ) from error
    return value


def validate_local_tracker(value):
    if not isinstance(value, str) or any(not 33 <= ord(character) <= 126 for character in value):
        raise OracleError("tracker URL must contain printable ASCII without whitespace")
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "udp"):
            raise ValueError("only HTTP and UDP trackers are supported")
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError("tracker credentials and fragments are not allowed")
        parse_ipv4_peer(parsed.netloc)
    except (ValueError, argparse.ArgumentTypeError) as error:
        raise OracleError(
            f"tracker must be an HTTP/UDP numeric IPv4 loopback URL with an explicit "
            f"port between 1 and 65535: {value!r}: {error}"
        ) from error
    return value


class ControlInput:
    def __init__(self, allow_verify=False):
        self.descriptor = sys.stdin.fileno()
        self.buffer = b""
        self.closed = False
        self.allow_verify = allow_verify
        self.verify_requested = False

    def parse_command(self, command):
        try:
            value = json.loads(command)
        except (ValueError, UnicodeError) as error:
            raise OracleError("stdin command must be JSON: {\"stop\":true}") from error
        if (
            self.allow_verify
            and isinstance(value, dict)
            and len(value) == 1
            and value.get("verify") is True
        ):
            self.verify_requested = True
            return False
        if not isinstance(value, dict) or len(value) != 1 or value.get("stop") is not True:
            raise OracleError("only stdin command {\"stop\":true} is accepted")
        return True

    def poll_stop(self, wait):
        if self.closed:
            time.sleep(wait)
            return False
        readable = select.select([self.descriptor], [], [], wait)[0]
        if not readable:
            return False
        chunk = os.read(self.descriptor, CONTROL_LIMIT + 1)
        self.buffer += chunk
        if len(self.buffer) > CONTROL_LIMIT:
            raise OracleError("stdin command exceeds 4096 bytes")
        if b"\n" in self.buffer:
            command, self.buffer = self.buffer.split(b"\n", 1)
            return self.parse_command(command)
        if not chunk:
            self.closed = True
            if self.buffer:
                return self.parse_command(self.buffer)
        return False


def emit(event):
    print(json.dumps(event, separators=(",", ":")), flush=True)


def expire(timeout):
    message = f"protocol oracle: overall timeout after {timeout:g} seconds\n"
    try:
        os.write(sys.stderr.fileno(), message.encode())
    finally:
        os._exit(1)


def identity(hashes):
    """The v1 and v2 info hashes of a libtorrent info_hash_t as (hex or None, hex or None)."""
    return (
        str(hashes.v1) if hashes.has_v1() else None,
        str(hashes.v2) if hashes.has_v2() else None,
    )


def policy_name(value):
    return next(name for name, number in ENCRYPTION_POLICIES.items() if number == int(value))


def level_name(value):
    return next(name for name, number in ENCRYPTION_LEVELS.items() if number == int(value))


def endpoint_text(endpoint):
    host, port = endpoint
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def peer_event(lt, alert):
    """One {"peer_event": ...} message for the alerts that say how a peer connection went.

    Used with --report-peers. `log` carries a line of libtorrent's peer log about the
    encryption handshake (`crypto provide`, `crypto select`, the policy) or the plain handshake;
    `connect`, `disconnected` and `error` carry libtorrent's own text, error code included (an
    MSE failure is in there: "incoming encrypted connections disabled", ...).
    """
    if isinstance(alert, lt.peer_log_alert):
        # `message()` is "<pid> peer <endpoint> *** ENCRYPTION [ crypto select: rc4 ]"; the
        # log line's own `log_message()` has only the part in brackets.
        text = alert.message()
        if not PEER_LOG_SETUP.search(text) or "block s =" in text:
            return None
        event = {"kind": "log", "text": text.strip()}
    elif isinstance(alert, lt.peer_connect_alert):
        event = {"kind": "connect", "text": alert.message()}
    elif isinstance(alert, lt.peer_disconnected_alert):
        event = {
            "kind": "disconnected",
            "text": alert.message(),
            "error_code": alert.error.value(),
            "error": alert.error.message(),
            "operation": str(alert.op),
        }
    elif isinstance(alert, lt.peer_error_alert):
        event = {
            "kind": "error",
            "text": alert.message(),
            "error_code": alert.error.value(),
            "error": alert.error.message(),
            "operation": str(alert.op),
        }
    else:
        return None
    event["endpoint"] = endpoint_text(alert.endpoint)
    return {"peer_event": event}


def peer_view(lt, info):
    """libtorrent's own view of one peer connection (`peer_info`), as it is at this moment.

    `encryption` is `rc4` or `plaintext` for an MSE connection (the stream after the handshake
    is RC4 or plain) and `none` for a connection without MSE, or one whose handshake is still
    going on (`handshaking`).
    """
    flags = info.flags
    if flags & lt.peer_info.rc4_encrypted:
        encryption = "rc4"
    elif flags & lt.peer_info.plaintext_encrypted:
        encryption = "plaintext"
    else:
        encryption = "none"
    return {
        "endpoint": endpoint_text(info.ip),
        "outgoing": bool(flags & lt.peer_info.local_connection),
        "connecting": bool(flags & lt.peer_info.connecting),
        "handshaking": bool(flags & lt.peer_info.handshake),
        "encryption": encryption,
        "rc4_encrypted": bool(flags & lt.peer_info.rc4_encrypted),
        "plaintext_encrypted": bool(flags & lt.peer_info.plaintext_encrypted),
    }


def file_list(lt, info):
    """libtorrent's own view of the file layout, padding entries included."""
    layout = info.layout()
    return [
        {
            "index": index,
            "path": layout.file_path(index),
            "size": layout.file_size(index),
            "pad": bool(layout.file_flags(index) & lt.file_storage.flag_pad_file),
        }
        for index in range(layout.num_files())
    ]


def run_make(lt, arguments):
    """Create a v2-only or hybrid .torrent with lt.create_torrent; no session is started."""
    if (
        arguments.torrent is not None
        or arguments.mode is not None
        or arguments.transport != "tcp"
        or arguments.peer
        or arguments.only_files is not None
        or arguments.defer_completion_recheck
        or arguments.superseed_leecher
        or arguments.plaintext
        or arguments.encryption is not None
        or arguments.encryption_level is not None
        or arguments.prefer_rc4
        or arguments.report_peers
        or arguments.allow_local_trackers
        or arguments.scrape_only
        or arguments.dht_bootstrap
        or arguments.info_hash_v1 is not None
        or arguments.info_hash_v2 is not None
        or arguments.ipv6
    ):
        raise OracleError(
            "--make-torrent requires only --root, --torrent-version and --piece-length"
        )
    if arguments.torrent_version is None or arguments.piece_length is None:
        raise OracleError("--make-torrent requires --torrent-version and --piece-length")
    content = arguments.root.resolve(strict=True)
    if not (content.is_dir() or content.is_file()) or content.is_symlink():
        raise OracleError(f"--root must be an existing file or directory: {content}")
    output = arguments.make_torrent.absolute()
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise OracleError(f"--make-torrent output must be a new file in an existing directory: {output}")
    storage = lt.file_storage()
    flags = lt.create_torrent.v2_only if arguments.torrent_version == "v2" else 0
    with warnings.catch_warnings():
        # The pinned 2.1.2 bindings only offer the deprecated file_storage constructors.
        warnings.simplefilter("ignore", DeprecationWarning)
        lt.add_files(storage, str(content))
        creator = lt.create_torrent(storage, piece_size=arguments.piece_length, flags=flags)
    lt.set_piece_hashes(creator, str(content.parent))
    encoded = lt.bencode(creator.generate())
    info = lt.torrent_info(lt.bdecode(encoded))
    hashes = info.info_hashes()
    if arguments.torrent_version == "v2" and (hashes.has_v1() or not hashes.has_v2()):
        raise OracleError("libtorrent did not create a v2-only torrent")
    if arguments.torrent_version == "hybrid" and not (hashes.has_v1() and hashes.has_v2()):
        raise OracleError("libtorrent did not create a hybrid torrent")
    with open(output, "xb") as file:
        file.write(encoded)
    v1, v2 = identity(hashes)
    emit({
        "made": True,
        "path": str(output),
        "version": arguments.torrent_version,
        "piece_length": info.piece_length(),
        "files": file_list(lt, info),
        "info_hash_v1": v1,
        "info_hash_v2": v2,
    })


def run_scrape_only(lt, session, handle, parameters, arguments, deadline, fatal_alerts):
    control = ControlInput()
    tracker_url = parameters.trackers[0]
    ready = False
    scraped = False
    port = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OracleError("scrape-only operation exceeded overall timeout")
        if control.poll_stop(0):
            if not scraped:
                raise OracleError("scrape-only stopped before a scrape reply")
            return
        if not handle.flags() & lt.torrent_flags.paused:
            raise OracleError("scrape-only torrent must remain paused")
        if handle.status().num_peers != 0:
            raise OracleError("scrape-only torrent acquired a swarm peer")
        for alert in session.pop_alerts():
            if isinstance(alert, lt.scrape_failed_alert):
                error = alert.error
                raise OracleError(
                    f"scrape_failed_alert: tracker={alert.tracker_url()} "
                    f"code={error.value()} category={error.category().name()} "
                    f"message={error.message()} reason={alert.error_message()}"
                )
            if isinstance(alert, fatal_alerts + (lt.scrape_failed_alert, lt.tracker_error_alert)):
                raise OracleError(f"{type(alert).__name__}: {alert.message()}")
            if isinstance(alert, lt.listen_succeeded_alert) and alert.socket_type == lt.socket_type_t.tcp:
                port = int(alert.port)
            if isinstance(alert, lt.scrape_reply_alert):
                if not ready or scraped or alert.tracker_url() != tracker_url:
                    raise OracleError("unexpected scrape reply")
                rows = [
                    info_hash
                    for tracker in handle.trackers()
                    if tracker["url"] == tracker_url
                    for endpoint in tracker["endpoints"]
                    for info_hash in endpoint["info_hashes"]
                    if info_hash["scrape_complete"] >= 0
                    and info_hash["scrape_incomplete"] >= 0
                    and info_hash["scrape_downloaded"] >= 0
                ]
                stats = {
                    (row["scrape_complete"], row["scrape_downloaded"], row["scrape_incomplete"])
                    for row in rows
                }
                if len(stats) != 1:
                    raise OracleError("scrape reply has no unique complete endpoint statistics")
                complete, downloaded, incomplete = stats.pop()
                if complete != alert.complete or incomplete != alert.incomplete:
                    raise OracleError("scrape alert disagrees with endpoint statistics")
                emit({
                    "scraped": True,
                    "info_hash": str(parameters.ti.info_hashes().v1),
                    "tracker": tracker_url,
                    "complete": complete,
                    "downloaded": downloaded,
                    "incomplete": incomplete,
                    "paused": bool(handle.flags() & lt.torrent_flags.paused),
                    "num_peers": handle.status().num_peers,
                })
                scraped = True
        if not ready and port and session.is_listening() and handle.status().has_metadata:
            emit({
                "ready": True,
                "port": port,
                "version": EXPECTED_VERSION,
                "address_family": "ipv4",
                "private": parameters.ti.priv(),
                "info_hash_v1": identity(parameters.ti.info_hashes())[0],
                "info_hash_v2": identity(parameters.ti.info_hashes())[1],
                "metadata_from_peers": False,
                "files": file_list(lt, parameters.ti),
                "trackers": [tracker["url"] for tracker in handle.trackers()],
                "scrape_only": True,
                "paused": True,
            })
            ready = True
            handle.scrape_tracker(0)
        if control.poll_stop(min(POLL_INTERVAL, max(0, deadline - time.monotonic()))):
            if not scraped:
                raise OracleError("scrape-only stopped before a scrape reply")
            return


def run(arguments, deadline):
    import libtorrent as lt

    binding_version = str(lt.__version__)
    if binding_version not in (EXPECTED_VERSION, f"{EXPECTED_VERSION}.0"):
        raise OracleError(f"expected libtorrent {EXPECTED_VERSION}, found {binding_version}")

    if arguments.make_torrent is not None:
        run_make(lt, arguments)
        return
    if arguments.torrent_version is not None or arguments.piece_length is not None:
        raise OracleError("--torrent-version and --piece-length require --make-torrent")
    if arguments.mode is None:
        raise OracleError("--mode is required unless --make-torrent is used")
    # One loopback family per run: IPv6 when asked for or when any explicit peer is [::1].
    ipv6 = arguments.ipv6 or any(peer_is_ipv6(peer) for peer in arguments.peer)
    if ipv6 and not all(peer_is_ipv6(peer) for peer in arguments.peer):
        raise OracleError("--ipv6 and IPv6 peers cannot be mixed with IPv4 peers")
    if ipv6 and (
        arguments.transport != "tcp"
        or arguments.allow_local_trackers
        or arguments.dht_bootstrap
        or arguments.scrape_only
    ):
        raise OracleError(
            "IPv6 loopback (--ipv6 or a [::1] peer) requires TCP and no local trackers, DHT bootstrap or scraping"
        )
    metadata_mode = arguments.info_hash_v1 is not None or arguments.info_hash_v2 is not None
    if metadata_mode and arguments.torrent is not None:
        raise OracleError("--info-hash-v1/--info-hash-v2 cannot be combined with --torrent")
    if not metadata_mode and arguments.torrent is None:
        raise OracleError("--torrent is required unless --info-hash-v1/--info-hash-v2 or --make-torrent is used")
    if metadata_mode and (
        arguments.mode != "download"
        or not arguments.peer
        or arguments.allow_local_trackers
        or arguments.scrape_only
        or arguments.superseed_leecher
        or arguments.dht_bootstrap
        or arguments.only_files is not None
        or arguments.defer_completion_recheck
    ):
        raise OracleError("--info-hash-v1/--info-hash-v2 require download/explicit peers without trackers, DHT, scraping, superseeding, file selection or deferred verification")

    if arguments.allow_web_seeds and (
        metadata_mode
        or arguments.mode != "download"
        or arguments.transport != "tcp"
        or ipv6
        or arguments.peer
        or arguments.allow_local_trackers
        or arguments.scrape_only
        or arguments.superseed_leecher
        or arguments.dht_bootstrap
        or arguments.defer_completion_recheck
    ):
        raise OracleError(
            "--allow-web-seeds requires a TCP torrent download without peers, trackers, DHT, "
            "scraping, superseeding or deferred verification"
        )

    root = arguments.root.resolve()
    if arguments.mode == "download":
        root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise OracleError(f"content root is not an existing directory: {root}")

    if metadata_mode:
        torrent_path = None
        parameters = lt.add_torrent_params()
        if arguments.info_hash_v1 is not None and arguments.info_hash_v2 is not None:
            parameters.info_hashes = lt.info_hash_t(
                lt.sha1_hash(bytes.fromhex(arguments.info_hash_v1)),
                lt.sha256_hash(bytes.fromhex(arguments.info_hash_v2)),
            )
        elif arguments.info_hash_v1 is not None:
            parameters.info_hashes = lt.info_hash_t(
                lt.sha1_hash(bytes.fromhex(arguments.info_hash_v1))
            )
        else:
            parameters.info_hashes = lt.info_hash_t(
                lt.sha256_hash(bytes.fromhex(arguments.info_hash_v2))
            )
        requested_identity = identity(parameters.info_hashes)
    else:
        torrent_path = arguments.torrent.resolve(strict=True)
        parameters = lt.load_torrent_file(str(torrent_path))
        if parameters.ti is None:
            raise OracleError("--torrent must contain torrent metadata, not a magnet URI")
        requested_identity = identity(parameters.ti.info_hashes())
    parameters.save_path = str(root)
    priorities = None
    if arguments.only_files is not None:
        file_count = parameters.ti.num_files()
        if any(index >= file_count for index in arguments.only_files):
            raise OracleError(f"only-files index out of range for {file_count} files")
        priorities = [0] * file_count
        for index in arguments.only_files:
            priorities[index] = 7
        parameters.file_priorities = priorities
    if arguments.defer_completion_recheck and arguments.mode != "download":
        raise OracleError("--defer-completion-recheck requires --mode download")
    if arguments.report_deferred_recheck and (
        arguments.mode != "download" or not arguments.allow_local_trackers
    ):
        raise OracleError(
            "--report-deferred-recheck requires --mode download and --allow-local-trackers"
        )
    if arguments.superseed_leecher and (
        arguments.mode != "download"
        or arguments.transport != "tcp"
        or not arguments.peer
        or not arguments.plaintext
        or not arguments.defer_completion_recheck
        or arguments.only_files is not None
        or arguments.allow_local_trackers
        or arguments.scrape_only
    ):
        raise OracleError("--superseed-leecher requires download/TCP/explicit peers/plaintext/deferred verification without trackers, scraping or file selection")
    if arguments.scrape_only and (
        arguments.mode != "download"
        or not arguments.allow_local_trackers
        or arguments.transport != "tcp"
        or arguments.only_files is not None
        or arguments.defer_completion_recheck
    ):
        raise OracleError("--scrape-only requires download/TCP/local-trackers without file selection or deferred verification")
    if arguments.dht_bootstrap and (
        arguments.transport != "tcp"
        or arguments.peer
        or arguments.allow_local_trackers
        or arguments.scrape_only
        or arguments.superseed_leecher
        or arguments.only_files is not None
        or arguments.defer_completion_recheck
        or parameters.ti.priv()
        or len(arguments.dht_bootstrap) > 64
    ):
        raise OracleError("--dht-bootstrap requires a public TCP torrent and at most 64 numeric loopback bootstrap nodes without peers, trackers, selection, scraping or superseeding")
    if arguments.allow_local_trackers:
        if arguments.peer:
            raise OracleError("--allow-local-trackers cannot be combined with --peer")
        metainfo = lt.bdecode(torrent_path.read_bytes())
        raw_trackers = []
        if b"announce" in metainfo:
            raw_trackers.append(metainfo[b"announce"])
        for tier in metainfo.get(b"announce-list", []):
            raw_trackers.extend(tier)
        for url in raw_trackers:
            validate_local_tracker(url.decode("ascii"))
        trackers = [validate_local_tracker(url) for url in parameters.trackers]
        if not trackers:
            raise OracleError("--allow-local-trackers requires a torrent tracker URL")
        if arguments.scrape_only and len(trackers) != 1:
            raise OracleError("--scrape-only requires exactly one local tracker")
        parameters.trackers = trackers
    else:
        parameters.trackers = []
        parameters.tracker_tiers = []
    if arguments.allow_web_seeds:
        # The torrent's own `url-list`, and nothing else: each one has to be a loopback URL.
        listed = lt.bdecode(torrent_path.read_bytes()).get(b"url-list", [])
        web_seeds = [listed] if isinstance(listed, bytes) else list(listed)
        if not web_seeds:
            raise OracleError("--allow-web-seeds requires a torrent with a url-list")
        for url in web_seeds:
            validate_local_web_seed(url.decode("ascii"))
    else:
        parameters.url_seeds = []
    parameters.http_seeds = []
    parameters.dht_nodes = []
    parameters.peers = []
    parameters.flags &= ~(
        lt.torrent_flags.paused
        | lt.torrent_flags.auto_managed
        | lt.torrent_flags.seed_mode
        | lt.torrent_flags.upload_mode
    )
    parameters.flags |= (
        lt.torrent_flags.disable_dht
        | lt.torrent_flags.disable_lsd
        | lt.torrent_flags.disable_pex
        | lt.torrent_flags.override_trackers
    )
    if not arguments.allow_web_seeds:
        parameters.flags |= lt.torrent_flags.override_web_seeds
    if arguments.dht_bootstrap:
        parameters.flags &= ~lt.torrent_flags.disable_dht
    if arguments.mode == "seed":
        parameters.flags |= lt.torrent_flags.upload_mode
    if arguments.scrape_only:
        parameters.flags |= lt.torrent_flags.paused

    if arguments.plaintext and (
        arguments.encryption is not None or arguments.encryption_level is not None
    ):
        raise OracleError(
            "--plaintext sets the encryption policy to disabled and cannot be combined with "
            "--encryption or --encryption-level"
        )
    if arguments.report_peers and arguments.scrape_only:
        raise OracleError("--report-peers cannot be combined with --scrape-only")
    if (
        ENCRYPTION_POLICIES
        != {
            "forced": int(lt.enc_policy.pe_forced),
            "enabled": int(lt.enc_policy.pe_enabled),
            "disabled": int(lt.enc_policy.pe_disabled),
        }
        or ENCRYPTION_LEVELS
        != {
            "plaintext": int(lt.enc_level.pe_plaintext),
            "rc4": int(lt.enc_level.pe_rc4),
            "both": int(lt.enc_level.pe_both),
        }
    ):
        raise OracleError("libtorrent's encryption enums differ from the oracle's tables")

    peers = arguments.peer

    trace_trackers = bool(os.environ.get("RQBIT_ORACLE_TRACKER_TRACE"))
    categories = lt.alert.category_t
    settings = {
        "listen_interfaces": "[::1]:0" if ipv6 else "127.0.0.1:0",
        "outgoing_interfaces": "::1" if ipv6 else "127.0.0.1",
        "listen_system_port_fallback": False,
        "enable_dht": False,
        "dht_bootstrap_nodes": "",
        "enable_lsd": False,
        "enable_upnp": False,
        "enable_natpmp": False,
        "enable_ip_notifier": False,
        "enable_incoming_utp": arguments.transport == "utp",
        "enable_outgoing_utp": arguments.transport == "utp",
        "enable_incoming_tcp": arguments.transport == "tcp",
        "enable_outgoing_tcp": arguments.transport == "tcp",
        "allow_multiple_connections_per_ip": True,
        "disable_hash_checks": False,
        "alert_mask": (
            categories.error_notification
            | categories.status_notification
            | categories.storage_notification
            | categories.peer_notification
        ),
    }
    if arguments.plaintext:
        settings["in_enc_policy"] = 2
        settings["out_enc_policy"] = 2
    if arguments.encryption is not None:
        # Both directions: the oracle dials with `out_enc_policy` and listens with `in_enc_policy`.
        settings["in_enc_policy"] = ENCRYPTION_POLICIES[arguments.encryption]
        settings["out_enc_policy"] = ENCRYPTION_POLICIES[arguments.encryption]
    if arguments.encryption_level is not None:
        settings["allowed_enc_level"] = ENCRYPTION_LEVELS[arguments.encryption_level]
    if arguments.prefer_rc4:
        settings["prefer_rc4"] = True
    if arguments.report_peers:
        categories_for_peers = categories.peer_log_notification | categories.connect_notification
        settings["alert_mask"] |= categories_for_peers
        settings["alert_queue_size"] = REPORT_ALERT_QUEUE_SIZE
    if arguments.superseed_leecher:
        settings["close_redundant_connections"] = False
    if arguments.scrape_only:
        settings["alert_mask"] |= categories.tracker_notification
        settings["ssrf_mitigation"] = False
    elif trace_trackers:
        settings["alert_mask"] |= categories.tracker_notification
    if arguments.dht_bootstrap:
        settings["enable_dht"] = True
        settings["dht_bootstrap_nodes"] = ",".join(
            f"{host}:{port}" for host, port in dict.fromkeys(arguments.dht_bootstrap)
        )
        settings["alert_mask"] |= categories.dht_notification
    fatal_alerts = (
        lt.listen_failed_alert,
        lt.torrent_error_alert,
        lt.file_error_alert,
        lt.metadata_failed_alert,
        lt.hash_failed_alert,
        lt.peer_error_alert,
        lt.alerts_dropped_alert,
    )
    if arguments.report_peers:
        # A peer that fails its handshake is what --report-peers is for: it is reported, not fatal.
        fatal_alerts = tuple(
            alert for alert in fatal_alerts if alert is not lt.peer_error_alert
        )
    checking_states = (
        lt.torrent_status.checking_files,
        lt.torrent_status.checking_resume_data,
    )
    listen_socket_type = (
        lt.socket_type_t.tcp if arguments.transport == "tcp" else lt.socket_type_t.utp
    )
    control = ControlInput(arguments.defer_completion_recheck)
    session = lt.session(settings)
    handle = None
    try:
        handle = session.add_torrent(parameters)
        if arguments.scrape_only:
            run_scrape_only(lt, session, handle, parameters, arguments, deadline, fatal_alerts)
            return
        if priorities is not None:
            handle.prioritize_files(priorities)
        if arguments.mode == "seed":
            handle.force_recheck()
        checked = False
        ready = False
        completed = False
        completion_recheck_started = False
        recheck_deferral_reported = False
        finished_reported = False
        dht_bootstrapped = False
        metadata_reported = not metadata_mode
        peer_views = {}
        port = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OracleError(f"overall timeout after {arguments.timeout:g} seconds")
            if control.poll_stop(0):
                return
            for alert in session.pop_alerts():
                if isinstance(alert, fatal_alerts):
                    raise OracleError(f"{type(alert).__name__}: {alert.message()}")
                if isinstance(alert, lt.torrent_checked_alert):
                    checked = True
                if arguments.dht_bootstrap and isinstance(alert, lt.dht_bootstrap_alert):
                    dht_bootstrapped = True
                if (
                    isinstance(alert, lt.listen_succeeded_alert)
                    and alert.socket_type == listen_socket_type
                ):
                    port = alert.port
                if alert.category() & categories.error_notification:
                    print(f"protocol oracle: {alert.message()}", file=sys.stderr, flush=True)
                if trace_trackers:
                    trace_tracker_alert(lt, alert)
                if arguments.report_peers:
                    event = peer_event(lt, alert)
                    if event is not None:
                        emit(event)
            if not handle.is_valid():
                raise OracleError("torrent handle became invalid")
            if arguments.report_peers:
                for info in handle.get_peer_info():
                    view = peer_view(lt, info)
                    if peer_views.get(view["endpoint"]) != view:
                        peer_views[view["endpoint"]] = view
                        emit({"peer_info": view})
            status = handle.status()
            if status.errc.value():
                raise OracleError(f"torrent error: {status.errc.message()}")
            verified_seed = (
                checked and status.is_seeding and status.state not in checking_states
            )
            verified_finished = (
                checked and status.is_finished and status.state not in checking_states
            )
            verified_content = (
                verified_finished if arguments.only_files is not None else verified_seed
            )
            if arguments.mode == "seed" and checked and status.state not in checking_states:
                if not verified_content:
                    raise OracleError("existing seed content did not pass full hash verification")
            # A downloader with a torrent is ready once its initial check ended: libtorrent drops
            # the connections of peers that arrive while it still checks, which raced with
            # a peer that dials as soon as the oracle reports its port.
            can_be_ready = (
                arguments.mode == "download" and (metadata_mode or checked)
            ) or verified_content
            if (
                not ready
                and can_be_ready
                and (status.has_metadata or metadata_mode)
                and session.is_listening()
                and port
                and (
                    not arguments.dht_bootstrap
                    or (dht_bootstrapped and session.is_dht_running())
                )
            ):
                readiness = {
                        "ready": True,
                        "port": port,
                        "version": EXPECTED_VERSION,
                        "address_family": "ipv6" if ipv6 else "ipv4",
                        "private": None if metadata_mode else parameters.ti.priv(),
                        "info_hash_v1": requested_identity[0],
                        "info_hash_v2": requested_identity[1],
                        "metadata_from_peers": metadata_mode,
                        "files": None if metadata_mode else file_list(lt, parameters.ti),
                        "trackers": [tracker["url"] for tracker in handle.trackers()],
                        "web_seeds": sorted(handle.url_seeds()),
                        "only_files": arguments.only_files,
                        "total_wanted": status.total_wanted,
                        "superseed_leecher": arguments.superseed_leecher,
                        "close_redundant_connections": bool(session.get_settings()["close_redundant_connections"]),
                        # What the session really runs with, as libtorrent reports it.
                        "encryption": {
                            "in_policy": policy_name(session.get_settings()["in_enc_policy"]),
                            "out_policy": policy_name(session.get_settings()["out_enc_policy"]),
                            "level": level_name(session.get_settings()["allowed_enc_level"]),
                            "prefer_rc4": bool(session.get_settings()["prefer_rc4"]),
                        },
                        "report_peers": arguments.report_peers,
                }
                if arguments.dht_bootstrap:
                    actual_settings = session.get_settings()
                    if (
                        not actual_settings["enable_dht"]
                        or actual_settings["dht_bootstrap_nodes"] != settings["dht_bootstrap_nodes"]
                        or actual_settings["enable_lsd"]
                        or handle.trackers()
                    ):
                        raise OracleError("DHT-only isolation settings were not applied")
                    readiness["dht"] = {
                        "enabled": bool(actual_settings["enable_dht"]),
                        "running": bool(session.is_dht_running()),
                        "bootstrapped": dht_bootstrapped,
                        "bootstrap_nodes": actual_settings["dht_bootstrap_nodes"],
                        "embedded_nodes": parameters.dht_nodes,
                        "explicit_peers": peers,
                        "lsd_enabled": bool(actual_settings["enable_lsd"]),
                    }
                    handle.force_dht_announce()
                emit(readiness)
                ready = True
                for peer in peers:
                    handle.connect_peer(peer)
            if metadata_mode and ready and not metadata_reported and status.has_metadata:
                info = handle.torrent_file()
                v1, v2 = identity(info.info_hashes())
                emit({
                    "metadata": True,
                    "info_hash_v1": v1,
                    "info_hash_v2": v2,
                    "files": file_list(lt, info),
                    "total_size": info.total_size(),
                    "private": info.priv(),
                })
                metadata_reported = True
            if (
                arguments.mode == "download"
                and ready
                and metadata_reported
                and verified_content
                and not completed
            ):
                v1, v2 = identity(handle.torrent_file().info_hashes())
                completion = {
                    "info_hash_v1": v1,
                    "info_hash_v2": v2,
                    "finished": bool(status.is_finished),
                    "seeding": bool(status.is_seeding),
                    "total_wanted": status.total_wanted,
                    "total_wanted_done": status.total_wanted_done,
                    "only_files": arguments.only_files,
                }
                if arguments.defer_completion_recheck and not control.verify_requested:
                    if not finished_reported:
                        emit(completion)
                        finished_reported = True
                elif not completion_recheck_started:
                    # The recheck stops and restarts libtorrent's announcing. A stop that meets
                    # a request still in flight (the `completed` announce) is dropped, and
                    # so is every announce after it, down to the final `stopped`.
                    if not announces_in_flight(handle):
                        checked = False
                        completion_recheck_started = True
                        handle.force_recheck()
                    elif arguments.report_deferred_recheck and not recheck_deferral_reported:
                        emit({"recheck_deferred": True})
                        recheck_deferral_reported = True
                else:
                    emit({"completed": True, **completion})
                    completed = True
            if arguments.report_peers:
                # Wake up as soon as libtorrent has an alert (a peer's handshake is one) and look
                # at the peers at once; the stdin command is looked at on every round.
                session.wait_for_alert(int(REPORT_POLL_INTERVAL * 1000))
                if control.poll_stop(0):
                    return
            elif control.poll_stop(min(POLL_INTERVAL, max(0, deadline - time.monotonic()))):
                return
    finally:
        try:
            if trace_trackers:
                trace_tracker_event(lt, session, "stop requested")
            session.pause()
            if trace_trackers:
                trace_tracker_event(lt, session, "session paused")
            if handle is not None and handle.is_valid():
                session.remove_torrent(handle)
            if trace_trackers:
                trace_tracker_event(lt, session, "torrent removed")
        finally:
            del session
            if trace_trackers:
                trace_line("session destroyed")


def announces_in_flight(handle):
    """True while libtorrent has an announce request outstanding to any tracker."""
    for tracker in handle.trackers():
        for endpoint in tracker["endpoints"]:
            if endpoint["updating"] or any(entry["updating"] for entry in endpoint["info_hashes"]):
                return True
    return False


def trace_line(text):
    """With RQBIT_ORACLE_TRACKER_TRACE set: one line about the tracker traffic, to stderr."""
    print(f"protocol oracle trace {time.time():.3f} pid={os.getpid()}: {text}", file=sys.stderr, flush=True)


def trace_tracker_alert(lt, alert):
    trace_line(f"{type(alert).__name__}: {alert.message()}")


def trace_tracker_event(lt, session, label, wait_ms=0):
    """Logs `label`, then the tracker alerts that are queued (waiting up to `wait_ms` for more)."""
    trace_line(label)
    if wait_ms:
        session.wait_for_alert(wait_ms)
    for alert in session.pop_alerts():
        trace_tracker_alert(lt, alert)


def main():
    parser = argparse.ArgumentParser(
        description="Bounded loopback libtorrent protocol oracle", allow_abbrev=False
    )
    parser.add_argument("--torrent", type=Path, metavar="PATH")
    parser.add_argument("--root", type=Path, required=True, metavar="PATH")
    parser.add_argument("--mode", choices=("seed", "download"))
    parser.add_argument(
        "--info-hash-v1",
        type=parse_hex_hash(40),
        metavar="HEX40",
        help="metadata-from-peers download: add by this SHA-1 info hash alone, without --torrent; requires download/explicit peers (TCP or uTP) and no trackers, DHT, scraping, superseeding, selection or deferred verification",
    )
    parser.add_argument(
        "--info-hash-v2",
        type=parse_hex_hash(64),
        metavar="HEX64",
        help="metadata-from-peers download: add by this SHA-256 info hash (alone or with --info-hash-v1) without --torrent; same restrictions as --info-hash-v1",
    )
    parser.add_argument(
        "--make-torrent",
        type=Path,
        metavar="OUTPUT",
        help="create a v2-only or hybrid .torrent for the file or directory --root with lt.create_torrent and exit, without a session; requires --torrent-version and --piece-length and no other option",
    )
    parser.add_argument("--torrent-version", choices=("v2", "hybrid"))
    parser.add_argument("--piece-length", type=parse_piece_length, metavar="BYTES")
    parser.add_argument("--transport", choices=("tcp", "utp"), default="tcp")
    parser.add_argument(
        "--peer",
        type=parse_peer,
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="explicit peer: a numeric IPv4 loopback HOST:PORT or exactly [::1]:PORT (then the oracle listens on [::1]; one family per run); no DNS",
    )
    parser.add_argument(
        "--ipv6",
        action="store_true",
        help="listen on the IPv6 loopback [::1] instead of 127.0.0.1 (implied by [::1] peers); TCP only, no local trackers, DHT bootstrap or scraping",
    )
    parser.add_argument("--only-files", type=parse_only_files, metavar="INDEX[,INDEX...]")
    parser.add_argument(
        "--defer-completion-recheck",
        action="store_true",
        help="report finished first and wait for stdin {\"verify\":true} before the completion recheck",
    )
    parser.add_argument(
        "--superseed-leecher",
        action="store_true",
        help="keep explicit TCP superseed test peers connected across final-piece HAVE messages; requires plaintext download with deferred verification and no trackers or file selection",
    )
    parser.add_argument(
        "--plaintext",
        action="store_true",
        help="use plaintext peer handshakes for transparent loopback wire recording",
    )
    parser.add_argument(
        "--encryption",
        choices=tuple(ENCRYPTION_POLICIES),
        help="protocol encryption policy for incoming and outgoing connections: forced (pe_forced: MSE only), enabled (pe_enabled: MSE first, plain too) or disabled (pe_disabled: plain only); default is libtorrent's own (enabled); cannot be combined with --plaintext",
    )
    parser.add_argument(
        "--encryption-level",
        choices=tuple(ENCRYPTION_LEVELS),
        help="allowed_enc_level: which stream protections MSE may use after its handshake (plaintext, rc4 or both); default is libtorrent's own (both)",
    )
    parser.add_argument(
        "--prefer-rc4",
        action="store_true",
        help="prefer_rc4: choose RC4 over plain data when both are on offer (libtorrent's default is false)",
    )
    parser.add_argument(
        "--report-peers",
        action="store_true",
        help="emit {\"peer_event\":{...}} (libtorrent's peer log lines about the encryption and plain handshakes, connects, disconnects and peer errors) and {\"peer_info\":{...}} (its flags for each peer connection: rc4_encrypted, plaintext_encrypted, ...) messages; a peer error is then reported and not fatal",
    )
    parser.add_argument(
        "--allow-local-trackers",
        action="store_true",
        help="opt in to HTTP/UDP torrent trackers with numeric IPv4 loopback addresses only",
    )
    parser.add_argument(
        "--allow-web-seeds",
        action="store_true",
        help="opt in to the torrent's BEP 19 url-list, whose URLs must be numeric IPv4 loopback HTTP URLs; requires a TCP download without peers, trackers or DHT",
    )
    parser.add_argument(
        "--report-deferred-recheck",
        action="store_true",
        help="emit {\"recheck_deferred\": true} once when the completion recheck waits for a tracker announce in flight; requires --mode download --allow-local-trackers",
    )
    parser.add_argument(
        "--scrape-only",
        action="store_true",
        help="keep a torrent paused and request one manual scrape from its sole local tracker; requires --mode download --allow-local-trackers",
    )
    parser.add_argument(
        "--dht-bootstrap",
        action="append",
        type=parse_ipv4_peer,
        default=[],
        metavar="IP:PORT",
        help="opt in to DHT-only TCP discovery through numeric IPv4 loopback bootstrap nodes; repeat for multiple roots; cannot be combined with peers or trackers",
    )
    parser.add_argument("--timeout", type=parse_timeout, default=30.0, metavar="SECONDS")
    arguments = parser.parse_args()
    deadline = time.monotonic() + arguments.timeout
    watchdog = threading.Timer(arguments.timeout, expire, args=(arguments.timeout,))
    watchdog.daemon = True
    watchdog.start()
    try:
        run(arguments, deadline)
        return 0
    except KeyboardInterrupt:
        print("protocol oracle: interrupted", file=sys.stderr, flush=True)
        return 130
    except Exception as error:
        print(f"protocol oracle: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        return 1
    finally:
        watchdog.cancel()


if __name__ == "__main__":
    sys.exit(main())
