import argparse
import ipaddress
import json
import math
import os
from pathlib import Path
import select
import sys
import threading
import time
from urllib.parse import urlsplit


EXPECTED_VERSION = "2.1.2"
CONTROL_LIMIT = 4096
POLL_INTERVAL = 0.05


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


def parse_peer(value):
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
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("peer port must be between 1 and 65535")
    return str(address), port


def parse_only_files(value):
    indexes = value.split(",")
    if len(value) > CONTROL_LIMIT or any(
        not index.isascii() or not index.isdecimal() for index in indexes
    ):
        raise argparse.ArgumentTypeError("only-files must be comma-separated file indexes")
    return sorted({int(index) for index in indexes})


def validate_local_tracker(value):
    if not isinstance(value, str) or any(not 33 <= ord(character) <= 126 for character in value):
        raise OracleError("tracker URL must contain printable ASCII without whitespace")
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "udp"):
            raise ValueError("only HTTP and UDP trackers are supported")
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError("tracker credentials and fragments are not allowed")
        parse_peer(parsed.netloc)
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
                "private": parameters.ti.priv(),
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

    torrent_path = arguments.torrent.resolve(strict=True)
    root = arguments.root.resolve()
    if arguments.mode == "download":
        root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise OracleError(f"content root is not an existing directory: {root}")

    parameters = lt.load_torrent_file(str(torrent_path))
    if parameters.ti is None:
        raise OracleError("--torrent must contain torrent metadata, not a magnet URI")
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
        | lt.torrent_flags.override_web_seeds
    )
    if arguments.dht_bootstrap:
        parameters.flags &= ~lt.torrent_flags.disable_dht
    if arguments.mode == "seed":
        parameters.flags |= lt.torrent_flags.upload_mode
    if arguments.scrape_only:
        parameters.flags |= lt.torrent_flags.paused

    peers = arguments.peer

    categories = lt.alert.category_t
    settings = {
        "listen_interfaces": "127.0.0.1:0",
        "outgoing_interfaces": "127.0.0.1",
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
    if arguments.superseed_leecher:
        settings["close_redundant_connections"] = False
    if arguments.scrape_only:
        settings["alert_mask"] |= categories.tracker_notification
        settings["ssrf_mitigation"] = False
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
        finished_reported = False
        dht_bootstrapped = False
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
            if not handle.is_valid():
                raise OracleError("torrent handle became invalid")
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
            can_be_ready = arguments.mode == "download" or verified_content
            if (
                not ready
                and can_be_ready
                and status.has_metadata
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
                        "private": parameters.ti.priv(),
                        "trackers": [tracker["url"] for tracker in handle.trackers()],
                        "only_files": arguments.only_files,
                        "total_wanted": status.total_wanted,
                        "superseed_leecher": arguments.superseed_leecher,
                        "close_redundant_connections": bool(session.get_settings()["close_redundant_connections"]),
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
            if arguments.mode == "download" and ready and verified_content and not completed:
                completion = {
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
                    checked = False
                    completion_recheck_started = True
                    handle.force_recheck()
                else:
                    emit({"completed": True, **completion})
                    completed = True
            if control.poll_stop(min(POLL_INTERVAL, max(0, deadline - time.monotonic()))):
                return
    finally:
        try:
            session.pause()
            if handle is not None and handle.is_valid():
                session.remove_torrent(handle)
        finally:
            del session


def main():
    parser = argparse.ArgumentParser(
        description="Bounded loopback libtorrent protocol oracle", allow_abbrev=False
    )
    parser.add_argument("--torrent", type=Path, required=True, metavar="PATH")
    parser.add_argument("--root", type=Path, required=True, metavar="PATH")
    parser.add_argument("--mode", choices=("seed", "download"), required=True)
    parser.add_argument("--transport", choices=("tcp", "utp"), default="tcp")
    parser.add_argument("--peer", type=parse_peer, action="append", default=[], metavar="HOST:PORT")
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
        "--allow-local-trackers",
        action="store_true",
        help="opt in to HTTP/UDP torrent trackers with numeric IPv4 loopback addresses only",
    )
    parser.add_argument(
        "--scrape-only",
        action="store_true",
        help="keep a torrent paused and request one manual scrape from its sole local tracker; requires --mode download --allow-local-trackers",
    )
    parser.add_argument(
        "--dht-bootstrap",
        action="append",
        type=parse_peer,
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
