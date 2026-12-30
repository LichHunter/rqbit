import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys


ENGINE_ROOT = Path(__file__).resolve().parent.parent
ORACLE_PATTERN = "^/nix/store/[^ ]+$"
COMMANDS = {
    "unit": ["cargo", "test", "-p", "librqbit-protocol-test-support"],
    "loopback": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls", "--test", "protocol_loopback",
    ],
    "phase1": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls", "--test", "protocol_phase1_peer",
        "--test", "protocol_phase1_extensions", "--test", "protocol_phase1_selection",
        "--test", "protocol_phase1_trackers", "--test", "protocol_phase1_pex",
    ],
    "phase2": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls", "--test", "protocol_phase2_fast",
        "--test", "protocol_phase2_donthave", "--test", "protocol_phase2_partial",
        "--test", "protocol_phase2_superseed", "--test", "protocol_phase2_upload",
        "--test", "protocol_phase2_choke",
    ],
    "phase3": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls", "--test", "protocol_phase3_trackers",
    ],
    "phase4": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls", "--test", "protocol_phase4_dht",
        "--test", "protocol_phase4_priority",
    ],
    "phase5": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls", "--test", "protocol_phase5_holepunch",
    ],
    "phase5-linux": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls,protocol-linux-tests", "--test", "protocol_phase5_nat",
    ],
    "phase4-linux": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls,protocol-linux-tests", "--test", "protocol_phase4_lsd",
    ],
    "linux": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls,protocol-linux-tests", "--test", "protocol_linux",
    ],
    "interop": [
        "cargo", "test", "-p", "librqbit", "--no-default-features",
        "--features", "rust-tls,protocol-interop-tests", "--test", "protocol_interop",
    ],
    "check": [
        "cargo", "check", "-p", "librqbit", "-p", "librqbit-protocol-test-support",
        "--no-default-features", "--features",
        "librqbit/rust-tls,librqbit/protocol-linux-tests,librqbit/protocol-interop-tests",
        "--tests",
    ],
    "clippy": [
        "cargo", "clippy", "-p", "librqbit", "-p", "librqbit-protocol-test-support",
        "--no-default-features", "--features",
        "librqbit/rust-tls,librqbit/protocol-linux-tests,librqbit/protocol-interop-tests",
        "--tests",
    ],
    "component-regressions": [
        "cargo", "test", "-p", "librqbit-bencode", "-p", "librqbit-core", "-p", "librqbit-peer-protocol",
        "-p", "librqbit-tracker-comms", "-p", "librqbit-dht", "-p", "librqbit-lsd",
        "--no-default-features", "--features",
        "librqbit-core/sha1-ring,librqbit-peer-protocol/sha1-ring", "--lib",
    ],
    "oracle": ["nix-build", "scripts/protocol-oracle.nix", "--no-out-link"],
}


class AcceptanceError(RuntimeError):
    pass


def emit(evidence):
    print(json.dumps(evidence, separators=(",", ":")), flush=True)


def stop_group(process):
    """Terminate the job's whole process group, then make sure it is gone."""
    if process.poll() is not None:
        return
    for sig, wait in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue
    raise AcceptanceError("job did not stop after SIGKILL")


def run_job(command, environment, capture_stdout):
    """Run one job from the engine root in its own process group.

    Output streams to this process's stdout/stderr. With `capture_stdout`, stdout
    is also returned (it is still echoed) so the oracle path can be read from it.
    """
    process = subprocess.Popen(
        command,
        cwd=str(ENGINE_ROOT),
        env=environment,
        stdout=subprocess.PIPE if capture_stdout else None,
        text=True,
        encoding="utf-8",
        start_new_session=True,
    )
    captured = []
    try:
        if capture_stdout:
            for line in process.stdout:
                sys.stdout.write(line)
                captured.append(line.rstrip("\n"))
            process.stdout.close()
        process.wait()
    except BaseException:
        stop_group(process)
        raise
    return process.returncode, captured


def oracle_interpreter(lines):
    paths = {line for line in lines if re.fullmatch(ORACLE_PATTERN, line)}
    if len(paths) != 1:
        raise AcceptanceError("oracle output must identify exactly one /nix/store path")
    return next(iter(paths)) + "/bin/python3"


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Run rqbit protocol acceptance jobs.")
    parser.add_argument("job", choices=tuple(COMMANDS))
    parser.add_argument(
        "--oracle-python",
        help="Set RQBIT_ORACLE_PYTHON for the job (the interpreter the oracle job prints).",
    )
    arguments = parser.parse_args(argv)
    if arguments.job in ("linux", "phase4-linux", "phase5-linux") and sys.platform != "linux":
        parser.error("linux acceptance requires Linux; refusing to run zero target tests")
    return arguments


def main(argv=None):
    arguments = parse_arguments(argv)
    environment = os.environ.copy()
    if arguments.oracle_python is not None:
        environment["RQBIT_ORACLE_PYTHON"] = arguments.oracle_python
    evidence = {"job": arguments.job, "cwd": str(ENGINE_ROOT), "exit_code": None}
    success = False
    failure_code = 1
    try:
        exit_code, lines = run_job(
            COMMANDS[arguments.job], environment, capture_stdout=arguments.job == "oracle"
        )
        evidence["exit_code"] = exit_code
        success = exit_code == 0
        if success and arguments.job == "oracle":
            evidence["oracle_python"] = oracle_interpreter(lines)
    except KeyboardInterrupt:
        success = False
        failure_code = 130
        evidence["error"] = "interrupted"
    except (AcceptanceError, OSError, ValueError) as error:
        success = False
        evidence["error"] = str(error)
    evidence["success"] = success
    emit(evidence)
    return 0 if success else failure_code


if __name__ == "__main__":
    sys.exit(main())
