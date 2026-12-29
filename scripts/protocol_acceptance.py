import argparse
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time


ENGINE_ROOT = Path(__file__).resolve().parent.parent
WAIT_SLICE_MS = 30000
RPC_TIMEOUT_SECONDS = 45
FAILURE_PATTERN = "(?i)error|failed|panicked|test result"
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
    "compatibility": ["cargo", "check", "-p", "torad", "--all-targets"],
    "compatibility-tests": ["cargo", "test", "-p", "torad", "-p", "tora"],
    "oracle": ["nix-build", "scripts/protocol-oracle.nix", "--no-out-link"],
}


class McpError(RuntimeError):
    pass


def emit(evidence):
    print(json.dumps(evidence, separators=(",", ":")), flush=True)


class McpClient:
    def __init__(self, environment):
        self.process = subprocess.Popen(
            ["loglense", "mcp"],
            cwd=str(ENGINE_ROOT),
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.messages = queue.Queue()
        self.request_id = 0
        self.reader = threading.Thread(target=self.receive, daemon=True)
        self.reader.start()

    def receive(self):
        try:
            for line in self.process.stdout:
                self.messages.put(line)
        except (OSError, UnicodeError) as error:
            self.messages.put(error)
        finally:
            self.messages.put(None)

    def send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def request(self, method, parameters):
        self.request_id += 1
        request_id = self.request_id
        self.send({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": parameters,
        })
        deadline = time.monotonic() + RPC_TIMEOUT_SECONDS
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError(f"MCP {method} response timed out")
            try:
                line = self.messages.get(timeout=remaining)
            except queue.Empty as error:
                raise McpError(f"MCP {method} response timed out") from error
            if line is None:
                raise McpError(f"loglense MCP closed stdout during {method}")
            if isinstance(line, Exception):
                raise McpError(f"cannot read loglense MCP response: {line}")
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except ValueError as error:
                raise McpError(f"invalid JSON from loglense MCP: {line[:200]}") from error
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                raise McpError("invalid JSON-RPC envelope from loglense MCP")
            if "method" in message:
                if "id" in message:
                    response = {"jsonrpc": "2.0", "id": message["id"]}
                    if message["method"] == "ping":
                        response["result"] = {}
                    else:
                        response["error"] = {
                            "code": -32601,
                            "message": "Client does not support this method",
                        }
                    self.send(response)
                continue
            response_id = message.get("id")
            if type(response_id) is int and 0 < response_id < request_id:
                continue
            if type(response_id) is not int or response_id != request_id:
                raise McpError(f"unexpected JSON-RPC response during {method}")
            if "error" in message:
                raise McpError(f"MCP {method} JSON-RPC error: {message['error']}")
            if "result" not in message:
                raise McpError(f"missing JSON-RPC result during {method}")
            return message["result"]

    def initialize(self):
        result = self.request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "rqbit-protocol-acceptance", "version": "1"},
        })
        if not isinstance(result, dict) or result.get("protocolVersion") != "2024-11-05":
            raise McpError("loglense MCP returned an unsupported protocol version")
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def tool(self, name, arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        if not isinstance(result, dict):
            raise McpError(f"MCP {name} returned an invalid tool result")
        content = result.get("content", [])
        if not isinstance(content, list):
            raise McpError(f"MCP {name} returned invalid content")
        text = "\n".join(
            item["text"] for item in content
            if isinstance(item, dict) and item.get("type") == "text"
            and isinstance(item.get("text"), str)
        )
        payload = result.get("structuredContent")
        if result.get("isError") is True:
            raise McpError(f"MCP {name} failed: {payload if payload is not None else text}")
        if result.get("isError") is not None and type(result["isError"]) is not bool:
            raise McpError(f"MCP {name} returned an invalid isError flag")
        if payload is None or isinstance(payload, str):
            try:
                payload = json.loads(text if payload is None else payload)
            except ValueError as error:
                raise McpError(f"MCP {name} did not return JSON tool content") from error
        if not isinstance(payload, dict):
            raise McpError(f"MCP {name} did not return a JSON object")
        if payload.get("error"):
            raise McpError(f"MCP {name} failed: {payload['error']}")
        return payload

    def close(self):
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        self.reader.join(timeout=1)
        self.process.stdout.close()


def wait_for_run(client, run_id, cwd):
    while True:
        outcome = client.tool("wait_run", {
            "run_id": run_id,
            "cwd": str(cwd),
            "timeout_ms": WAIT_SLICE_MS,
        })
        if "run_id" in outcome and outcome["run_id"] != run_id:
            raise McpError("wait_run returned evidence for a different run")
        if outcome.get("status") in ("starting", "running") and outcome.get("timed_out") is True:
            continue
        return outcome


def failure_diagnostics(client, run_id, cwd, evidence):
    reference = {"run_id": run_id, "cwd": str(cwd)}
    requests = [
        ("get_run", reference),
        ("get_log", {
            **reference,
            "pattern": FAILURE_PATTERN,
            "max_hits": 30,
            "context": 2,
        }),
    ]
    for name, arguments in requests:
        try:
            evidence[name] = client.tool(name, arguments)
        except (McpError, OSError, ValueError) as error:
            evidence.setdefault("diagnostic_errors", []).append(str(error))


def oracle_interpreter(client, run_id, cwd):
    log = client.tool("get_log", {
        "run_id": run_id,
        "cwd": str(cwd),
        "pattern": ORACLE_PATTERN,
        "max_hits": 5,
        "context": 0,
        "stream": "out",
    })
    lines = log.get("lines")
    if not isinstance(lines, list) or log.get("truncated") is True:
        raise McpError("oracle output is missing or truncated")
    paths = {
        entry["text"] for entry in lines
        if isinstance(entry, dict) and isinstance(entry.get("text"), str)
        and re.fullmatch(ORACLE_PATTERN, entry["text"])
    }
    if len(paths) != 1:
        raise McpError("oracle output must identify exactly one /nix/store path")
    return next(iter(paths)) + "/bin/python3"


def parse_arguments(argv):
    parser = argparse.ArgumentParser(
        description="Run rqbit protocol acceptance jobs exclusively through loglense MCP.",
    )
    parser.add_argument("job", choices=tuple(COMMANDS))
    parser.add_argument(
        "--oracle-python",
        help="Set RQBIT_ORACLE_PYTHON in the loglense MCP child environment.",
    )
    parser.add_argument(
        "--compatibility-root",
        type=Path,
        help="Parent Cargo workspace directory; required for compatibility jobs.",
    )
    arguments = parser.parse_args(argv)
    if arguments.job in ("linux", "phase4-linux", "phase5-linux") and sys.platform != "linux":
        parser.error("linux acceptance requires Linux; refusing to run zero target tests")
    if arguments.job in ("compatibility", "compatibility-tests"):
        if arguments.compatibility_root is None:
            parser.error(f"{arguments.job} requires --compatibility-root")
        arguments.compatibility_root = arguments.compatibility_root.expanduser().resolve()
        if not arguments.compatibility_root.is_dir():
            parser.error("--compatibility-root must be an existing directory")
    return arguments


def main(argv=None):
    arguments = parse_arguments(argv)
    cwd = (
        arguments.compatibility_root
        if arguments.job in ("compatibility", "compatibility-tests")
        else ENGINE_ROOT
    )
    environment = os.environ.copy()
    if arguments.oracle_python is not None:
        environment["RQBIT_ORACLE_PYTHON"] = arguments.oracle_python
    client = None
    cleanup_client = None
    run_id = None
    terminal_confirmed = False
    success = False
    failure_code = 1
    evidence = {"job": arguments.job, "cwd": str(cwd), "status": "error", "exit_code": None}
    try:
        client = McpClient(environment)
        client.initialize()
        started = client.tool("start_run", {"cmd": COMMANDS[arguments.job], "cwd": str(cwd)})
        run_id = started.get("run_id")
        if not isinstance(run_id, str) or not run_id.strip():
            run_id = None
            raise McpError("start_run did not return a run_id")
        emit({"job": arguments.job, "run_id": run_id})
        outcome = wait_for_run(client, run_id, cwd)
        terminal_confirmed = (
            outcome.get("status") in ("exited", "signaled", "failed-to-start")
            and outcome.get("timed_out") is not True
        )
        evidence["status"] = outcome.get("status")
        evidence["exit_code"] = outcome.get("exit_code")
        success = (
            outcome.get("status") == "exited"
            and type(outcome.get("exit_code")) is int
            and outcome["exit_code"] == 0
            and outcome.get("timed_out") is not True
        )
        if success and arguments.job == "oracle":
            evidence["oracle_python"] = oracle_interpreter(client, run_id, cwd)
    except KeyboardInterrupt:
        success = False
        failure_code = 130
        evidence["error"] = "interrupted"
    except (McpError, OSError, ValueError) as error:
        success = False
        evidence["error"] = str(error)
    finally:
        diagnostic_client = client
        try:
            if run_id is not None and not terminal_confirmed:
                success = False
                try:
                    cleanup_client = McpClient(environment)
                    cleanup_client.initialize()
                    diagnostic_client = cleanup_client
                    killed = cleanup_client.tool("kill_run", {
                        "run_id": run_id,
                        "cwd": str(cwd),
                    })
                    evidence["kill_run"] = killed
                    if "run_id" in killed and killed["run_id"] != run_id:
                        raise McpError("kill_run returned evidence for a different run")
                    if killed.get("action") not in ("signaled", "already-terminal"):
                        raise McpError(f"kill_run did not stop the run: {killed}")
                    if killed["action"] == "signaled":
                        cleanup_outcome = cleanup_client.tool("wait_run", {
                            "run_id": run_id,
                            "cwd": str(cwd),
                            "timeout_ms": 10000,
                        })
                        evidence["cleanup_outcome"] = cleanup_outcome
                        if "run_id" in cleanup_outcome and cleanup_outcome["run_id"] != run_id:
                            raise McpError("cleanup wait_run returned evidence for a different run")
                        if (
                            cleanup_outcome.get("status")
                            not in ("exited", "signaled", "failed-to-start")
                            or cleanup_outcome.get("timed_out") is True
                        ):
                            raise McpError(
                                f"run did not reach terminal status after kill_run: {cleanup_outcome}"
                            )
                except (McpError, OSError, ValueError, KeyboardInterrupt) as error:
                    detail = "interrupted" if isinstance(error, KeyboardInterrupt) else str(error)
                    evidence.setdefault("cleanup_errors", []).append(f"kill_run: {detail}")
            if not success and diagnostic_client is not None and run_id is not None:
                failure_diagnostics(diagnostic_client, run_id, cwd, evidence)
        finally:
            for active_client in (cleanup_client, client):
                if active_client is not None:
                    try:
                        active_client.close()
                    except (OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
                        success = False
                        detail = (
                            "interrupted" if isinstance(error, KeyboardInterrupt) else str(error)
                        )
                        evidence.setdefault("cleanup_errors", []).append(f"MCP close: {detail}")
            evidence["run_id"] = run_id
            evidence["success"] = success
            emit(evidence)
    return 0 if success else failure_code


if __name__ == "__main__":
    sys.exit(main())
