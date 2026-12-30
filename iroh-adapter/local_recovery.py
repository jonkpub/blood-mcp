"""Opt-in, synthetic-only local Blood launcher. No listener or cloud lifecycle API."""
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import stat
import subprocess as sp
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("BLOOD_MCP_IROH", ROOT / "iroh-adapter/target/debug/blood-mcp-iroh"))
HOST = "project.example.invalid"
ANCHOR = "baseline/placeholder.md"


class WakeBudget:
    """One caller per host and generation. Invoke only on demand."""
    def __init__(self):
        self.next_at = 0
        self.attempts = 0
        self.deadline = None

    def reserve(self, now):
        if self.deadline is None:
            self.deadline = now + 120
        if now >= self.deadline or self.attempts >= 5:
            return None
        if now < self.next_at:
            return math.ceil(self.next_at - now)
        self.attempts += 1
        self.next_at = now + 15
        return 0

    def verified_ready(self):
        # Keep the host cooldown across generations. Delivery never resets retries.
        self.deadline = None
        self.attempts = 0

    def feedback(self, now, status, body):
        if status == 200 and body == {"delivered": True}:
            return
        hint = body.get("retry_after")
        if (status not in (200, 429) or type(hint) is not int or not 1 <= hint <= 120
                or (status == 200 and body.get("delivered") is not False)):
            self.attempts = 5
            return
        cap = min(30, 2 ** self.attempts)
        self.next_at = max(self.next_at, now + hint, now + 15 + secrets.randbelow(cap + 1))


def private(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        m = os.fstat(f.fileno())
        if (not stat.S_ISREG(m.st_mode) or m.st_uid != os.geteuid() or m.st_mode & 0o077
                or m.st_nlink != 1 or m.st_size > 8192):
            raise ValueError("private file required")
        return f.read(8192)


def read_checkpoint(state, server, address, wake=False):
    """A transport receipt alone cannot pass this gate."""
    addr = json.loads(address)
    if addr["id"] != server:
        raise ValueError("server pin")
    route = state / "probe-address"
    with os.fdopen(os.open(route, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(address)
    cmd = [BIN, "wake-stdio" if wake else "stdio", state / "client", route,
           server, state / "token", "local"]
    if wake:
        cmd.extend([state / "journal", state / "wake.json"])
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}
    params = dict(name="workspace_read", arguments=dict(path=ANCHOR, revision="main"), _meta=meta)
    request = dict(jsonrpc="2.0", id=1, method="tools/call", params=params)
    try:
        result = sp.run(cmd, input=json.dumps(request).encode() + b"\n", capture_output=True,
                        timeout=25, check=True)
    finally:
        route.unlink()
    response = json.loads(result.stdout)
    if response.get("id") != 1 or "error" in response or response["result"].get("isError"):
        raise ValueError("read denied")
    body = json.loads(response["result"]["content"][0]["text"])
    digest = hashlib.sha256(body["text"].encode()).hexdigest()
    if body["next_offset"] is not None or body["sha256"] != digest:
        raise ValueError("incomplete checkpoint")
    return dict(revision=body["revision"], sha256=digest)


class Launcher:
    def __init__(self, state, observer=None):
        self.observer = observer
        self.state = state
        self.worker = None
        self.route = state / "local-worker-address.json"
        self.control = True
        self.budget = WakeBudget()

    def alive(self):
        return self.worker is not None and self.worker.poll() is None

    def stop(self):
        if self.alive():
            self.worker.terminate()
            self.worker.wait(timeout=10)
        if self.worker:
            self.worker.stdout.close()
            self.route.unlink(missing_ok=True)

    def restart(self):
        state = self.state
        # Only the owner writes an explicit, one-shot permit in the private directory.
        permit = state / "allow-restart.json"
        policy = json.loads(private(permit))
        raw = private(state / "wake.json")
        intent = json.loads(raw)["intent"]
        journal = json.loads(private(state / "journal/session.json"))
        if (policy["intent_sha256"] != hashlib.sha256(raw).hexdigest()
                or not time.time() < intent["expires"] <= time.time() + 120
                or intent["action"] != "reconnect" or intent["epoch"] <= journal["epoch"]
                or intent["session"] != journal["session"]
                or intent["principal"] != journal["signer"]
                or intent["checkpoint"] != journal["checkpoint"]
                or policy["checkpoint"] != journal["checkpoint"]
                or policy["server"] != journal["server"]
                or journal["mode"] != "local"
                or not re.fullmatch("[0-9a-f]{40}", policy["revision"])
                or not re.fullmatch("[0-9a-f]{64}", policy["sha256"])):
            return "denied"
        binding = {"id": journal["peer"], "client_id": "client-b", "label": "ClientB"}
        if json.loads(private(state / "peers.json")) != {"peers": [binding]}:
            return "denied"
        permit.unlink()
        self.stop()
        self.worker = sp.Popen([ROOT / "start.sh", "iroh", state, HOST, "local"],
                               stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL)
        ready = False
        try:
            if not select.select([self.worker.stdout], [], [], 15)[0]:
                return "unavailable"
            address = self.worker.stdout.readline(8192)
            observed = read_checkpoint(state, policy["server"], address, wake=True)
            if observed != {k: policy[k] for k in ("revision", "sha256")}:
                return "checkpoint-mismatch"
            if not self.alive() or time.time() >= intent["expires"]:
                return "unavailable"
            if self.observer is not None:
                from observation import attest
                # Bind the observation to the exact intent accepted by the Rust adapter.
                accepted = json.loads(private(state / "journal/session.json"))
                fields = ("session", "principal", "operation", "action", "epoch",
                          "checkpoint", "nonce", "expires")
                canonical = json.dumps({k: intent[k] for k in fields}, separators=(",", ":"))
                digest = hashlib.sha256(b"blood-mcp-wake-v1\0" + canonical.encode()).hexdigest()
                if (not accepted["connected"] or accepted["digest"] != digest
                        or accepted["epoch"] != intent["epoch"]
                        or accepted["operation"] != intent["operation"]
                        or any(accepted[k] != journal[k] for k in
                               ("session", "signer", "server", "peer", "mode", "checkpoint"))):
                    return "denied"
                attest(self.observer, accepted, intent, observed, private, raw)
                if not self.alive() or time.time() >= intent["expires"]:
                    return "unavailable"
            # Owner-only routing hint. Never publish the address on the control pipe.
            tmp = self.route.with_suffix(".tmp")
            with tmp.open("xb") as f:
                f.write(address)
            tmp.replace(self.route)
            self.budget.verified_ready()
            ready = True
            return "ready"
        finally:
            if not ready:
                self.stop()

    def event(self, msg):
        if msg in (b"control-down\n", b"control-up\n"):
            self.control = msg == b"control-up\n"
            return "control-up" if self.control else "control-down"
        if msg == b"status\n":
            if self.alive():
                return "running"
            self.stop()
            return "worker-exited"
        if msg != b"wake\n":
            return "denied"
        if not self.control:
            return "control-down"
        if self.alive():
            return "running"
        retry = self.budget.reserve(time.monotonic())
        if retry is None:
            return "unavailable"
        if retry:
            return f"cooldown {retry}"
        try:
            return self.restart()
        except (ValueError, TypeError, KeyError, IndexError, OSError, sp.SubprocessError):
            return "unavailable"


def main():
    if len(sys.argv) not in (3, 5) or sys.argv[1] != "--allow-synthetic-local-restart":
        raise SystemExit("requires --allow-synthetic-local-restart STATE")
    os.umask(0o077)
    state = Path(sys.argv[2])
    if (not state.is_absolute() or state.resolve() != state or state.stat().st_uid != os.geteuid()
            or state.stat().st_mode & 0o077):
        raise SystemExit("private canonical directory required")
    lock = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    def shutdown(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    observer = None
    if len(sys.argv) == 5:
        observer = Path(sys.argv[4])
        if (sys.argv[3] != "--synthetic-observer" or observer.resolve() != observer
                or not observer.is_absolute() or not observer.is_dir()
                or state == observer or state in observer.parents or observer in state.parents
                or observer.stat().st_uid != os.geteuid() or observer.stat().st_mode & 0o077):
            raise SystemExit("separate private observer directory required")
    launcher = Launcher(state, observer)
    try:
        while msg := sys.stdin.buffer.readline(64):
            if not msg.endswith(b"\n"):
                break
            print(launcher.event(msg), flush=True)
    finally:
        launcher.stop()
        os.close(lock)


if __name__ == "__main__":
    main()
