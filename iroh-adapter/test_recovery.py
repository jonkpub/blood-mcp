"""Linux-only disposable staging gate for a real worker exit and owner restart."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess as sp
import sys
import tempfile
import time

from local_recovery import WakeBudget, read_checkpoint
from test_blobs import BIN, ROOT, START, HOST, configure, run, write


def budget_checks():
    b = WakeBudget()
    assert b.reserve(0) == 0
    b.feedback(0, 200, {"delivered": True})
    assert b.attempts == 1
    b.feedback(0, 429, {"retry_after": 27})
    assert b.reserve(15) == 12 and b.attempts == 1
    b.feedback(15, 200, {"delivered": False, "retry_after": None})
    assert b.reserve(45) is None
    b = WakeBudget()
    for t in range(0, 75, 15):
        assert b.reserve(t) == 0
        if b.attempts < 5:
            assert b.reserve(t + 1) == 14
    assert b.reserve(75) is None and b.attempts == 5
    b = WakeBudget()
    assert b.reserve(1) == 0 and b.reserve(121) is None


def arm(server, checkpoint, epoch):
    j = json.loads(Path("journal/session.json").read_bytes())
    intent = dict(session=j["session"], principal=j["signer"], operation=os.urandom(16).hex(),
                  action="reconnect", epoch=epoch, checkpoint=j["checkpoint"],
                  nonce=os.urandom(16).hex(), expires=int(time.time()) + 110)
    Path("message").write_bytes(b"blood-mcp-wake-v1\0" +
                                json.dumps(intent, separators=(",", ":")).encode())
    sig = sp.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                           "owner.pem", "-in", "message"])
    write("wake.json", dict(intent=intent, signature=sig.hex()))
    digest = hashlib.sha256(Path("wake.json").read_bytes()).hexdigest()
    write("allow-restart.json", dict(server=server, checkpoint=j["checkpoint"],
                                     intent_sha256=digest, **checkpoint))


def call(proc, event):
    if proc.poll() is not None:
        return "unavailable"
    proc.stdin.write(event.encode() + b"\n")
    proc.stdin.flush()
    assert select.select([proc.stdout], [], [], 45)[0]
    return proc.stdout.readline().decode().strip() or "unavailable"


def children(pid):
    result = sp.run(["ps", "--ppid", str(pid), "-o", "pid="], capture_output=True)
    assert result.returncode in (0, 1) and not result.stderr
    return [int(x) for x in result.stdout.split()]


def worker(proc):
    shell, = children(proc.pid)
    return next(pid for pid in children(shell)
                if Path(f"/proc/{pid}/exe").resolve() == ROOT / "blood-mcp")


def terminate_worker(proc):
    pid = worker(proc)
    os.kill(pid, signal.SIGTERM)
    end = time.monotonic() + 10
    while call(proc, "status") != "worker-exited":
        assert time.monotonic() < end
        time.sleep(0.05)
    assert not Path(f"/proc/{pid}").exists() and not children(proc.pid)
    return pid


def gate(state, observer=None):
    configure()
    server = run(BIN, "keygen", "service.key")
    peer = run(BIN, "keygen", "client")
    bindings = dict(peers=[dict(id=peer, client_id="client-b", label="ClientB")])
    write("peers.json", bindings)
    with sp.Popen([START, "iroh", state, HOST, "local"], stdout=sp.PIPE) as initial:
        try:
            checkpoint = read_checkpoint(state, server, initial.stdout.readline())
            assert checkpoint["sha256"] == hashlib.sha256(
                (ROOT / "seed/baseline/placeholder.md").read_bytes()).hexdigest()
        finally:
            initial.terminate()
            initial.wait(timeout=10)

    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", "owner.pem")
    public = sp.check_output(["openssl", "pkey", "-in", "owner.pem", "-pubout", "-outform", "DER"])
    Path("journal").mkdir()
    write("journal/session.json", dict(session=os.urandom(16).hex(), signer=public[-32:].hex(),
          peer=peer, server=server, mode="local", checkpoint=7, epoch=0, operation="",
          digest="", attempts=0, connected=False))
    launcher = Path(__file__).with_name("local_recovery.py").resolve()
    extra = observer.setup(server, peer, checkpoint) if observer else []
    with sp.Popen([sys.executable, "-B", launcher, "--allow-synthetic-local-restart", state, *extra],
                  stdin=sp.PIPE, stdout=sp.PIPE) as p:
        try:
            arm(server, checkpoint, 1)
            if observer:
                observer.prepare(1)
            assert call(p, "wake extra") == "denied"
            assert call(p, "wake") == "ready"
            original = worker(p)
            assert call(p, "control-down") == "control-down"
            assert call(p, "status") == "running" and worker(p) == original
            route = Path("local-worker-address.json")
            assert read_checkpoint(state, server, route.read_bytes()) == checkpoint
            assert call(p, "control-up") == "control-up"
            assert terminate_worker(p) == original
            assert not route.exists()
            arm(server, checkpoint, 2)
            if observer:
                observer.prepare(2)
            cooldown = call(p, "wake").split()
            assert cooldown[0] == "cooldown" and 1 <= int(cooldown[1]) <= 15
            assert not select.select([p.stdout], [], [], 15.1)[0] and not children(p.pid)
            start = time.monotonic()
            assert call(p, "wake") == "ready"
            elapsed = time.monotonic() - start
            assert worker(p) != original
            assert read_checkpoint(state, server, route.read_bytes()) == checkpoint
            assert json.loads(Path("journal/session.json").read_bytes())["epoch"] == 2
            print(f"PASS stopped worker recovery in {elapsed:.3f}s after cooldown, checkpoint 7")
            terminate_worker(p)
            arm(server, dict(checkpoint, revision="0" * 40), 3)
            time.sleep(15.1)
            assert call(p, "wake") == "checkpoint-mismatch" and not children(p.pid)
            arm(server, checkpoint, 4)
            Path("revoked.txt").write_text(hashlib.sha256(b"test-blob").hexdigest())
            time.sleep(15.1)
            assert call(p, "wake") == "unavailable" and not children(p.pid)
            if observer:
                observer.finish()
            print("PASS 5 wake events: 2 ready, 1 cooldown, 1 mismatch, 1 revoked bearer")
        finally:
            p.stdin.close()
            p.wait(timeout=12)
        assert p.returncode == 0 and call(p, "wake") == "unavailable"
    assert not list(state.glob("run.*"))
    print("PASS launcher absent, control loss, no idle restart, retry limits and cleanup")


if __name__ == "__main__":
    os.umask(0o077)
    budget_checks()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "state"
        run(START, "init", root)
        os.chdir(root)
        try:
            gate(root)
        finally:
            os.chdir(ROOT)
