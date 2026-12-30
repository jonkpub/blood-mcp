"""Disposable local cross-runtime readiness and wake protocol checks."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess as sp
import tempfile
import time

from observation import RESOURCE, canonical, digest, envelope, step
from test_blobs import ROOT, START, encode, run, write
from test_recovery import gate


def nonce():
    return os.urandom(16).hex()


def sign(key, data):
    return encode(sp.check_output(["openssl", "dgst", "-sha256", "-sign", key], input=data)).decode()


class Fixture:
    def __init__(self, root):
        self.directory = root / "observer"
        self.directory.mkdir()
        self.holder = root / "holder.key"
        self.observer = self.directory / "observer.key"

    def setup(self, server, peer, checkpoint):
        for key in [self.holder, self.observer]:
            run("openssl", "genrsa", "-out", key, "2048")
        journal = json.loads(Path("journal/session.json").read_text())
        self.pin = dict(resource=RESOURCE, server=server, peer=peer, owner=journal["signer"],
                        session=journal["session"], checkpoint=journal["checkpoint"],
                        revision_digest=digest(checkpoint["revision"]), content_digest=checkpoint["sha256"],
                        holder_pem=run("openssl", "pkey", "-pubout", "-in", self.holder),
                        observer_pem=run("openssl", "pkey", "-pubout", "-in", self.observer))
        write(self.directory / "pin.json", self.pin)
        (self.directory / "enabled").write_text("synthetic-local")
        return ["--synthetic-observer", self.directory]

    def submit(self, request, reject=False):
        signed = dict(request, sig_b64url=sign(self.holder, canonical(request)))
        write(self.directory / "request.json", signed)
        if not reject:
            return step(self.directory)
        try:
            step(self.directory)
        except sp.CalledProcessError as e:
            assert e.returncode == 1
            return
        raise AssertionError("accepted untrusted transition")

    def prepare(self, epoch):
        wake_bytes = Path("wake.json").read_bytes()
        i = json.loads(wake_bytes)["intent"]
        op = dict(op_id=i["operation"], wake_id=i["nonce"])
        now = int(time.time())
        if epoch == 2:
            # Repeat the previous valid request and countersignature while fresh.
            prefix = f"blood-mesh-observed-v1|{self.pin['server']}|{self.pin['owner']}|".encode()
            sig = self.directory / "observation.sig"
            wake_path = self.directory / "wake.json"
            sig.write_text(sign(self.observer, prefix + canonical(self.previous)))
            wake_path.write_bytes(self.previous_wake)
            assert now < self.previous["expires_at"]
            self.submit(self.previous, reject=True)
            sig.unlink()
            wake_path.unlink()
            asleep = self.submit(envelope(self.pin, "hibernate", 1, nonce(), now))
            assert not asleep["ready"]
        request = envelope(self.pin, "claim" if epoch == 1 else "reconnect", epoch - 1,
                           nonce(), now, lease_ttl_s=90, **op)
        if epoch == 1:
            path = self.directory / "pin.json"
            write(path, dict(self.pin, observer_pem=self.pin["holder_pem"] + "\n"))
            self.submit(request, reject=True)
            write(path, self.pin)
        lease = self.submit(request)
        assert not lease["ready"] and lease["epoch"] == epoch
        ready = envelope(self.pin, "verify_readiness", epoch, i["nonce"], now,
                         revision_digest=self.pin["revision_digest"],
                         read_proof_digest=self.pin["content_digest"], **op)
        self.submit(ready, reject=True)
        if epoch == 1:
            self.negatives(ready, wake_bytes)
        self.submit(ready, reject=True)
        self.previous = ready
        self.previous_wake = wake_bytes

    def negatives(self, ready, wake_bytes):
        pin = self.pin
        signature = self.directory / "observation.sig"
        wake_path = self.directory / "wake.json"
        prefix = f"blood-mesh-observed-v1|{pin['server']}|{pin['owner']}|".encode()
        wake_path.write_bytes(wake_bytes)
        signature.write_text(sign(self.holder, prefix + canonical(ready)))
        self.submit(ready, reject=True)
        for changes in [dict(op_id=nonce()), dict(nonce=nonce()), dict(session_id=nonce()),
                        dict(expected_epoch=2), dict(checkpoint_seq=9),
                        dict(read_proof_digest="0"*64), dict(revision_digest="0"*64),
                        dict(principal_hash="0"*64), dict(resource_hash="0"*64),
                        dict(issued_at=ready["issued_at"]-40, expires_at=ready["issued_at"]-10)]:
            changed = dict(ready, **changes)
            signature.write_text(sign(self.observer, prefix + canonical(changed)))
            self.submit(changed, reject=True)
        signature.write_text(sign(self.observer, prefix + canonical(ready)))
        # Ed25519 wake-intent denials with valid holder & observer RS256 signatures.
        wake_path.unlink()
        self.submit(ready, reject=True)
        parsed_wake = json.loads(wake_bytes)
        last = parsed_wake["signature"][-1]
        bad_sig = parsed_wake["signature"][:-1] + ("0" if last != "0" else "1")
        write(wake_path, dict(parsed_wake, signature=bad_sig))
        self.submit(ready, reject=True)
        for wchanges in [dict(action="resume"), dict(epoch=9), dict(checkpoint=8), dict(operation=nonce())]:
            tampered_intent = dict(parsed_wake["intent"], **wchanges)
            write(wake_path, dict(parsed_wake, intent=tampered_intent))
            self.submit(ready, reject=True)
        wrong_ed = self.directory.parent / "wrong_wake.pem"
        wrong_sig_file = self.directory.parent / "wrong_wake.sig"
        wrong_msg_file = self.directory.parent / "wrong_wake.msg"
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", wrong_ed)
        wrong_msg_file.write_bytes(b"blood-mcp-wake-v1\0" + json.dumps(parsed_wake["intent"], separators=(",", ":")).encode())
        run("openssl", "pkeyutl", "-sign", "-inkey", wrong_ed, "-rawin", "-in", wrong_msg_file, "-out", wrong_sig_file)
        write(wake_path, dict(parsed_wake, signature=wrong_sig_file.read_bytes().hex()))
        self.submit(ready, reject=True)
        wrong_ed.unlink()
        wrong_sig_file.unlink()
        wrong_msg_file.unlink()
        wake_path.write_bytes(wake_bytes)
        # A valid pair must also fail at capacity. Let synthetic rows expire
        # before the subsequent real launch consumes this exact challenge.
        with sqlite3.connect(self.directory / "gate.sqlite") as db:
            db.executemany("INSERT INTO mesh_nonces VALUES ('capacity', ?, ?)",
                           [(nonce(), ready["expires_at"]) for _ in range(256)])
            db.commit()
            self.submit(ready, reject=True)
            db.execute("UPDATE mesh_nonces SET expires_at=0 WHERE principal_hash='capacity'")
        enabled = self.directory / "enabled"
        enabled.write_text("revoked")
        self.submit(ready, reject=True)
        enabled.write_text("synthetic-local")
        path = self.directory / "pin.json"
        other = dict(pin, server="0"*64)
        write(path, other)
        prefix2 = f"blood-mesh-observed-v1|{other['server']}|{pin['owner']}|".encode()
        signature.write_text(sign(self.observer, prefix2 + canonical(ready)))
        self.submit(ready, reject=True)
        write(path, pin)
        signature.unlink(missing_ok=True)
        wake_path.unlink(missing_ok=True)
        print("PASS distinct keys, holder forgery, ed25519 wake intent, binding, expiry, revocation and checkpoint denials")

    def finish(self):
        with sqlite3.connect(self.directory / "gate.sqlite") as db:
            rows = db.execute("SELECT payload FROM mesh_events WHERE kind='readiness_verified' ORDER BY seq")
            events = [json.loads(row[0]) for row in rows]
            assert [e["epoch"] for e in events] == [1, 2]
            assert all(e["checkpoint_seq"] == 7 and e["read_proof_digest"] == self.pin["content_digest"]
                       for e in events)
        assert not (self.directory / "observation.sig").exists()
        assert not (self.directory / "wake.json").exists()
        print("PASS two signed local observations, no wrong-checkpoint or revoked read committed")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        state = root / "state"
        run(START, "init", state)
        os.chdir(state)
        try:
            gate(state, Fixture(root))
        finally:
            os.chdir(ROOT)
