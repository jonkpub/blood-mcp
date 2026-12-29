"""Independent, synthetic owner signature and idle stdio reconnect through start.sh."""
import json
import os
from pathlib import Path
import select
import subprocess as sp
import tempfile
import time

from test_blobs import BIN, HOST, ROOT, START, configure, run, write


def signed_session(state, server, peer):
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", "owner.pem")
    public = sp.check_output(["openssl", "pkey", "-in", "owner.pem", "-pubout", "-outform", "DER"])
    signer = public[-32:].hex()
    session = os.urandom(16).hex()
    journal = state / "journal"
    journal.mkdir()
    write(journal / "session.json", dict(session=session, signer=signer, peer=peer,
          server=server, mode="local", checkpoint=7, epoch=0, operation="", digest="",
          attempts=0, connected=False))
    intent = dict(session=session, principal=signer, operation=os.urandom(16).hex(),
                  action="reconnect", epoch=1, checkpoint=7, nonce=os.urandom(16).hex(),
                  expires=int(time.time()) + 110)
    raw = b"blood-mcp-wake-v1\0" + json.dumps(intent, separators=(",", ":")).encode()
    Path("message").write_bytes(raw)
    signature = sp.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                                 "owner.pem", "-in", "message"]).hex()
    write("wake.json", dict(intent=intent, signature=signature))
    cmd = [BIN, "wake-stdio", "client", "addr", server, "token", "local", journal, "wake.json"]
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE) as p:
        try:
            for seq in [1, 2]:
                meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}}
                req = dict(jsonrpc="2.0", id=seq, method="tools/list", params={"_meta": meta})
                p.stdin.write(json.dumps(req).encode() + b"\n")
                p.stdin.flush()
                assert select.select([p.stdout], [], [], 40)[0]
                result = json.loads(p.stdout.readline())
                names = {t["name"] for t in result["result"]["tools"]}
                assert result["id"] == seq and "workspace_read" in names and "workspace_apply" not in names
                if seq == 1:
                    time.sleep(22)  # Beyond the server's idle stream deadline, no heartbeat.
        finally:
            p.stdin.close()
            p.wait(timeout=10)
    assert p.returncode == 0
    receipt = json.loads((journal / "session.json").read_bytes())
    assert receipt["connected"] and receipt["checkpoint"] == 7 and receipt["attempts"] == 1
    replay = sp.run(cmd, input=b"", capture_output=True, timeout=10)
    assert replay.returncode and b"already handled" in replay.stderr
    print("PASS signed wake, idle reconnect, read-only tools and replay denial")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp).resolve() / "state"
        run(START, "init", state)
        os.chdir(state)
        configure()
        server = run(BIN, "keygen", "service.key")
        peer = run(BIN, "keygen", "client")
        write("peers.json", dict(peers=[dict(id=peer, client_id="client-b", label="ClientB")]))
        with sp.Popen([START, "iroh", state, HOST, "local"], stdout=sp.PIPE) as proc:
            try:
                addr = proc.stdout.readline()
                assert json.loads(addr)["id"] == server
                Path("addr").write_bytes(addr)
                signed_session(state, server, peer)
            finally:
                proc.terminate()
                proc.wait(timeout=10)
                os.chdir(ROOT)
