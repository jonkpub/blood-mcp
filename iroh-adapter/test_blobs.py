"""Local synthetic launch, pull, denial and recovery tests. Requires openssl and git."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
START = ROOT / "start.sh"
BIN = Path(os.getenv("BLOOD_MCP_IROH", ROOT / "iroh-adapter/target/debug/blood-mcp-iroh"))
HOST = "project.example.invalid"
AUD = f"https://{HOST}/mcp"
ISS = "https://issuer.example.invalid/"


def run(*args, data=None):
    return sp.check_output(args, input=data, timeout=30).decode().strip()


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


def write(path, value):
    Path(path).write_text(json.dumps(value, separators=(",", ":")))


def configure():
    run("openssl", "genrsa", "-out", "issuer.pem", "2048")
    run("openssl", "pkey", "-in", "issuer.pem", "-pubout", "-out", "public.pem")
    client = dict(label="ClientB", subject="user-b", client_id="client-b", scopes=["blood.read"])
    write("oauth.json", dict(issuer=ISS, resource=AUD, clients=[client],
                             keys=[dict(kid="k1", pem="public.pem")]))
    now = int(time.time())
    claims = dict(iss=ISS, aud=AUD, sub="user-b", client_id="client-b", jti="test-blob",
                  iat=now, exp=now + 180, scope="blood.read")
    header = dict(alg="RS256", typ="at+jwt", kid="k1")
    body = b".".join(encode(json.dumps(x, separators=(",", ":")).encode()) for x in (header, claims))
    sig = sp.check_output(["openssl", "dgst", "-sha256", "-sign", "issuer.pem"], input=body)
    Path("token").write_bytes(body + b"." + encode(sig))
    Path("invalid").write_bytes(b"invalid.test.token")


def exercise(state, server, peer):
    cache = state / "cache"
    cache.mkdir()
    anchor = "baseline/placeholder.md"
    source = (ROOT / "seed" / anchor).read_bytes()
    revision = run("git", "--git-dir=review.git", "rev-parse", "main")
    binding = dict(id=peer, client_id="client-b", label="ClientB")
    grants = dict(server=server, peer=peer, client_id="client-b", label="ClientB",
                  project=AUD, revision=revision, path=anchor,
                  anchor_sha256=hashlib.sha256(source).hexdigest())

    def stage(data, kind):
        desc = json.loads(run(BIN, "blob-stage", state, data=data))
        return dict(grants, kind=kind, **desc)

    def fetch(grant, *, deny=None, token="token", key="client"):
        write("grant", grant)
        cmd = [BIN, "blob-fetch", key, "addr", server, token, "local", "grant", cache]
        result = sp.run(cmd, capture_output=True, timeout=45)
        if deny:
            assert result.returncode and not result.stdout and deny in result.stderr, result.stderr
            assert not any(cache.glob("*/data"))
        else:
            result.check_returncode()
            dest = cache / result.stdout.decode().strip()
            assert json.loads((dest / "grant.json").read_bytes()) == grant
            return (dest / "data").read_bytes()

    data = os.urandom(5 * 1024 * 1024 + 31)
    grant = stage(data, "artifact")
    fetch(grant, deny=b"blob request denied")
    write("blobs.json", [grant])
    fetch(grant, deny=b"blob request denied", token="invalid")
    other = run(BIN, "keygen", "other")
    write("peers.json", dict(peers=[binding, dict(binding, id=other)]))
    fetch(dict(grant, peer=other), deny=b"blob request denied", key="other")
    write("peers.json", dict(peers=[binding]))
    for bad in [dict(project="https://other.example.invalid/mcp"), dict(path="../private"),
                dict(hash="0" * 64), dict(revision="0" * 40), dict(kind="push")]:
        changed = dict(grant, **bad)
        if "revision" in bad or "project" in bad:
            write("blobs.json", [changed])
        reason = b"Condition failed" if "path" in bad or "kind" in bad else b"blob request denied"
        fetch(changed, deny=reason)
        write("blobs.json", [grant])

    cas = state / "blobs" / grant["hash"]
    second = cas / "1"
    saved = second.read_bytes()
    second.unlink()
    second.symlink_to(cas / "0")
    fetch(grant, deny=b"blob request denied")
    assert any(cache.glob("*-partial/0"))
    second.unlink()
    second.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
    fetch(grant, deny=b"leaf hash mismatch")
    assert not any(cache.glob("*-partial/1"))
    second.write_bytes(saved)
    (cas / "0").unlink()  # Forces reuse of the previously verified first range.
    write("blobs.json", [])
    fetch(grant, deny=b"blob request denied")
    write("blobs.json", [grant])
    assert fetch(grant) == data
    # Simulate a stop immediately before publishing, with all proofs saved.
    completed = next(cache.glob("*/data")).parent
    (completed / "data").unlink()
    completed.rename(cache / (completed.name + "-partial"))
    write("blobs.json", [])
    fetch(grant, deny=b"blob request denied")
    write("blobs.json", [grant])
    assert fetch(grant) == data
    file = stage(source, "file")
    write("blobs.json", [file])
    assert fetch(file) == source
    assert run("git", "--git-dir=review.git", "rev-parse", "main") == revision
    print("PASS scoped artifact resume, denials, file and unchanged main")


def main():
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
                exercise(state, server, peer)
            finally:
                proc.terminate()
                proc.wait(timeout=10)
                os.chdir(ROOT)


if __name__ == "__main__":
    main()
