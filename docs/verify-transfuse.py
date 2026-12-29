#!/usr/bin/env python3
"""Replay the token-free Transfuse collection on a disposable native fixture."""
import http.client
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
COLLECTION = Path(__file__).with_name("transfuse-local.postman_collection.json")
FIXTURE_HOST = "project.example.invalid"
FIXTURE_PORT = 18731


def main():
    requests = json.loads(COLLECTION.read_text())["item"]
    assert len(requests) == 4
    # Never reuse an occupied listener or a real workspace.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", FIXTURE_PORT))
    with tempfile.TemporaryDirectory(prefix="blood-transfuse-") as parent:
        state = Path(parent) / "state"
        subprocess.run(["./start.sh", "init", str(state)], cwd=ROOT, check=True)
        generated = subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        public = subprocess.run(["openssl", "pkey", "-pubout"], check=True,
                                input=generated.stdout, stdout=subprocess.PIPE)
        (state / "public.pem").write_bytes(public.stdout)
        (state / "public.pem").chmod(0o600)
        config = {
            "issuer": "https://issuer.example.invalid/",
            "resource": f"https://{FIXTURE_HOST}/mcp",
            "clients": [{"label": "ClientA", "subject": "fixture-user",
                         "client_id": "fixture-client", "scopes": ["blood.read"]}],
            "keys": [{"kid": "fixture", "pem": "public.pem"}],
        }
        (state / "oauth.json").write_text(json.dumps(config))
        (state / "oauth.json").chmod(0o600)
        server = subprocess.Popen(["./start.sh", "http", str(state), str(FIXTURE_PORT)],
                                  cwd=ROOT, stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("fixture exited before listening")
                try:
                    with socket.create_connection(("127.0.0.1", FIXTURE_PORT), timeout=0.1):
                        pass
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("fixture did not start")
            for item, status in zip(requests, [200, 401, 421, 403], strict=True):
                req = item["request"]
                url = urlsplit(req["url"])
                assert url.scheme == "http" and url.netloc == f"127.0.0.1:{FIXTURE_PORT}"
                assert not url.query and not url.fragment
                assert url.path in ("/mcp", "/.well-known/oauth-protected-resource/mcp")
                assert req["method"] in ("GET", "POST")
                headers = {h["key"]: h["value"] for h in req["header"]}
                assert set(headers) <= {"Host", "Accept", "Content-Type", "Origin"}
                body = req.get("body", {}).get("raw", "")
                if req["method"] == "POST":
                    assert url.path == "/mcp" and json.loads(body)["method"] == "initialize"
                else:
                    assert not body
                if server.poll() is not None:
                    raise RuntimeError("fixture exited")
                conn = http.client.HTTPConnection("127.0.0.1", FIXTURE_PORT, timeout=5)
                try:
                    conn.request(req["method"], url.path, body=body or None, headers=headers)
                    response = conn.getresponse()
                    assert response.status == status, (item["name"], response.status)
                    if status == 401:
                        assert response.getheader("WWW-Authenticate", "").startswith("Bearer ")
                    if status == 200:
                        assert json.loads(response.read())["resource"] == config["resource"]
                    print(f"{status} {item['name']}")
                finally:
                    conn.close()
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    main()
