"""Shared synthetic checks over STDIO, loopback HTTP, and the Iroh adapter."""
import hashlib, json, os, socket, subprocess, tempfile, time, pathlib, sys

ROOT = pathlib.Path(sys.argv[1]).resolve()
BIN = pathlib.Path(sys.argv[2]).resolve()
IROH = pathlib.Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else None

def token(state, key, **extra):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    claims = dict(iss="https://issuer.example.invalid/", aud="https://project.example.invalid/mcp",
                  sub="user-a", client_id="client-a", jti=extra.get("jti", "e2e-jti"),
                  iat=int(time.time()), exp=int(time.time()) + 300, scope="blood.read blood.write")
    return jwt.encode(claims, key, algorithm="RS256", headers={"typ": "at+jwt", "kid": "k1"})

def setup():
    state = pathlib.Path(tempfile.mkdtemp(prefix="blood-e2e-"))
    os.chmod(state, 0o700)
    env = os.environ.copy()
    env["BLOOD_MCP_HOME"] = str(ROOT)
    subprocess.check_call([str(BIN), "init", str(state)], env=env, stdout=subprocess.DEVNULL)
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization as ser
    key = rsa.generate_private_key(65537, 2048)
    (state / "public.pem").write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    os.chmod(state / "public.pem", 0o600)
    (state / "oauth.json").write_text(json.dumps({
        "issuer": "https://issuer.example.invalid/",
        "resource": "https://project.example.invalid/mcp",
        "clients": [{"label": "ClientA", "subject": "user-a", "client_id": "client-a", "scopes": ["blood.read", "blood.write"]}],
        "keys": [{"kid": "k1", "pem": "public.pem"}],
    }))
    os.chmod(state / "oauth.json", 0o600)
    (state / "revoked.txt").write_text("")
    os.chmod(state / "revoked.txt", 0o600)
    return state, key, env

def stdio_session(state, env):
    p = subprocess.Popen([str(BIN), "stdio", str(state), "--client", "ClientA", "--allow-write"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
    def rpc(obj):
        p.stdin.write(json.dumps(obj) + "\n"); p.stdin.flush()
        if "id" not in obj: return None
        return json.loads(p.stdout.readline())
    init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}})
    assert "result" in init
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
    return p, rpc

def http_rpc(port, bearer, obj):
    body = json.dumps(obj).encode()
    req = (
        b"POST /mcp HTTP/1.1\r\nHost: project.example.invalid\r\nAuthorization: Bearer " + bearer.encode() +
        b"\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    )
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req)
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk: break
        data += chunk
    s.close()
    return json.loads(data.split(b"\r\n\r\n", 1)[1])

def exercise(call, label):
    listed = call("workspace_list", {})
    rev = listed["revision"]
    read = call("workspace_read", {"path": "baseline/placeholder.md"})
    assert "placeholder" in read["text"] or len(read["text"]) > 0
    search = call("workspace_search", {"query": "synthetic", "mode": "insensitive"})
    assert search["hits"]
    symbols = call("workspace_symbols", {"path": "baseline/placeholder.md"})
    assert symbols.get("executed") is False
    print(f"PASS {label} list/read/search/symbols at {rev[:8]}")
    return rev

def main():
    state, key, env = setup()
    p, rpc = stdio_session(state, env)
    def stdio_call(name, args):
        reply = rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": name, "arguments": args}})
        assert not reply["result"].get("isError"), reply
        return reply["result"].get("structuredContent") or json.loads(reply["result"]["content"][0]["text"])
    exercise(stdio_call, "stdio")
    p.kill()

    bearer = token(state, key)
    port = 18731
    http = subprocess.Popen([str(BIN), "http", str(state), "--port", str(port)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        def http_call(name, args):
            reply = http_rpc(port, bearer, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": args}})
            assert "result" in reply, reply
            return reply["result"].get("structuredContent") or json.loads(reply["result"]["content"][0]["text"])
        exercise(http_call, "http")
        discovered = http_rpc(port, bearer, {"jsonrpc": "2.0", "id": 4, "method": "server/discover", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}})
        assert "result" in discovered or "error" in discovered
        resources = http_rpc(port, bearer, {"jsonrpc": "2.0", "id": 5, "method": "resources/list", "params": {}})
        assert "result" in resources
        print("PASS http discover/resources")
    finally:
        http.terminate(); http.wait(timeout=5)

    if IROH is None:
        print("SKIP iroh")
        return
    sock = str(state / "backend.sock")
    env_http = env.copy()
    env_http["BLOOD_MCP_UNIX"] = sock
    http = subprocess.Popen([str(BIN), "http", str(state), "--port", "18732"], env=env_http, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    server_key = state / "server.key"
    peer_key = state / "peer.key"
    subprocess.check_call([str(IROH), "keygen", str(server_key)], stdout=subprocess.DEVNULL)
    peer_id = subprocess.check_output([str(IROH), "keygen", str(peer_key)], text=True).strip()
    peers = state / "peers.json"
    peers.write_text(json.dumps({"peers": []}))
    os.chmod(peers, 0o600)
    for _ in range(50):
        if os.path.exists(sock): break
        time.sleep(0.05)
    relay = subprocess.Popen([str(IROH), "serve", str(server_key), str(peers), "project.example.invalid", "local", sock],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        addr = relay.stdout.readline()
        addrfile = state / "server.json"
        addrfile.write_text(addr)
        os.chmod(addrfile, 0o600)
        ticket = subprocess.check_output([str(IROH), "pair", str(state), "client-a", "ClientA"], text=True).strip()
        ticket_file = state / "ticket"
        ticket_file.write_text(ticket)
        os.chmod(ticket_file, 0o600)
        server_id = json.loads(addr)["id"] if addr.strip().startswith("{") else None
        # EndpointAddr JSON uses "id"
        parsed = json.loads(addr)
        server_id = parsed.get("id") or parsed.get("endpoint_id")
        subprocess.check_call([str(IROH), "enroll", str(peer_key), str(addrfile), server_id, str(ticket_file), "local"])
        tok = state / "access.token"
        tok.write_text(bearer)
        os.chmod(tok, 0o600)
        proc = subprocess.Popen([str(IROH), "stdio", str(peer_key), str(addrfile), server_id, str(tok), "local"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def irpc(obj):
            proc.stdin.write(json.dumps(obj) + "\n"); proc.stdin.flush()
            if "id" not in obj: return None
            return json.loads(proc.stdout.readline())
        init = irpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}})
        assert "result" in init, init
        irpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listed = irpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "workspace_list", "arguments": {}}})
        assert "result" in listed, listed
        resources = irpc({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})
        assert "result" in resources, resources
        discover = irpc({"jsonrpc": "2.0", "id": 4, "method": "server/discover", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}})
        assert "result" in discover or "error" in discover, discover
        # second request reuses the same Iroh connection
        again = irpc({"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}})
        assert "result" in again
        print("PASS iroh pairing, reused connection, resources, discover")
        peers.write_text(json.dumps({"peers": []}))
        os.chmod(peers, 0o600)
        time.sleep(1.0)
        revoked = irpc({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}})
        assert "error" in revoked, revoked
        print("PASS iroh revocation closes the active connection")
        proc.kill()
    finally:
        relay.terminate(); relay.wait(timeout=5)
        http.terminate(); http.wait(timeout=5)

if __name__ == "__main__":
    main()
