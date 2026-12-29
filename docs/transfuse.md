# Interactive HTTP boundary inspection

[Transfuse v0.3.0](https://github.com/s-kris/transfuse/tree/v0.3.0) can import Postman v2.1 collections and display HTTP status, timing and body. It stores requests as plain text in `~/Transfuse`; use the optional workstation installation only under its [license](https://github.com/s-kris/transfuse/blob/v0.3.0/LICENSE.md). No runtime dependency is added here.

Use **only** a fresh disposable synthetic state built from this checkout. The fixture uses port 18731 and a reserved dummy authority, not the configured worker or an existing service. From the repository root, after the [normal build](../README.md#build-and-test):

```sh
umask 077
fixture_root="$(mktemp -d)"
state="$fixture_root/state"
./start.sh init "$state"
# Only an ephemeral RSA public key is necessary for this no-bearer exercise.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 |
  openssl pkey -pubout > "$state/public.pem"
cat > "$state/oauth.json" <<'JSON'
{"issuer":"https://issuer.example.invalid/","resource":"https://project.example.invalid/mcp","clients":[{"label":"ClientA","subject":"fixture-user","client_id":"fixture-client","scopes":["blood.read"]}],"keys":[{"kid":"fixture","pem":"public.pem"}]}
JSON
./start.sh http "$state" 18731
```

Confirm the new loopback listener (stop if binding fails). In Transfuse use Import → [transfuse-local.postman_collection.json](transfuse-local.postman_collection.json) and send requests one at a time. Confirm each URL begins with `http://127.0.0.1:18731/` and preserve the explicit `Host` header.

| Request | Expected |
| --- | --- |
| GET protected-resource metadata | 200; synthetic resource/issuer metadata |
| POST initialize without bearer | 401 and authentication challenge; no session initialized |
| GET metadata with wrong Host | 421 |
| GET metadata with wrong Origin | 403 |

Stop the fixture afterward (Ctrl-C) and remove its disposable state if desired. These requests intentionally create no authenticated session. The denied initialize can add a denial audit entry in the disposable fixture. Do not create/paste an access token in Transfuse to turn the denial into a successful login; use the existing SDK and `./blood-mcp e2e "$PWD" "$PWD/blood-mcp"` for actual authenticated protocol tests. Never disable auth, use a live endpoint/token in a saved request, or confuse GUI observations with CI proof. v0.3.0 supports an agent MCP server, but do not enable it against a credential-bearing request store; its masking is not complete. Any agent send must be confined to the verified isolated synthetic fixture. No OAuth or Postman scripts are required or supported.

For a repeatable native fixture check without the GUI, run `python3 docs/verify-transfuse.py` after building. CI runs the same replay of saved requests and checks expected HTTP status/metadata/challenge; the tests are not a substitute for the full SDK/transport gates.
