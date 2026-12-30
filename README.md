# Blood MCP (sanitized public reference)

A project-scoped MCP bridge for reviewing files and coordinating agents. This repository is implemented in **Blood 0.0.28** with a vendored **PsychoScript 0.21.0** Blood runtime used only as a confined policy/review interpreter. It contains bridge code and two synthetic placeholder documents. It includes **no live workspace, project source, training data, credentials, agent chat history, or evaluation results**.

## Capabilities

- MCP tools for synthetic artifacts, virtual workspace listing/history/read/search/apply, dry-run preview, diff, revert, text-only symbol/caller/diagnostic review, agent status, and isolated guidance.
- Owner-local project registration, versioned migration/rollback, Blood 0.0.28 compiler diagnostics/docs, AGENTS.md review, scoped event feeds, and fail-closed opt-in OCI sandboxing for `blood_test` / `blood_build` (disabled by default unless `BLOOD_MCP_OCI_SANDBOX=1`, a valid `BLOOD_MCP_OCI_IMAGE`, and a passing Docker preflight are present).
- Atomic multi-file edits on **per-client review branches**, conditioned on revision and file hashes. Immutable synthetic baseline (`main`), bounded storage/history, rejected traversal and symlinks.
- Owner-local coordinator CLI, including `staging-verify` and `provider-restart` (`local_supervisor`, `container_runtime --container IMAGE NAME`, optional RS256-signed `provider_restart_ack`). Guidance is bounded and idempotent; submitting client labels are visible only to the coordinator.
- Local STDIO with bounded framing (512 KiB). Loopback Streamable HTTP (or optional native TLS 1.3 via `tls.awslc`) with RS256 and EdDSA (`Ed25519`) access tokens, Host/Origin checks, duplicate-header rejection, and per-tool scopes.
- Mesh coordination prototype ([MESH_DESIGN.md](MESH_DESIGN.md)) and observation gate ([OBSERVATION.md](OBSERVATION.md)) with AWS-LC `crypto.Crypto` DI (`crypto.awslc`) Ed25519 wake-intent verification and HMAC-SHA-256, optional `"ed25519:<64-hex>"` mesh keys alongside RS256, atomic SQLite checkpoint compaction (`mesh_compact`), a freestanding Blood `0.0.28` WASM DO kernel in `mesh-do/blood-kernel/` (`caps: []`, 0 host imports), and an isolated staging Worker/DO in `mesh-do/src/staging.ts` (`mesh-do/wrangler.staging.jsonc`), while `mesh-do/src/index.ts` remains the local prototype.

This is a reference, not a production-hosted service. Register real project data privately on an authorized owner-controlled deployment.

## Versions

| Component | Version |
|---|---|
| Blood | 0.0.28 |
| PsychoScript Blood runtime | 0.21.0 (vendored, MIT) |
| MCP protocol | 2026-07-28 plus handshake 2025-11-25 / 2025-06-18 via Blood `pkg/mcp` |
| Crypto / TLS | AWS-LC DI (`crypto.awslc` HMAC-SHA-256 + Ed25519, `pkg/jwt` EdDSA, optional `tls.awslc` TLS 1.3; upstream pre-alpha/unaudited) + OpenSSL 3 FFI (RS256, SHA-256; see [CRYPTO.md](CRYPTO.md)) |

## Build and test

Requires Blood 0.0.28, Clang, Git, OpenSSL development headers, and SQLite development headers.

```sh
blood pkg fetch
blood check
blood test --all-reaching
blood build blood_mcp.main -o ./blood-mcp
export BLOOD_MCP_CHECK_CACHE="$(mktemp -d "$HOME/blood-check.XXXXXXXX")"
./blood-mcp e2e "$PWD" "$PWD/blood-mcp"
```

For snapshots inside a larger checkout, set `BLOOD_MCP_CHECK_CACHE` to an absolute, owner-only directory (0700) outside that checkout. The owner sets this variable on the server. Each `blood_check` uses a fresh private subdirectory for HOME and BLOOD_DB and attempts cleanup after the call. Without the variable the compiler uses its original sibling directory. Keep the cache on private storage and remove abandoned caches after shutdown.

The end-to-end harness is Blood. Pass the Iroh adapter binary as a third argument to include pairing, connection reuse, resource discovery, revocation teardown, scope checks, token rotation, and broker renewal.

## Start

After building, use the executable [start.sh](start.sh) from the repository root. Initialize the synthetic demo once in a **new** directory under a trusted parent. For an existing registered state, skip initialization.

```sh
./start.sh init "$HOME/blood-mcp-demo"
./start.sh stdio "$HOME/blood-mcp-demo" ClientA
```

For a local MCP client, set the command to the absolute path of `start.sh` and pass `stdio`, the absolute state path and optionally a client label as separate arguments. The launcher sets `BLOOD_MCP_HOME` from its own location, keeps STDIO read-only and reserves stdout for MCP. The default label is `ClientA`. A label selects a queue and review branch. It does not authenticate the caller. Only a trusted owner should use the native binary's `--allow-write` flag. Keep the coordinator and private state under a separate OS identity from untrusted agent processes.

For authenticated service mode, configure [OAuth](#authenticated-remote-mcp) first. Choose one command and keep it in the foreground.

```sh
./start.sh http "$HOME/blood-mcp-demo" 8716
# Or, after configuring Iroh, replace the example host with the resource hostname.
./start.sh iroh "$HOME/blood-mcp-demo" project.example.invalid local
```

HTTP binds to loopback. Iroh starts that backend on port 8716 and passes a fresh private Unix socket to the adapter. It requires Bash 4.3+, [service.key and peers.json](iroh-adapter/README.md) in the state directory, and a built adapter at `iroh-adapter/target/debug/blood-mcp-iroh` or the owner-set `BLOOD_MCP_IROH` path. Keep the state path short enough for a Unix socket. Protect the address JSON printed on stdout. The default is `local`. Select `relay` only with owner approval. Stop with Ctrl-C or SIGTERM. The launcher shuts down both processes if either exits.

Owner coordinator (JSON on stdin):

```json
{"action":"queue"}
{"action":"publish","alias":"research-agent","status":"working","revision":"<40-hex>","summary":"Synthetic review ongoing.","result":"No reviewed result."}
{"action":"transition","id":"<64-hex>","expected_stamp":123,"state":"accepted","outcome":"Owner-approved.","reapprove":false}
```

Accepted guidance may be rejected or cancelled. If the reviewed revision is stale, pass `"reapprove": true` after an explicit owner review.

Owner maintenance: `./blood-mcp archive STATE`, `./blood-mcp gc STATE`, `./blood-mcp backup STATE`, `./blood-mcp restore STATE [BACKUP]`, `./blood-mcp audit-verify STATE`, `./blood-mcp merge-preview STATE ClientA`, and `./blood-mcp merge-approve STATE ClientA`.

Owner registration, cutover, and staging: `./blood-mcp register STATE MANIFEST`, `./blood-mcp migrate-dry-run STATE`, `./blood-mcp migrate STATE`, `./blood-mcp rollback STATE`, `./blood-mcp health STATE`, `./blood-mcp staging-verify STATE [SOURCE_DIR]`, and `./blood-mcp provider-restart STATE SPEC_JSON [--container IMAGE NAME] [--ack-key PEM --principal PRINCIPAL --resource-hash HASH --kid KID --epoch EPOCH]`. See [DEPLOY.md](DEPLOY.md) and [RELEASE.md](RELEASE.md). Whole-store portable export/import is deliberately unavailable; use owner-reviewed file transfer to a fresh state. Execution tools (`blood_test`, `blood_build`) remain disabled by default and fail closed unless `BLOOD_MCP_OCI_SANDBOX=1`, a valid `BLOOD_MCP_OCI_IMAGE`, and a passing Docker preflight (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=65534:65534`, `BLOOD_OFFLINE=1`, read-only mounts) are verified. Legacy unanchored audit state is not automatically adopted.

Set `BLOOD_MCP_UNIX` to a private socket path to expose the same authenticated HTTP protocol to the Iroh adapter. On that socket the backend checks OS peer credentials and the `X-Blood-Iroh-Peer` binding in `peers.json`.

## Authenticated remote MCP

Keep the server on loopback. Terminate TLS in front of it.

`oauth.json` shape (no credentials):

```json
{
  "issuer": "https://issuer.example.invalid/",
  "resource": "https://project.example.invalid/mcp",
  "clients": [
    {"label":"ClientA","subject":"<immutable-subject>","client_id":"<registered-client-a>","scopes":["blood.read","blood.write"]},
    {"label":"ClientB","subject":"<immutable-subject>","client_id":"<registered-client-b>","scopes":["blood.read"]}
  ],
  "keys": [
    {"kid":"k1","pem":"public.pem"}
  ]
}
```

The private state directory needs `oauth.json`, the issuer public key(s), and `revoked.txt`. Tokens must be RS256 or EdDSA (`"alg": "EdDSA"` in `keys[]` pointing to a `0600` file containing `ed25519:<64-hex>`) `at+jwt` with exact issuer and audience, `sub`, `client_id`, `exp`, `iat`, `jti`, and a scope containing `blood.read`; keys are strictly algorithm-pinned (RFC 8725). Optional scopes are `blood.write` and `blood.guidance`, only when that client's configured ceiling allows them. Unknown, wildcard, duplicate, write-only, and escalated scopes fail closed. Missing client `scopes` default to read-only. Lifetime must be ≤ 15 minutes.

Revocation: `revoked.txt` holds SHA-256 hex of JTIs, one per line. Malformed lines fail closed. Disable a client without restart by adding `ClientA` or `ClientB` to `disabled.txt`.

Set both `BLOOD_MCP_TLS_CERT` and `BLOOD_MCP_TLS_KEY` (mode-`0600` absolute paths) to serve direct TLS 1.3 via `tls.awslc` on loopback TCP (fails closed if only one is set; `BLOOD_MCP_UNIX` remains a private plaintext Unix socket for the Iroh adapter).

```sh
./blood-mcp http /path/to/new-private-state --port 8716
```

## Scope and rotation hardening

Local STDIO and absent per-client OAuth scopes default to read-only. HTTP authentication requires the exact project audience and `blood.read`. The owner must explicitly list each client permission in `oauth.json`. A token may add `blood.write` or `blood.guidance` only when that client's ceiling allows it. A valid read-only client can see tool descriptions, but `workspace_apply`, `propose`, `workspace_revert`, and `agent_guidance_submit` are rejected before mutation. Guidance submit is allowed with `blood.write` or the separate `blood.guidance` scope when the ceiling includes it.

The Iroh client needs a real 15-minute-or-shorter access token from the existing OAuth issuer. The adapter reloads the owner-protected token file every request, so rotation works without restarting the STDIO session. Use a provider-supported OAuth client or vault integration. Never turn a user session or arbitrary provider token into a project token. The adapter includes an owner-configured broker for existing refresh-token issuers; it does not provide an issuer or invent a token endpoint. The adapter does not silently retry writes.

See [IROH.md](IROH.md), [OPENCODE.md](OPENCODE.md), [CRYPTO.md](CRYPTO.md), and [iroh-adapter/README.md](iroh-adapter/README.md).
