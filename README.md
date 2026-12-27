# Blood MCP (sanitized public reference)

A project-scoped MCP bridge for reviewing files and coordinating agents. This repository is implemented in **Blood 0.0.25** with a vendored **PsychoScript 0.21.0** Blood runtime used only as a confined policy/review interpreter. It contains bridge code and two synthetic placeholder documents. It includes **no live workspace, project source, training data, credentials, agent chat history, or evaluation results**.

## Capabilities

- MCP tools for synthetic artifacts, virtual workspace listing/history/read/search/apply, dry-run preview, diff, revert, text-only symbol/caller/diagnostic review, agent status, and isolated guidance.
- Atomic multi-file edits on **per-client review branches**, conditioned on revision and file hashes. Immutable synthetic baseline (`main`), bounded storage/history, rejected traversal and symlinks.
- Owner-local coordinator CLI. Guidance is bounded and idempotent. Submitting client labels are visible only to the coordinator.
- Local STDIO with bounded framing (512 KiB). Loopback Streamable HTTP with RS256 access tokens, Host/Origin checks, duplicate-header rejection, and per-tool scopes.

This is a reference, not a production-hosted service. Register real project data privately on an authorized owner-controlled deployment.

## Versions

| Component | Version |
|---|---|
| Blood | 0.0.25 |
| PsychoScript Blood runtime | 0.21.0 (vendored, MIT) |
| MCP protocol | 2026-07-28 plus handshake 2025-11-25 / 2025-06-18 via Blood `pkg/mcp` |
| RS256 / SHA-256 | OpenSSL 3 via FFI (see [CRYPTO.md](CRYPTO.md)) |

## Build and test

Requires Blood 0.0.25, Clang, Git, OpenSSL development headers, and SQLite development headers.

```sh
blood check
blood test --all-reaching
blood build blood_mcp.main -o ./blood-mcp
```

## Start

```sh
umask 077
export BLOOD_MCP_HOME="$PWD"
./blood-mcp init /path/to/new-private-state
./blood-mcp stdio /path/to/new-private-state --client ClientA
```

`--client` is a local queue and review-branch namespace, not authentication. Keep the coordinator and private state under a separate OS identity from untrusted agent processes.

Owner coordinator (JSON on stdin):

```json
{"action":"queue"}
{"action":"publish","alias":"research-agent","status":"working","revision":"<40-hex>","summary":"Synthetic review ongoing.","result":"No reviewed result."}
{"action":"transition","id":"<64-hex>","expected_stamp":123,"state":"accepted","outcome":"Owner-approved.","reapprove":false}
```

Accepted guidance may be rejected or cancelled. If the reviewed revision is stale, pass `"reapprove": true` after an explicit owner review.

Owner maintenance: `./blood-mcp archive STATE` and `./blood-mcp gc STATE`.

## Authenticated remote MCP

Keep the server on loopback. Terminate TLS in front of it.

`oauth.json` shape (no credentials):

```json
{
  "issuer": "https://issuer.example.invalid/",
  "resource": "https://project.example.invalid/mcp",
  "clients": [
    {"label":"ClientA","subject":"<immutable-subject>","client_id":"<registered-client-a>","role":"member"},
    {"label":"ClientB","subject":"<immutable-subject>","client_id":"<registered-client-b>","role":"viewer"}
  ],
  "keys": [
    {"kid":"k1","pem":"public.pem"}
  ]
}
```

Tokens must be RS256 `at+jwt` with exact issuer and audience, `sub`, `client_id`, `exp`, `iat`, `jti`, and a scope containing at least `blood.read`. Optional scopes: `blood.write`, `blood.guidance`. Lifetime must be ≤ 15 minutes.

Revocation: `revoked.txt` holds SHA-256 hex of JTIs, one per line. Malformed lines fail closed. Disable a client without restart by adding `ClientA` or `ClientB` to `disabled.txt`.

```sh
./blood-mcp http /path/to/new-private-state --port 8716
```

See [IROH.md](IROH.md), [OPENCODE.md](OPENCODE.md), and [CRYPTO.md](CRYPTO.md).
