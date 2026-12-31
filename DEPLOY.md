# Owner deployment and cutover (schema 2)

This runbook is versioned with the bridge. It contains no hostnames, keys, tokens, or private project paths. Keep those in owner-managed storage outside this repository.

## Identities and listeners

- Run the service as a dedicated OS identity that owns the private state directory (mode 0700).
- Keep agent processes on a different identity from the coordinator and state owner.
- Bind HTTP to loopback only. Terminate TLS in an owner-operated reverse proxy.
- Optional Iroh backend: set `BLOOD_MCP_UNIX` to a private socket (mode 0600). Do not open a public listener from this binary.
- Do not enable dynamic client registration. Pre-register each client with an explicit scope ceiling.

## Demo versus registered projects

Demo mode (`./blood-mcp init STATE`) keeps the public synthetic seed pin.

Owner-local registration:

```sh
umask 077
./blood-mcp register STATE /owner/reviewed-manifest.json
```

The manifest must be reviewed (`"reviewed": true`), list every file hash, and point at a real source directory. Registration refuses symlinks, traversal, private/sealed names, and key material. An existing store is never reinitialized.

## Staged cutover

1. Leave the current service running.
2. Back up owner state. Review the dry-run report: `./blood-mcp migrate-dry-run STATE`.
3. Verify clients against a disposable synthetic fixture, not production data.
4. Migrate transactionally: `./blood-mcp migrate STATE`. Confirm `./blood-mcp health STATE` and `./blood-mcp audit-verify STATE`. Health and migrate fail closed if the audit log is missing, truncated, malformed, or fails HMAC verification. The expected audit head is stored separately in `audit.head`.
5. Switch the proxy or socket only after health gates pass.
6. Keep the previous store for rollback: `./blood-mcp rollback STATE`.

Unresolved guidance stays pending or is marked stale. Migration does not auto-approve guidance and does not invent a new audit chain from a copied HMAC key. Whole-store portable export/import is unavailable. Transfer only an explicitly reviewed allowlist of project files and pending guidance to a fresh state with a new audit key/head; keep old audit evidence privately and separately. Unanchored legacy state is not automatically adopted. Preserve trusted audit-head checkpoints independently. The audit log supports one bounded rotation; stop and perform owner-reviewed archival before capacity is reached. HTTP clients with `read_prefixes` / `write_prefixes` are confined on list, search, read, resources, diff, preview, symbols, callers, diagnostics, compiler snapshots, and AGENTS inheritance. Whole-revision metadata operations that cannot be safely projected are limited to unrestricted project clients.

## Credential rotation

Reload `oauth.json` keys by `kid`, replace `revoked.txt`, and rotate access-token files without publishing secrets. Tokens remain audience-bound, 15 minutes or shorter, and limited by the per-client ceiling.

## Execution jobs

`blood_test`, `blood_build`, and `blood_wasm` remain disabled even with OCI opt-in. A user/network/pid namespace alone is not sufficient. The current private 0700 snapshot directories are owned by the service identity; the configured container UID 65534 is not necessarily mapped to that identity. A Docker preflight that does not mount the real snapshot and toolchain cannot establish that a job can read them.

Before lifting the source-level hold, use a disposable, sanitized synthetic project and independently verify the exact intended container identity and actual read-only `/work` and `/blood` mounts. Demonstrate directory traversal, readable expected snapshot bytes, compiler execution and completed test/build/WASM results under the same hardened flags, plus denial of writes, network and unapproved paths. Cover failure before publishing/running a job when identity or mounts cannot be verified. Do not loosen private directory modes, change ownership, relax the fixed non-root identity, add capabilities or make a mount writable to force a pass. If the identity cannot safely read a bind-mounted snapshot, use a separately reviewed container-private staging mechanism rather than making the host store public. No real project, service credentials or production deployment belong in this gate.
