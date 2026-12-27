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
2. Export or back up owner state. Review the dry-run report: `./blood-mcp migrate-dry-run STATE`.
3. Verify clients against a disposable synthetic fixture, not production data.
4. Migrate transactionally: `./blood-mcp migrate STATE`. Confirm `./blood-mcp health STATE` and `./blood-mcp audit-verify STATE`. Health and migrate fail closed if the audit log is missing, truncated, malformed, or fails HMAC verification. The expected audit head is stored separately in `audit.head`.
5. Switch the proxy or socket only after health gates pass.
6. Keep the previous store for rollback: `./blood-mcp rollback STATE`.

Unresolved guidance stays pending or is marked stale. Migration does not auto-approve guidance and does not invent a new audit chain from a copied HMAC key. Portable export omits audit keys and OAuth secrets; import mints a fresh owner-managed audit key, archives the previous log as `audit.archive.jsonl`, and starts a new chain with a provenance genesis entry. HTTP clients with `read_prefixes` / `write_prefixes` are confined on list, search, read, resources, diff, preview, symbols, callers, diagnostics, compiler snapshots, and AGENTS inheritance.

## Credential rotation

Reload `oauth.json` keys by `kid`, replace `revoked.txt`, and rotate access-token files without publishing secrets. Tokens remain audience-bound, 15 minutes or shorter, and limited by the per-client ceiling.

## Execution jobs

`blood_test`, `blood_build`, and `blood_wasm` stay disabled unless the owner sets `BLOOD_MCP_EXEC=1` **and** a user/network/pid namespace sandbox is available. If isolation is missing, the tools fail closed.
