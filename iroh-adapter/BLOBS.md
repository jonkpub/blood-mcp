# Scoped Iroh file and artifact replication

This opt-in, pull-only adapter uses [iroh-blobs](https://docs.iroh.computer/protocols/blobs) for Bao range generation and verification. Existing JSON-RPC clients keep the same tools, schemas and inline reads. A local operator runs the bulk transfer CLI separately. Only synthetic fixtures have been tested. Run `python3 iroh-adapter/test_blobs.py` from the repository root after building both binaries. The test needs Git, OpenSSL, Python 3 and a free loopback port 8716.

## Owner steps

Use a single isolated project per state and resource audience. Follow [enrollment](README.md) first. Use canonical absolute paths, private directories (0700), regular private files (0600) and a trusted owner UID. Keep server and client storage separate. Do not share a writable ancestor with untrusted processes. A process controlling the owner account can replace local policy or data.

1. Run `blood-mcp-iroh blob-stage "$STATE" < "$APPROVED_INPUT"` locally. Only feed inspected bytes from a trusted source. The CLI accepts stdin only, from one byte through 16 MiB. It emits a JSON object with `hash` (BLAKE3), `sha256` and `size` (bytes). It stores Bao proofs under `STATE/blobs/<hash>/<index>`. Staging grants no access.
2. Use an authenticated `workspace_read` of an approved logical path at `main` to obtain the full revision and SHA-256. For a file the staged bytes must match the file digest. For an artifact the owner must independently review the artifact and explicitly bind it to that readable anchor. An artifact grant delegates access to the entire staged object. Never bind a sensitive export to a less restricted file.
3. Construct one exact grant per object and peer. Replace the placeholders below, including the example size, with verified values. The project is exactly the backend resource audience. Peer, client ID and label must match a unique binding. Use lowercase hexadecimal digests and an ASCII relative path with alphanumerics, dots, dashes and underscores in each segment.

```json
{
  "server": "<pinned server endpoint ID>",
  "peer": "<client endpoint ID>",
  "client_id": "<OAuth client ID>",
  "label": "<Blood label>",
  "project": "https://project.example.invalid/mcp",
  "revision": "<40 hex>",
  "path": "baseline/placeholder.md",
  "anchor_sha256": "<64 hex>",
  "kind": "file",
  "hash": "<64 hex>",
  "sha256": "<64 hex>",
  "size": 100
}
```

4. Atomically install an array of approved objects as `STATE/blobs.json` (8192 bytes total). Privately provision the corresponding single grant object on the client via a trusted owner channel. Protect it as project metadata. Never use the wake worker to distribute grants, hashes or tokens. Start the normal service with `./start.sh iroh "$STATE" "$HOST" local`.
5. On the client, use a separate empty private cache, independently pinned server ID, private EndpointAddr file and fresh audience-bound read token. Run

```sh
blood-mcp-iroh blob-fetch "$KEY" "$ADDR" "$PIN" "$TOKEN_FILE" local "$GRANT" "$CACHE"
```

The command prints the receipt directory name, SHA-256 over the serialized grant. Only consume `CACHE/<receipt>/data` after success. The directory also contains `grant.json` and the verified numbered proofs. Receipts are scoped by grant so different principals and revisions do not share a completion marker. The cache never writes a workspace path, runs content or applies changes. Keep any subsequent import behind the normal review and revision CAS gates.

## Authorization and lifecycle

Each request starts with `blood-blob-v1` and a NUL on a fresh bidirectional stream of the authenticated Blood connection. Strict JSON permits only token, full grant and one index. There is no generic provider ALPN, discovery of objects, collection traversal, get-many, observe, push or upload. Requests exceeding 16 KiB after the prefix are refused. The server reloads policy, matches the authenticated peer and local server, and sends a fixed read through the private Blood socket on every range and final check. Blood checks OAuth, revocation, peer tuple, scope and path. The returned baseline revision and digest must match. Blood resolves main against its loaded baseline. Restart after offline baseline changes. The adapter rechecks peer and grant files before reading stored data. Denials produce an empty response. Backend auditing records anchor reads, not proof delivery or cache publication.

One connection carries up to 64 sequential 256 KiB ranges plus a final authorization. The client bounds size before Bao decoding, rejects trailing bytes, revalidates saved proofs and checks complete BLAKE3, size and SHA-256. The final check precedes writing and atomically renaming a private staged directory. File and directory syncs protect completed writes. Budget memory for multiple copies of a bounded object and disk for proofs plus decoded bytes. No global disk quota or automatic garbage collection is provided.

Cancel by stopping the CLI. After interruption rerun with a fresh token and the same grant and cache. This opens a fresh connection and requests only missing proofs. A corrupt saved proof fails closed. With the client stopped, discard the affected partial directory and retry. Existing completed receipts are never overwritten. A crash may leave private temporary files. Remove stale temporary files offline. Revoke by atomically replacing the grants array (empty denies all), removing the peer binding or revoking the bearer. Stop the service before deleting unreferenced server hash directories. Delete expired receipts and partials under the owner's retention policy. Revocation cannot recall transmitted bytes or cancel a range already released.

## Upstream review and follow-up

- [Iroh 1.7.0](https://github.com/n0-computer/iroh/releases/tag/v1.7.0), iroh-base and iroh-relay resolve to 1.7.0. The [repository advisories](https://github.com/n0-computer/iroh/security/advisories) reviewed include relay challenge binding fixed in 1.6.0, proxy logging in 1.5, relay stalls and memory exhaustion in 1.4.2 and address handling in 1.1.0. Recheck before upgrades. Audit the adapter's pre-existing explicit ring provider separately before claiming post-quantum negotiation.
- The [blobs 0.105.0 changelog](https://github.com/n0-computer/iroh-blobs/blob/v0.105.0/CHANGELOG.md) covers protocol checks, observe defaults, push outcomes and crash consistency. Cargo.lock pins registry checksums including bao-tree 0.17.0. This path uses MemStore and private proof files. [iroh-docs 0.101.0](https://docs.rs/crate/iroh-docs/0.101.0/source/Cargo.toml) still selects blobs 0.103 and adds distributed document policy. Defer it. The GitHub security advisory APIs for [blobs](https://github.com/n0-computer/iroh-blobs/security/advisories) and [docs](https://github.com/n0-computer/iroh-docs/security/advisories) returned empty lists at review. This is a point-in-time check, not a dependency audit.
- Local mode clears the default IP transports before binding IPv4 loopback. The optional existing `relay` mode uses the N0 preset, including [address publication and lookup](https://docs.iroh.computer/concepts/address-lookup), direct UDP attempts and encrypted [relay fallback](https://docs.iroh.computer/concepts/relays). Use it only with approval for those services and metadata. It does not force a path. Pin identity independently of routing. Future work should expose privacy-preserving path counters, allow a restricted lookup/relay preset, and exercise live path migration and cancellation under backpressure. Consider an upstream example of fail-closed per-range authorization covering every provider operation.

## Separate coordination proposal

Evaluate Artery 0.4.0 against [iroh-signaling](https://github.com/jonkpub/iroh-signaling) separately after confirming its exact package, provenance and API. Keep the existing signed request format and verified identities. Use a hibernating SQLite Durable Object for opaque wake IDs, expiry, lease holder and epoch only. Verify signatures, freshness, membership and nonce before dispatch. In one transaction consume the nonce, check expiry and expected epoch, increment the fencing epoch on acquisition, and persist an idempotent receipt keyed by principal and operation ID. Repeated identical requests with fresh nonces return the saved outcome. Reject conflicting reuse and stale completions. Revalidate ownership after wake and expire leases lazily. Test eviction, racing claims and replay before enabling this. Never send project payloads, paths, digests, grants, bearer tokens or signing secrets through Cloudflare. No Worker or Blade integration is enabled here.

### Dependency follow-up

The released iroh-blobs 0.105.0 and iroh-tickets 1.0.0 manifests both enable postcard defaults. That introduces heapless 0.7.17 and the RustSec 2026-0574 through 0582 advisories. The patched version 0.9.4 is outside that feature's dependency range. A local feature adapter in `compat/postcard` re-exports the unmodified upstream [postcard 1.2.0 source](https://github.com/jamesmunns/postcard/tree/f02e1047fb7fcab023000aa63ffca06fea44836e/source/postcard) at the exact release commit with defaults disabled. Its Rust sources matched the crates.io release. This adds an initial Git fetch and removes heapless and atomic-polyfill from the lock. Remove the adapter once both upstreams disable these defaults. Recheck with `cargo tree --locked -e features` and an advisory scan after any update. OSV still reports maintenance warnings for chrono (RUSTSEC-2026-0543) and proc-macro-error (RUSTSEC-2024-0370).

### Observing reuse

Set `BLOOD_MCP_PATH_METRICS=1` on a client to emit one stderr sample per outgoing MCP or blob stream with the selected path class (direct, relay or unknown). Count samples as stream starts, never as byte counts or evidence of the entire transfer path. The default is silent. The server owns one long-lived endpoint. A stdio process keeps its endpoint across calls and redials. A blob pull keeps one endpoint and connection across ranges and closes both on completion or failure. Repeated CLI invocations deliberately have separate lifetimes.

The local transport test uses the same endpoint presets as the adapter, inspects both peers' TLS handshake data via the locked noq version and requires X25519MLKEM768, three streams per connection and two connections on the same endpoints. This covers local defaults only. It does not force hybrid mode for every remote client. For an owner-operated relay evaluation use an explicit custom relay map, disable public discovery, verify TLS and admission policy, and compare bytes, selected path, reconnects and latency with direct UDP before making a deployment decision. No relay was provisioned.

Defer replicated documents and gossip until a compatible single blobs version and an explicit per-peer membership, revocation and retention model exist. A changed manifest must never create a grant. Prefer signed, short-lived wake hints with no payload to continuous gossip in a hibernating host.
