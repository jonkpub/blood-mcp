# Release notes — 3.1.0

Baseline: Blood 0.0.25 / PsychoScript 0.21.0 reference bridge at `94025c42`.

## Added

- Owner-local project registration from a reviewed immutable manifest, with per-project allowlists, client/ref mapping, and configured limits.
- Versioned non-destructive migration, dry run, health gates, and rollback. Whole-store portable export/import is unavailable pending reviewed transfer.
- Compiler tools pinned to Blood 0.0.28: `blood_check`, `blood_show`, `blood_guide`.
- `check_agents_md` / `compare_agents_md` with inherited nested review. Instructions are never executed.
- Parsed MCP protocol negotiation for 2026-07-28 and handshake revisions, principal-bound sessions, notification 202 responses, scoped durable events, and OAuth metadata without dynamic client registration.
- `blood_test` / `blood_build` / `blood_wasm` are held fail-closed, even with OCI opt-in, pending independent verification of the actual mounted snapshot/toolchain identity and a successful isolated execution test. The current preflight alone is insufficient.

## Compatibility

Existing demo `init`, per-client review branches, CAS writes, audit chain, bounded PsychoScript review, and authenticated Iroh path remain. Handshake HTTP clients must initialize and reuse the session; 2026-07-28 clients send `_meta` protocol metadata.

## Rollback

Stop the new process, run `./blood-mcp rollback STATE` against the retained backup, verify `audit-verify` and file hashes, then restart the previous binary. Do not copy private keys into this repository.

## Deployment gates not claimed by CI

Cross-cloud remote client handshake, Iroh relay mode, and owner staging with separately registered remote clients remain owner-run checks. Loopback and local Iroh direct mode are the automated gates.
