# Mesh coordination review prototype

This is synthetic staging code. The optional local launcher gate in
[OBSERVATION.md](OBSERVATION.md) runs after the authenticated Iroh checkpoint
read. The MCP dispatcher has no mesh method. No provider API, heartbeat,
public endpoint or remote command execution is included.

## Native coordinator

Use a fresh private SQLite database for each resource and trust domain. Protect
the database, key registry, clock and coordinator key as trusted local state.
The host must supply current time and current revocations on every call.
`mesh_dispatch_raw` checks metadata policy, registered RS256 identity, scopes,
time, nonce, session and transition-specific fences. State changes and successful
request nonces commit together. Replay restores a compatible checkpoint and
contiguous events. The database is trusted, with no tamper-proof log or migration
from earlier prototypes. The mailbox retains at most 64 operations including
settled ones. `mesh_compact` atomically checkpoints state (bounded by
`MESH_MAX_CHECKPOINT_BYTES` = 200 KB), prunes expired nonces, and deletes
`mesh_events` rows at or below `seq - keep_tail` while preserving SQLite
`AUTOINCREMENT` monotonicity and `mesh_settled_ops` uniqueness. `mesh_wake`
replays events in bounded pages (`MESH_WAKE_PAGE_LIMIT` = 32) and fails
closed on incompatible checkpoints once compaction has pruned earlier rows.
Compaction is disabled on observation-bound fixtures. The database remains
trusted local state with no tamper-proof log or cross-version migration.

A signed holder request alone cannot make the session ready. Raw requests
fail closed. The optional launcher gate checks both the owner's Ed25519
`wake.json` intent (via OpenSSL 3 `EVP_PKEY_ED25519`) and an independently
pinned RS256 countersignature. Its local fixture limits use of the reducer
to a small lifecycle subset. The coordinator delegates the Iroh read itself
to the launcher and transport.

For `terminated` or `unavailable` sessions, wake pings fail closed with
`provider_restart_required`. The owner CLI provides `./blood-mcp staging-verify STATE [SOURCE_DIR]`
and `./blood-mcp provider-restart STATE SPEC_JSON [--container IMAGE NAME]`
(supporting `local_supervisor` and `container_runtime` restarts from a
one-shot `0600` permit, with optional RS256-signed `provider_restart_ack`
output via `--ack-key`, `--principal`, `--resource-hash`, `--kid`, and
`--epoch`). Separately, MCP `blood_test` / `blood_build` / `blood_wasm` execution
remains held, including with OCI opt-in, until real mounted execution under
the intended non-root identity is independently verified. The current Docker
preflight does not establish access to the owner-private snapshot.

Pending effects are recovery metadata. Reconcile the live lease, owner,
epoch, cancellation and deadline before execution. A persisted signed receipt
can be returned for a matching retry with a fresh nonce. A receipt records
the holder's reported outcome. It cannot establish exactly-once external
execution. After an ambiguous crash, quarantine the effect until a trusted
executor can reconcile its idempotency key. Do not automatically reissue it.

## Wake interface for review

- Use opaque random identifiers. Bind each wake to the resource, principal,
  session and expected epoch. Feedback must have a new nonce and reference
  the most recent pending wake nonce as `wake_id` under that same identity.
  Enroll the sender for both coordination and lifecycle feedback.
- Allow five reservations within 120 seconds and at least 15 seconds between
  attempts. For offline or HTTP 429 responses respect integer hints of 1–120
  seconds plus the local cooldown and bounded jitter. Stop on absent or
  invalid hints. Delivery cannot reset attempts or establish readiness.
- Keep scripts, paths, data, results, keys and tokens off the control channel.
  Opaque metadata can still correlate sessions. Never put content in IDs.
  Project transfers remain on authenticated Iroh.

`mesh-do/src/index.ts` (`BloodMeshWakeDO`) remains the local TypeScript
Durable Object prototype implementing **only** wake budgeting and feedback
(public `fetch` returns 404). Alongside it, `mesh-do/blood-kernel/` provides a
freestanding **Blood 0.0.28** WASM DO kernel (`caps: []`, `test_caps: []`,
0 host imports) that enforces opaque-metadata filtering and wake-budget
transitions (`bm_*` exports), and `mesh-do/src/staging.ts`
(`BloodMeshWakeStagingDO`, configured by `mesh-do/wrangler.staging.jsonc`
with SQLite DO storage, `workers_dev: false`, `preview_urls: false`, and
observability disabled) implements the isolated metadata-only staging
Worker/DO (`GET /healthz`, `POST /mesh/<RESOURCE_HASH>/dispatch`, optional
`cf-access-aud` gate, `ready: false`). Both require a named resource, fixed
session, epoch and explicit registry, fail closed after budget expiry with no
remote reset, and never proxy MCP payloads or credentials. No shared database,
WebSocket hibernation, alarm delivery, Artery integration or managed compute
restart has been validated.

## Local checks

Use Blood 0.0.28 with the native build prerequisites and Node 24. Run from
the repository root with a disposable private temporary directory for
synthetic keys and databases. Discard the directory after the test.

```sh
blood pkg fetch
blood check
TMPDIR="$(mktemp -d)" BLOOD_MCP_HOME="$PWD" BLOOD_NO_VERDICT_CACHE=1 blood test --all-reaching
sh mesh-do/build-staging-kernel.sh
node --test mesh-do/test/*.mjs
npm ci --prefix mesh-do/test --ignore-scripts --no-fund --no-audit
node mesh-do/test/staging_bundle.cjs
```

The kernel build uses Blood 0.0.28, checks zero host imports and the expected
root/exports, and atomically generates the ignored `mesh-do/src/mesh_kernel.wasm`
file at the actual staging import. The build admits root/source/kernel
directories without following links, holds their descriptors and rechecks
identity during publication; the verified bytes are written using an exclusive
private file and a same-directory atomic replace. A redirected or replaced source directory observed at the pre/post checks,
or a destination directory, is refused. The held descriptor cannot be redirected
to a substitute; a concurrent same-user rename between checks can leave output
in the originally admitted directory and cause publication to report failure.
Use an owner-controlled checkout; this is not an adversarial same-user race guarantee.
The staging Wrangler configuration runs this
build command from `mesh-do/`; run any separately approved Wrangler local
build/dry-run from that directory. Generated WASM is not committed or deployed
by these steps.

The Node unit harness imports the TypeScript class, substitutes the platform
base class and reconstructs objects over local SQLite; it is not a Workerd
test. The separate locked Miniflare gate `staging_bundle.cjs` uses a clean
private temporary file-based module graph, resolves the real Wasm import and
checks the local staging Worker/DO. Unlike the older local Workerd parity
fixture for `index.ts`, this gate actually loads staging.ts and its artifact.
It is a local bundling/runtime gate, not a hosted deployment or verification
of a production Wrangler release.
