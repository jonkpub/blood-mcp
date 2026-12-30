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

The separate TypeScript Durable Object prototype implements **only** wake
budgeting and feedback. It requires a named resource, fixed session, epoch
and explicit registry. It fails closed after its budget expires, with no
remote reset. Its RPC returns retry hints in seconds, with null meaning stop.
It always reports ready=false. Public fetch returns 404 and preview URLs,
workers.dev and observability are disabled. The local parity fixture checks a subset of signed wake and feedback messages.
No shared database, WebSocket hibernation, alarm delivery, Artery
integration or managed compute restart has been validated.

## Local checks

Use Blood 0.0.26 with the native build prerequisites and Node 24. Run from
the repository root with a disposable private temporary directory for
synthetic keys and databases. Discard the directory after the test.

```sh
blood pkg fetch
blood check
TMPDIR="$(mktemp -d)" BLOOD_MCP_HOME="$PWD" BLOOD_NO_VERDICT_CACHE=1 blood test --all-reaching
node --test mesh-do/test/*.mjs
```

The Node harness imports the actual TypeScript class, substitutes the platform
base class and reconstructs objects over local SQLite. It does not run workerd.
