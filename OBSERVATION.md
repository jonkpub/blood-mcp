# Local checkpoint observation gate

This opt-in experiment uses only the disposable synthetic project and the
existing read-only test OAuth configuration. Run with Blood 0.0.26, OpenSSL 3,
Node 24 and the locked debug Iroh adapter built per CI.

```sh
python3 -B iroh-adapter/test_observation.py
npm ci --prefix mesh-do/test --ignore-scripts --no-audit --no-fund
python3 -B iroh-adapter/test_wake_parity.py
```

The first test runs the existing local launcher with the additional
`--synthetic-observer DIRECTORY` flag. It uses `start.sh iroh … local`
and `wake-stdio`. The second uses an independent synthetic fixture and
direct Durable Object RPC in local Miniflare. It passes the same signed
metadata through the native reducer and workerd, checking acceptance,
replay, delayed retry and duplicate feedback. It never sends a project
path, a read result, bearer token or readiness signature to workerd.
The public handler still returns 404. No live hibernation or remote
provider operation is exercised.

## Trust and sequence

1. The owner creates an isolated enrollment directory and pins the exact
   synthetic audience, server and client Iroh identities, wake signer, session,
   checkpoint number, expected revision and content digests, and independent
   RSA public keys. The native principal binds the fixture's registered
   subject, client ID, label and peer. The first signed claim imports this
   owner-acknowledged journal checkpoint and pins the enrollment file hash
   in SQLite. This checkpoint number is distinct from the event log offset.
2. The holder signs the lease request, including the wake operation and
   nonce challenge, and a separate readiness request. The launcher requires
   the owner's existing one-shot restart permit. The adapter verifies the
   Ed25519 intent and performs an authenticated read against the pinned peer.
   The launcher checks the complete synthetic anchor, SHA-256 and revision
   against the permit and pin. Neither process spawn nor delivery is evidence.
3. The launcher reconstructs the exact readiness fields from the verified
   intent, enrollment and actual read. The holder supplies only the start
   of the 30-second window. The launcher uses OpenSSL RS256 to countersign
   `blood-mesh-observed-v1|SERVER|OWNER|` followed by the canonical
   `blood-mesh-req-v1:` message. The checkpoint digest hashes the concatenated
   lowercase fixed-width SHA-256 revision and content digests. No OAuth
   claims or new access tokens are issued.
4. The one-step local `blood-mcp synthetic-mesh-step DIRECTORY` command
   verifies the owner's Ed25519 `wake.json` intent via OpenSSL 3
   `EVP_PKEY_ED25519` (checking `session`, `principal == pin.owner` distinct
   from `peer` and `server`, `action == "reconnect"`, `checkpoint`, `epoch`,
   `operation`, `nonce`, and `<= 120s` TTL), verifies both RS256 signatures
   against distinct RSA keys, checks the pin, lease, session, challenge and
   epoch, and atomically consumes the nonce and records readiness. The
   observer removes both transient `observation.sig` and `wake.json`.
   Removing the private enabled marker disables subsequent invocations.
   A new host or replacement enrollment needs separate owner initialization.
   The adapter accepts no effect or provider lifecycle commands.

## Limits

The coordinator trusts the enrolled observer's account of a point-in-time
read. It does not verify a QUIC transcript or independently re-read data.
A compromised observer plus holder can lie about the read. The fixture
separates keys and directories under a single trusted OS user. It cannot isolate hostile same-user processes. Protect the observer,
clock, database, binaries and local files. Serialize owner configuration
changes with requests. Revocation prevents future acceptance, without
retroactively invalidating an already committed observation or stopping a
running worker. A crash after commit can leave a historical observation
without a running process. Never infer current liveness from the event log.

This is a short-lived fixture. It rejects new transactions at 126 existing
events or 256 live nonces, with at most two events appended per transaction.
No automatic reset, compaction, rollback protection or database migration
is provided. The default launcher remains unchanged. There is no heartbeat,
paid provisioning, deployed control plane or remote execution path.
