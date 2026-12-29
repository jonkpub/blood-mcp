# Signed reconnect and recovery boundaries

The owner can start `blood-mcp-iroh wake-stdio KEY SERVER_ADDR_JSON SERVER_PUBLIC_ID TOKEN_FILE local|relay STATE SIGNED_INTENT`. The first five arguments are identical to `stdio`. Use a dedicated canonical absolute 0700 client state directory, a 0600 signed intent and a pre-provisioned 0600 `STATE/session.json`. The caller supplies the local paths. A remote message cannot choose a path, command, host, token, provider or URL. Only run this from a trusted owner-side launcher. Keep the supervisor isolated from agents with filesystem or shell access. Ordinary `stdio` remains available to holders of the owner-controlled Iroh key and bearer. The signed wake gates this activation path and confers no project access.

## Handoff contract

Use one dedicated Ed25519 signing key per principal and a separate session for each immutable deployment, audience and pinned peer pair. The actor owns the acknowledged checkpoint number. Install a trusted local snapshot only after its corresponding data is durable. Bind that cursor to the client journal before launching. Initial example (placeholders require substitution)

```json
{"session":"<32 lowercase hex>","signer":"<64 lowercase hex>","peer":"<client endpoint>","server":"<server endpoint>","mode":"local","checkpoint":7,"epoch":0,"operation":"","digest":"","attempts":0,"connected":false}
```

The owner signs the following compact, fixed-order JSON object prefixed with UTF-8 `blood-mcp-wake-v1` and one NUL byte. IDs are fresh opaque 128-bit lowercase hex values. The principal is the pinned raw Ed25519 public key in lowercase hex. All numbers are unsigned integers. Use a new operation and nonce per increasing epoch and expire within 120 seconds. Deliver a private JSON envelope with fields `intent` (object) and `signature` (128 lowercase hex digits). The integration test shows independent OpenSSL signing with a synthetic key.

```json
{"session":"<session>","principal":"<signer>","operation":"<operation>","action":"reconnect","epoch":1,"checkpoint":7,"nonce":"<nonce>","expires":0}
```

The journal checks the exact session, signer, epoch and last acknowledged checkpoint. A local exclusive lock serializes activation. A retry consumes one of five attempts on disk before dialing. Exponential delay with jitter caps at four seconds. The overall activation deadline cannot exceed the signed expiration. A crash before the receipt permits retry of the identical pending intent within the remaining budget. The probe is an idempotent authenticated MCP tools/list request. A successful pin and probe record a receipt before entering stdio. `connected` means that probe succeeded at that epoch. It never certifies ongoing liveness, application progress or task completion. Duplicate completed intents are refused. A fresh epoch is required after success, including a crash after the receipt. Preserve the journal across restarts and fence restored copies against authoritative epochs. The local journal retains one latest operation. The durable actor must own global operation deduplication, revocation, session exclusivity and checkpoint advancement. Never restore an old journal as the authority for fresh requests.

## Compute lifecycle

| Observed state | Safe action |
| --- | --- |
| Idle, still live | Use an authenticated wake event or owner launch, then reconnect on demand. The client reuses its endpoint and retries only designated safe reads once after a stream failure. No periodic application ping. |
| Disconnected, resumable | A separately authorized provider implementation must reconcile its operation ID against the provider before requesting resume, then obtain current routing and reauthenticate. |
| Terminated | Require explicit provisioning authorization, provider support, cost policy, a verified durable checkpoint and fresh peer enrollment. Otherwise return unavailable. |

Only live reconnect is implemented. The provider interface and tests distinguish the other cases and reject unsupported requests. No lifecycle API, cloud credentials, paid relay, scheduled task, WebSocket daemon or Worker is installed. The existing [signaling protocol](https://github.com/jonkpub/iroh-signaling) accepts an empty wake object and hibernates control sockets. Preserve that contract. A blind hint can prompt a trusted launcher to consult its own pending signed intent. It cannot issue that intent or restart stopped compute. Keep scripts, results, manifests, grants and bearer tokens off the coordination plane.

[Codex Cloud environments](https://developers.openai.com/codex/cloud/environments) document task setup, maintenance on cached resume and cache invalidation. A cache of up to 12 hours is neither durable state nor a guarantee of process survival. Never cache secrets or private checkpoints in shared setup. [Antigravity Remote Agents](https://antigravity.google/docs/remote-agents/) can keep working while the user's device sleeps. [SDK session resume](https://antigravity.google/docs/sdk/sessions/) uses a saved conversation and save directory. Neither document establishes a caller-controlled VM wake API for this integration. Missing provider authority remains a hard stop.

## Tardigrade review and proposed actor boundary

Reviewed [PR 904](https://github.com/clavia-labs/tardigrade/pull/904) at [103220d](https://github.com/clavia-labs/tardigrade/tree/103220d02494fb77795a6f5f47966bfe24a6bb3b/blood). The [MIT license](https://github.com/clavia-labs/tardigrade/blob/103220d02494fb77795a6f5f47966bfe24a6bb3b/LICENSE) requires the notice for substantial reuse. Borrow the structure now. No framework code was copied.

- `core/durable.blood` and `core/effect.blood` fold typed events and derive pending commands. Graph settlement suppresses repeated effect positions. `core/actor.blood` mutates the graph before appending. Discard in-memory state after any failed append and rehydrate before sending effects. A unique settlement cannot make external effects exactly once.
- `core/mailbox.blood` runs a single command owner with cancellable workers and an unbounded work channel. Bound the queue, reject excess input, cancel obsolete epochs and fence late results. `core/actor.blood` restores compatible checkpoints plus the tail or replays the entire log on layout change. Add a version and explicit state validation.
- The native `SqliteEventLog` uses a persistent SQLite connection, WAL and a unique partial index on settlement positions. The Wasm example embeds an agent graph. Its TypeScript host stores messages and checkpoints and picks the earlier domain alarm or watchdog. Do not deploy that general agent. A minimal host should accept only typed metadata and arm a watchdog only for unresolved leases.
- For a portable reducer, model Claim, Activate, Acknowledge, Cancel and Expire as ordered events. Commit the fenced epoch, immutable operation receipt, last acknowledged checkpoint and wake outbox together via a native SQLite transaction or Artery 0.4.0 Durable Object storage capability. Dispatch only after commit. On timeout, reconcile by operation ID before retrying. A lease grants no permission to execute commands. Verify replay after loss before append, after commit before dispatch, after an external effect before receipt, after receipt before checkpoint and after rehydration with a stale lease. Keep this separate from data transport.
- Upstream pins Blood 0.0.23. In a scratch checkout Blood 0.0.26 required a pin change and six lock updates. Full check rejected `core/mailbox.blood:181` with `cannot_mutate_immutable_borrow` inside the scoped command callback, although the outer parameter already says `mut`. The native counter still built. Three launches observed counts 1, 2 and 3 with checkpoint recovery at sequence 3. Replaying synthetic database copies with only events through sequence 2 or 3 and no checkpoint produced pending counts 1 and 0 respectively. Independently deduplicate external operations at the receiver.
- The documented `blood build tardigrade.wasm.root --emit cdylib --target wasm32 --release` also succeeded in that updated scratch workspace. Node validated the module with zero imports and exports including `tdg_step`, `blood_alloc` and `blood_free`. No Worker was deployed or invoked.

See the [stopped-worker recovery gate](RECOVERY.md) for an independent owner launcher and authenticated checkpoint read.
