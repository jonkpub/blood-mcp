# Private Iroh transport

Iroh can connect two authenticated endpoints using QUIC, with relay fallback. An Endpoint ID identifies a peer. Exchange it securely and keep the private key in the endpoint's protected store. Relay traffic is encrypted end-to-end; addressing metadata is not necessarily anonymous.

A normal MCP client speaks STDIO or Streamable HTTP. A client-side adapter receives MCP requests and carries **bounded framed** messages (512 KiB, matching this bridge's STDIO limit) over an authenticated Iroh stream. A server-side adapter forwards only those messages to the private MCP entry point.

The adapter forwards MCP over the private Unix socket with a fixed Host and the authenticated peer identity. The backend also listens on loopback. [Scoped blob replication](iroh-adapter/BLOBS.md) uses the same peer boundary with a separate pull command and explicit grants. Do not expose a generic network or shell forwarder.

## Pairing, binding, and teardown

Borrow short-lived, single-use pairing from Deadbolt/Browse-style enrollment:

1. The owner mints a pairing secret that expires quickly and can be used once.
2. The client presents that secret only during enrollment, then stores its own endpoint key.
3. The service records the peer Endpoint ID **and** the OAuth `client_id` / label it is allowed to present.
4. Every forwarded MCP request still needs a valid audience-bound access token for that same client.
5. Revoking the peer, the OAuth client, or a token **closes active Iroh connections** for that peer. Do not wait for idle timeout.
6. No 0-RTT mutations. Handshake must complete before any request is parsed.

The Rust adapter speaks MCP `2026-07-28` plus the handshake versions, reuses one Iroh connection, caps each peer at two connections, pairs with a single-use ticket, and forwards to the Blood backend over `BLOOD_MCP_UNIX`. Removing a peer from `peers.json` closes that peer's active connections. `blood-mcp-iroh broker` renews the access-token file from a pinned token URL. Local synthetic tests only; no live endpoints or credentials belong in this repository.

## Suggested acceptance

1. Synthetic workspaces; pin both endpoint IDs; refuse unregistered peers before parsing MCP.
2. Direct peer and authorized relay fallback; do not claim IP anonymity.
3. Valid/invalid application tokens after peer authentication.
4. MCP list/read/CAS write, stale revision, guidance isolation, bounds, no 0-RTT write.
5. Local STDIO adapter or Streamable HTTP; separate OS identities for agent and coordinator.
6. Removing one peer does not revoke others; revocation drops active connections.

Official references: https://docs.iroh.computer/deployment/security-privacy and https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
