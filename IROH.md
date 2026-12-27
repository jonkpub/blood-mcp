# Proposed private Iroh transport

Iroh can connect two authenticated endpoints using QUIC, with relay fallback if the endpoints cannot connect directly. An Endpoint ID identifies a peer; exchange it securely and keep the corresponding private key in the endpoint's protected device store. Relay traffic is encrypted end-to-end, but relay/direct addressing metadata is not necessarily anonymous. 

A normal MCP client supports STDIO or Streamable HTTP, not a raw Iroh protocol. A client-side adapter would receive MCP requests from the agent's process and carry bounded framed messages over an authenticated Iroh stream. A server-side adapter would forward only those messages to the private MCP entry point. The bridge already supports authenticated Streamable HTTP on loopback. One possible design is an Iroh tunnel carrying the TLS connection to the protected MCP listener so exact HTTP host, bearer authorization, audience and server TLS validation still work. Do not expose a generic network or shell forwarder: fix the target service, port and protocol server-side. Do not accept arbitrary URL, socket destination, or command input.

**Design only, not implementation.** No Iroh endpoint/client, relay, transport or real credential is provided by this repository. Verify the pinned Iroh API in the chosen adapter before implementing. Use independently generated server and client endpoint keypairs, bounded connection quotas, explicitly allowlisted peer Endpoint IDs, dedicated ALPN, handshake completion before processing requests, no 0-RTT mutations, and a separately authenticated, audience-bound MCP OAuth token even after Iroh peer verification. Prefer a dedicated owner-controlled host for the receiver and separate per-client identity; revoke endpoint allowlist entries and OAuth grants independently. Never publish private keys, tickets, access tokens, or real endpoint IDs with public source.

Suggested acceptance test:
1. Run both endpoints on synthetic workspaces. Independently pin each endpoint's ID. Verify an unregistered/mismatched peer is refused before application requests are parsed.
2. Test direct peer and authorized relay fallback. Verify encrypted transport and exact service binding; do not claim IP anonymity.
3. Test valid and invalid application tokens after peer authentication, wrong audience, expiration, revocation, and absence of credentials. All should fail closed except valid token+authorized peer.
4. Test actual MCP list, read, CAS write, stale revision denial, submit, client-isolated queue, bounds, replay/duplicate handling, and owner review. Ensure no 0-RTT write and no generic port forwarding.
5. Confirm independently that the intended agent app can run a local adapter under its supported STDIO mechanism, or access a compatible Streamable HTTP endpoint. No native Iroh support is assumed. Keep agent code and owner coordinator under separate OS/security identities.
6. Verify removal of one peer/client does not revoke other authorized peers, and stop operator service if isolation cannot be proved.

Official references:
- https://docs.iroh.computer/deployment/security-privacy
- https://docs.iroh.computer/about/faq
- https://docs.rs/iroh/latest/iroh/endpoint/struct.Endpoint.html
- https://docs.rs/iroh/latest/iroh/endpoint/struct.Connection.html
- https://docs.rs/iroh/latest/iroh/endpoint/struct.Connecting.html
- https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
