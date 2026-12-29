# Blood MCP private Iroh adapter (candidate)

This standalone Rust adapter is a source-only add-on for the separately published sanitized Blood MCP reference. It is not a generic TCP tunnel, not an agent service, and does not contain project content, endpoint credentials, signing keys or tokens. It has no built-in OAuth issuer and never automatically publishes or connects endpoint credentials.

## Protocol and constraints
- [Signed session reconnect](SESSION.md) covers the opt-in wake-stdio command, lifecycle limits and durable actor proposal.
- [Scoped file and artifact replication](BLOBS.md) adds an optional pull-only CLI on the existing Iroh connection protocol. No blob grants are installed by default.
- Pinned Iroh 1.7.0. Each client and service has its own Ed25519 endpoint key. The client receives the service's EndpointAddr and independently pins the service public ID (contains its public ID and routing information); the service admits only IDs explicitly registered in its owner-maintained allowlist. A connection must complete the authenticated handshake, match the fixed ALPN and pass peer allowlist before any request is acted on. TLS ticket cache disabled; code does not enter 0-RTT, and refuses received early-data streams.
- Every bounded MCP request contains only a short-lived application access token, negotiated MCP version and JSON-RPC message. It forwards POST /mcp over the configured private Unix socket with an owner-configured Host, without redirects, arbitrary URLs, caller-supplied HTTP headers, proxy, shell, filesystem or service commands. Unregistered methods or unexpected request fields are rejected.
- The Blood MCP server (`./blood-mcp http`) is the authenticated loopback backend. STDIO reuses an authenticated Iroh connection with one bidirectional stream per request. After a transport error it can reconnect once for selected reads and handshakes. STDIO side supports newline-delimited MCP, initialize, initialized notification, ping, tools/list/call and cancellation notification. It tracks the negotiated MCP version. The Blood backend uses principal-bound sessions for handshake revisions and per-request metadata for the modern protocol. The adapter requires this Blood-specific behavior and does not support generic stateful Streamable HTTP or SSE-only services. It intentionally does not implement remote server notifications or streamed partial results.
- Existing Blood OAuth checks (issuer/audience/subject/client/scopes, expiry, revocation) still run for every backend POST; Iroh authentication is a separate condition, not a substitute. Blood also listens on loopback on the isolated owner host. Protect both the socket and the HTTP listener. Iroh QUIC encrypts the peer segment. Do not co-locate untrusted processes with the loopback listener/state. Backend service owner and coordinator must not share filesystem/command identity with untrusted model runtime. Bind the Blood HTTP server to loopback and firewall/ACL it; only the intended bridge may reach it. If those conditions cannot be met, don't deploy.
- Up to eight concurrent handlers, two service connections per peer, 256 streams per connection, request frame 512 KiB, response 4 MiB, per-phase deadline 20s. No automatic retry after uncertain write. Replaying an identical CAS write fails the stale revision gate, and guidance/proposal replay is idempotent; a fresh authorized request may still make a new edit. Revocation is independent at both layers. This is an extra transport filter, not a complete security audit or production DoS solution.

## Build and run synthetic test
Use an official Rust toolchain capable of building Iroh 1.7.0 (the candidate build environment used Rust 1.101.0), and the separately published sanitized Blood MCP code/requirements.
    
    cargo build --locked
    cargo test --locked
    /path/to/sanitized-blood-mcp/blood-mcp e2e /path/to/sanitized-blood-mcp /path/to/sanitized-blood-mcp/blood-mcp target/debug/blood-mcp-iroh

The Blood end-to-end harness creates temporary throwaway endpoint identities and an RSA signing key, initializes synthetic state, starts the Blood server, launches an Iroh endpoint with no relay or address-discovery service, and drives the adapter over STDIO. It covers pairing, connection reuse, `resources/list`, `server/discover`, revocation teardown, scope ceilings, token rotation, and broker renewal. It does not connect external agents, a relay service, or a live workspace. Test output omits generated IDs and tokens.

## Owner-controlled enrollment after independent review
Run only on authorized devices. Use separate mode-0700 directories outside the repository and avoid shared bot home directories; never paste private keys or JWTs into conversations. Make sure the intended agent can run a supported custom STDIO MCP executable. A shared Bot app can be accessible to other Bots on the account, so do not use a shared or broad account if only one Bot should be able to reach the project.

1. Build the same audited, pinned candidate on the owner-controlled service and intended client.
2. **On intended client:** generate its endpoint identity. This writes a new mode-0600 private file and prints only the public Endpoint ID.
    
        umask 077
        blood-mcp-iroh keygen /private/client/client.key
    
   Do not transmit the key. Transfer the displayed **public ID only** securely to the owner. The client may be GrokBot; use a separate client identity rather than reusing another model's secret.
3. **On the owner host**, use the same private state directory for Blood and the adapter. Verify the client's public ID out of band. Register the client with the approved OAuth issuer and in `oauth.json` with an explicit scope ceiling. Create `peers.json` in that state directory with mode 0600. Each binding must match the public endpoint ID, OAuth client ID and label exactly. The example below uses placeholder values.

        {"peers":[{"id":"CLIENT_PUBLIC_ID","client_id":"client-b","label":"ClientB"}]}

   Generate the service key once. Start the initialized backend with its private socket enabled. Keep the backend running.

        umask 077
        blood-mcp-iroh keygen /private/service/service.key
        BLOOD_MCP_UNIX=/private/service/mcp.sock ./blood-mcp http /private/service

   After the socket is ready, run the adapter in a separate process. The syntax is `blood-mcp-iroh serve KEY PEERS_JSON HOST local|relay UNIX_SOCKET`. Use the same socket path as the backend. For a same-host synthetic test run

        umask 077
        blood-mcp-iroh serve /private/service/service.key /private/service/peers.json project.example.invalid local /private/service/mcp.sock > /private/service/server-address.json

   Replace the example hostname with the exact approved resource URL host in oauth.json. Serve prints service EndpointAddr JSON (public ID plus routing addresses). Capture in a protected address file, transfer only that JSON privately to the authorized client; verify its actual server ID against separately exchanged owner public ID before use; client command independently requires that same verified ID. For same-host synthetic connectivity testing use local mode (explicit loopback address only, no relay/discovery preset); remote relay/discovery mode may contact configured Iroh infrastructure and reveal metadata such as endpoint and network addressing, not decrypted traffic. Do not enable relay until owner explicitly approves use and terms.
4. Use a distinct short-lived project OAuth access token from a legitimate owner-configured issuer and intended agent credential facility. Place it in mode-0600 file owned by agent adapter process, outside repository. Do not pass token value on command line. Adapter checks file ownership/permissions, size, no symlink, and re-reads the token on each request; external trusted OAuth refresh/rotation provisioning remains operator responsibility. File contains a single bearer access token, not a signing key. The app must support local executable custom MCP setup under intended scoped identity.
    
        blood-mcp-iroh stdio /private/client/client.key /private/client/server-address.json EXPECTED_SERVER_PUBLIC_ID /private/client/access.token local
    
   Replace `EXPECTED_SERVER_PUBLIC_ID` with the verified service ID. For an approved remote test, change `local` to `relay` on both sides and use the newly emitted service address. Register this command and argument list as the intended client's custom STDIO MCP app, not as an arbitrary shell command. The literal example paths are placeholders. Verify actual capabilities with synthetic workspace before connecting actual project.
5. To revoke a peer, atomically replace `peers.json` with a valid mode-0600 file omitting that binding. The adapter reloads the file and closes connections for removed IDs. Deleting or corrupting the file can leave cached bindings in memory. Revoke application tokens and the client registration independently. Stop the adapter for emergency teardown.
    
The public source has no real endpoints, credentials or enrollment. Actual remote relay traversal, external agent account connection and private workspace enrollment require further independent verification and approval. No license grant over generated code is implied; dependencies are separately installed under their upstream licenses.

Official references: https://docs.iroh.computer/deployment/security-privacy ; https://docs.rs/iroh/1.7.0/iroh/endpoint/struct.Connection.html ; https://docs.rs/iroh/1.7.0/iroh/endpoint/struct.Builder.html ; https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization .

Local test and build passed on Linux; rustls ring provider is used (upstream emits a deprecation warning because ring does not support post-quantum algorithms; no post-quantum security claim). Remote relay mode remains unverified.

## Access-token replacement without restarting STDIO

Only a trusted owner-side credential provider process may write the token file. The adapter reloads on every request. Obtain a new project JWT from an existing authorized issuer using its supported OAuth client-credentials or refresh-token flow as described in the parent README. Never let an agent supply token endpoint URL, secret, refresh token, audience, scope or private signing key. The token generator is deliberately outside this code. A missing or invalid file causes a fail-closed local request/process error; avoid partial replacements by atomically replacing a complete protected token file.

On the owner-controlled client host, configure the approved vault/issuer helper to stage the new bearer at a same-directory temporary path with mode 0600, write complete contents and fsync, then rename over the existing mode-0600 access.token and fsync the directory. Do not print tokens or place values in process arguments, shell history, chat, code or public paths. Use the identity that runs the Iroh client for destination ownership. The parent directory must be owned and write-restricted by that trusted identity. A restricted model workspace cannot read this directory; if the Bot controls arbitrary processes under the same Unix account, use an isolated connector/helper identity instead of claiming file mode is sufficient. For emergency revocation, invalidate grants at issuer and backend and remove peer allowlist entry, then stop/restart adapter to remove current connections.

The supplied synthetic test exercised expired-token refusal followed by replacement and successful requests in the same running STDIO process. This is local synthetic proof of file-reload semantics, not proof of a live external issuer refresh flow. Each request gets an independent current token; no automatic retry/replay of expired or uncertain writes. Keep issuer access tokens at <=900 seconds, rotate proactively, and use separate client identity, scopes and token for every authorized Bot.
