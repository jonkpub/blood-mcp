# Blood MCP agent guidance

Follow the workstation and repository branch policy (feature branches target dev; stable promotion is reviewed separately). This is a sanitized reference repository. Never commit live workspace data, keys, credentials, tokens, agent history, or results.

Use Transfuse for interactive HTTP diagnostics against the [disposable loopback fixture](docs/transfuse.md). Import the credential-free [collection](docs/transfuse-local.postman_collection.json). Keep Host/Origin and auth gates intact; denial is expected, not an invitation to weaken them. Transfuse saves plain-text requests in `~/Transfuse`. Never insert real credentials, persisted bearer/session tokens, private endpoint names, or protected request/response data. Never point the collection at production.

Transfuse v0.3.0 also supports agent MCP: use only explicitly enabled, isolated synthetic request stores, not a user's credential-bearing store; review the exact URL, method and body before sending. Do not use it for OAuth issuance, STDIO, Iroh, WebSocket or scripted tests. Use the existing scoped MCP clients and Blood end-to-end gates for authenticated reads, mutations/approvals, transport, session, recovery and security verification.
