# Blood MCP (sanitized public reference)

A small, project-scoped MCP bridge for reviewing files and coordinating agents. This repository contains bridge implementation code and two deliberately synthetic placeholder documents. It includes **no live workspace, project source, training data, credentials, agent chat history, or evaluation results**. No model is trained or served. The implementation is standalone Python; it can review Blood/PsychoScript source as ordinary text without executing it.

## Capabilities

- Eleven MCP tools: legacy synthetic artifact listing/read/proposal, virtual workspace listing/history/read/search/apply, agent status, guidance submission, and own-client guidance status.
- Atomic multi-file review-branch edits conditioned on current revision and file hashes. Immutable synthetic baseline, bounded file count/size/history, rejected traversal and symlinks.
- Independent client identity for application-level guidance queue visibility. Guidance is bounded and idempotent; an owner-controlled coordinator must independently review and dispatch it through an authorized external agent system.
- Local STDIO for trusted operator-controlled environments. Remote Streamable HTTP resource-server mode using RS256 access tokens with exact issuer, audience, subject and client ID, required project scopes, 15-minute maximum lifetime, token revocation and hostname/origin checks.

This is a reference, not a production-hosted service. It does not provide arbitrary filesystem/shell execution, external account operations, or a real agent-thread API. Register actual project data and credentials privately on an authorized owner-controlled deployment, not in this public repo. The sample seed is intentionally pinned; changing seed requires an operator-reviewed regeneration and a separate state. Do not point this public synthetic build at existing private bridge state.

## Local verification

Python 3.12 and Linux Git are required. Use a virtual environment, install the dependency versions in requirements.txt, then run the two tests. The tests use temporary generated signing keys and synthetic data; no external network requests or credentials are needed beyond dependency installation.

    python -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt
    python -B verify.py
    python -B verify_agents.py

The MCP SDK transport tests cover STDIO discovery and round-trip, loopback authenticated HTTP, invalid tokens, cross-client visibility, revocation, workspace CAS and atomic rollback, baseline integrity, bounds, path traversal, protected roots, and guidance receipts. The published implementation has not been validated as a live production deployment with third-party agent apps.

## Start

Initialize a fresh private state directory, mode 0700, owned only by the service operator. Store it outside the repo. Do not use a state directory containing any other research data.

    umask 077
    python server.py init /path/to/new-private-state
    python server.py stdio /path/to/new-private-state --client ClientA
    # Explicit trusted owner-only local write enablement: add --allow-write.

The `--client` label is a local queue namespace, not authentication. Do not give an AI process arbitrary command/file permissions as the same Unix identity that owns this state if you require independent owner control. Host private state/coordinator under an isolated identity or on a separate owner host.

The server's owner-local `agent-coordinator` command accepts one JSON object on stdin:
    
    {"action":"queue","offset":0}
    {"action":"publish","alias":"research-agent","status":"working","revision":"<current 40-character review revision>","summary":"Synthetic review ongoing.","result":"No reviewed result."}
    {"action":"transition","id":"<pending guidance record ID>","expected_stamp":123,"state":"accepted","outcome":"Owner-approved project guidance."}

Agent aliases are research-agent, implementation-agent and review-agent. Only the owner-local coordinator may publish or transition; the MCP tools can submit or inspect guidance. Never treat queue records as proof that an outside agent performed an action. The coordinator must validate each instruction and separately verify dispatch; do not automatically execute arbitrary model-produced guidance. Same-account local processes can edit the private operational state directly; the CLI is not a security boundary without actual OS/process separation.

## Authenticated remote MCP

Keep the server bound to loopback. Configure TLS and network controls on an existing owner-operated host and a compatible OAuth 2.1 issuer with PKCE and the exact resource audience. The example OAuth file below is a shape only and has no credentials. Generate/import real configuration privately rather than publishing any key or token.

    {
      "issuer":"https://issuer.example.invalid/",
      "resource":"https://project.example.invalid/mcp",
      "clients":[
        {"label":"ClientA","subject":"<immutable-subject>","client_id":"<registered-client-a>","scopes":["blood.read","blood.write"]},
        {"label":"ClientB","subject":"<immutable-subject>","client_id":"<registered-client-b>","scopes":["blood.read"]}
      ]
    }

The private state directory needs oauth.json, the issuer's RSA public key in public.pem, and revoked.txt (initially empty; contains hashes of revoked token JTIs). The actual authorization server must issue signed RS256 access tokens with typ at+jwt, exact issuer and resource URI audience, sub, client_id, exp, iat, jti, and scope containing blood.read and optionally blood.write, with no unknown/duplicate scopes, within the per-client configured ceiling. The issuing private signing key must remain entirely outside the service/repository. A missing, mismatched, expired, revoked or wrong-audience token fails authentication. Each client should have an independent registration and revocable tokens. Use the trusted OAuth flow and vault facilities of the intended client, not a plaintext token in model conversation. Do not disable token checks to make a connection work.

    python server.py http /path/to/new-private-state --port 8716

HTTPS reverse proxy must preserve the exact configured Host. Bind proxy listener to approved network, constrain egress, do not expose unauthenticated loopback proxy. A client on a shared bot account may have account-wide app access; verify the intended client and audience before connecting. Remote OAuth and Iroh deployment are intentionally not enabled or tested in this source release.

## Source provenance
Bridge implementation and synthetic fixtures were generated for this project. No third-party implementation code or actual model/project source is vendored. Dependencies in requirements.txt are installed separately under their respective licenses. Public visibility alone does not grant a license to reuse this code; the repository owner may explicitly choose licensing terms. All bundled data are synthetic. The source publication candidate contains no private infrastructure configuration or test logs.

See [Iroh transport proposal](IROH.md) for the private transport architecture and validation plan.

## Scope and rotation hardening

Both local stdio and absent per-client OAuth scopes now default to read-only. HTTP authentication requires the exact project audience and blood.read. The owner must explicitly list each client permission in oauth.json. The token must contain blood.read and may additionally contain blood.write only when that client's configured ceiling allows it. Unknown scopes, wildcards, duplicates, write-only scopes and scope escalation are rejected. A valid read-only client can see all 11 tool descriptions, but invocation of workspace_apply, propose, or agent_guidance_submit requires blood.write and rejects before activity or project mutation. No wildcard matching. Client identity and queue visibility remain distinct. Logs record only hashed actor, tool name and denied status for scope denials.

Migration: stop the existing server, back up private state, install the new server.py in an isolated reviewed copy, inspect existing private oauth.json without copying it into this repository. Add explicit scopes arrays to every intended client before restart. Existing clients without arrays become read-only; legacy single-client configuration also defaults read-only. If write is intended, convert to explicit clients list above. The issuer must also issue the matching scopes (server does not elevate them). For local trusted stdio, --allow-write is an explicit operator flag; it is not authentication and cannot secure an otherwise unrestricted same-OS-user agent. Preserve existing Git state, never reinitialize it. Restart to apply changed client ceiling. Test read-only and write client scope separately using synthetic state before private deployment.

The Iroh client needs a real 15-minute-or-shorter access token from the existing OAuth issuer. It reloads the owner-protected token file every request, so rotation works without restarting the STDIO session. Use a provider-supported OAuth client or vault integration, with authorization code+PKCE and the provider's permitted refresh token flow for user-delegated authorization, or an explicitly authorized confidential client-credentials flow if your existing issuer supports the exact resource audience/subject and scopes. A client-credentials grant acts under the application's identity, not an impersonated end user. Configure the same immutable subject on the project server. Never turn a user session or arbitrary provider token into a project token.

No OAuth refresh implementation or token endpoint is invented here. The external owner-approved issuer helper must keep its client secret, refresh token or private key in a dedicated protected vault/process outside the model-readable workspace. Its issuer/token endpoint, resource/audience, client ID, granted scopes and TLS trust are operator configuration, never model-controlled inputs. Follow issuer-specific supported discovery, client auth, rotation and revocation. Prefer sender-constrained credentials if compatible; the current MCP resource server verifies a JWT bearer over Iroh and does not implement DPoP/mTLS token binding. Do not claim the endpoint ID alone binds the JWT sender. Use the least privilege scopes, rotate before expiry (e.g. shortly before the issuer's expiry), and revoke old token/refresh grants when needed. The adapter does not silently retry writes and a failed request is not automatically replayed after renewal.

Rotation proof: the test gave a stand-in synthetic issuer's 15-second test token to the Iroh STDIO client (not a real credential). The same process accepted requests before expiry, rejected after expiry, then accepted subsequent requests after an owner-local atomic token file replacement. Actual provider or remote relay renewal is unverified. See [iroh-adapter/README.md](iroh-adapter/README.md) for safe file replacement procedure and commands.

Official references: https://datatracker.ietf.org/doc/html/rfc9700 ; https://datatracker.ietf.org/doc/html/rfc6749 ; https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization ; https://developers.google.com/connected-apps/mcp/oauth .
