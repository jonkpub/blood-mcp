# Cryptography choice

Blood 0.0.28 ships AWS-LC native bindings (`pkg/crypto/awslc`, `pkg/tls/awslc`) alongside `pkg/jwt`, injected at the root of `src/main.blood` via `provide { Native, crypto.awslc.Sys, crypto.awslc.Live, tls.awslc.Sys, tls.awslc.Live }`. Upstream notes that Blood's shim/bindings and `pkg/jwt` remain early pre-alpha and unaudited; keep OpenSSL 3 FFI (`native/host.c`) in place for RS256 and SHA-256 until issuers migrate to EdDSA and bindings are audited.

Current cryptographic split:

- **AWS-LC via `crypto.Crypto` (`crypto.awslc.Live`)**:
  - `HMAC-SHA-256` for audit-log chaining and actor identifiers (`src/awslc_crypto.blood`, `src/util.blood`)
  - `Ed25519` wake-intent verification, signing, and public-key derivation (`src/mesh_ed25519.blood`), rejecting identity, small-order torsion, and non-canonical `y >= 2^255 - 19` public keys before calling AWS-LC `ED25519_verify`
  - `EdDSA` (`Ed25519`) OAuth `at+jwt` signing/verification via `pkg/jwt` (`src/eddsa_auth.blood`, `oauth.json` keys with `"alg": "EdDSA"`) with RFC 8725 double algorithm pinning (`pems` and `ed25519_keys` strictly separated)
  - `Ed25519` mesh envelope and receipt signing/verification (`"ed25519:<64-hex>"` keys in `src/mesh.blood`)
- **OpenSSL 3 via `Native` (`native/host.c`)**:
  - `RS256` access-token and mesh envelope verification (`EVP_DigestVerify` / `PEM_read_bio_PUBKEY`, RSA ≥ 2048, `typ: "at+jwt"`)
  - `SHA-256` digests and `/dev/urandom` CSPRNG bytes
- **Optional native TLS 1.3 via `tls.Tls` (`tls.awslc.Live`, `src/tls_server.blood`)**:
  - Disabled by default (cleartext HTTP/1.1 on loopback `127.0.0.1`, behind an owner-operated TLS terminator or private Iroh Unix socket).
  - Enabled when **both** `BLOOD_MCP_TLS_CERT` and `BLOOD_MCP_TLS_KEY` are set to absolute, mode-`0600` private regular files (fails closed if only one is set). `BLOOD_MCP_UNIX` remains a private plaintext Unix socket for the Iroh adapter.

Overlapping verification keys are selected by JWT `kid` within their pinned algorithm table (`pems` for `RS256`, `ed25519_keys` for `EdDSA`). A missing `kid` uses the first configured key for that algorithm.
