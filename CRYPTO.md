# Cryptography choice

Blood 0.0.25 still documents `std.crypto`, `pkg/jwt`, and related packages as **unaudited** and not for production. This bridge therefore does **not** use Blood-native JWT, RSA, SHA-256, or TLS for authentication.

RS256 access-token verification, SHA-256, HMAC-SHA-256 for audit identifiers, and CSPRNG bytes are implemented through a narrow C shim (`native/host.c`) that calls:

- OpenSSL 3 `EVP_DigestVerify` / `PEM_read_bio_PUBKEY` for RS256 (`alg` pinned, `typ` `at+jwt`, RSA ≥ 2048)
- OpenSSL `SHA256` and `HMAC(EVP_sha256())`
- `/dev/urandom` for the local audit HMAC key

TLS is terminated by an owner-operated reverse proxy. The HTTP listener binds only to `127.0.0.1` and speaks cleartext HTTP/1.1 on loopback.

Overlapping verification keys are selected by JWT `kid`. A missing `kid` uses the first configured key or `public.pem`.
