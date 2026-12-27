# Pre-registered OpenCode client

OpenCode can use a pre-registered OAuth client. Do **not** enable open dynamic client registration for this bridge.

Example shape only (no credentials):

```json
{
  "mcp": {
    "blood-review": {
      "type": "remote",
      "url": "https://project.example.invalid/mcp",
      "oauth": {
        "clientId": "<pre-registered-client-id>",
        "issuer": "https://issuer.example.invalid/"
      }
    }
  }
}
```

Issue a dedicated registration per agent identity (`ClientA` / `ClientB` labels in `oauth.json`). Grant the minimum scopes:

- viewer: `blood.read`
- member: `blood.read blood.write`
- guidance: add `blood.guidance` only when that client's `oauth.json` ceiling includes it
- missing client `scopes` default to `blood.read`

Keep tokens out of model transcripts. Restrict tools per agent in the OpenCode config rather than giving every client write and guidance together.
