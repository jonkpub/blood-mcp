function sanitize(text, limit) {
  if (typeof text !== "string" || text.length === 0 || text.length > limit) {
    return { ok: false, reason: "invalid bounded text" }
  }
  for (const ch of text) {
    const cp = ch.codePointAt(0)
    if (cp < 32 && ch !== "\n" && ch !== "\t") return { ok: false, reason: "invalid bounded text" }
    if (cp === 127) return { ok: false, reason: "invalid bounded text" }
    if (cp === 0x200e || cp === 0x200f || cp === 0xfeff) return { ok: false, reason: "invalid bounded text" }
    if (cp >= 0x202a && cp <= 0x202e) return { ok: false, reason: "invalid bounded text" }
    if (cp >= 0x2066 && cp <= 0x2069) return { ok: false, reason: "invalid bounded text" }
  }
  const lower = text.toLowerCase()
  const banned = ["bearer ", "-----begin ", "api_key", "api-key", "password", "credential", "secret_value", "blind label", "sealed evaluation", "system prompt", "/etc/", "/home/", "/workspace/", "../"]
  for (const item of banned) {
    if (lower.indexOf(item) >= 0) return { ok: false, reason: "non-project or sensitive content rejected" }
  }
  if (lower.indexOf("http://") >= 0 || lower.indexOf("https://") >= 0 || lower.indexOf("file://") >= 0) {
    return { ok: false, reason: "non-project or sensitive content rejected" }
  }
  return { ok: true }
}

sanitize(TEXT, LIMIT)
