// Confined PsychoScript 0.21.0 policy guard for Blood MCP mesh metadata envelopes.
// Enforces strict metadata opacity before any envelope enters the hibernating DO or
// mesh coordination log:
// - No project payloads, paths, scripts, diffs, blob grants, bearer tokens, URLs, or secrets.
// - No periodic heartbeat kind (rejected fail-closed).
// - Wake/reconnect/provider_restart_ack TTL bounded to <= 120s (aligned with PR #10 SESSION.md).

function isLowerHex(s, minLen, maxLen) {
  if (typeof s !== "string" || s.length < minLen || s.length > maxLen) return false
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    const ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102)
    if (!ok) return false
  }
  return true
}

function isSafeToken(s, minLen, maxLen) {
  if (typeof s !== "string" || s.length < minLen || s.length > maxLen) return false
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    const ok =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 || c === 95 || c === 46
    if (!ok) return false
  }
  return true
}

function hasForbiddenMarkers(raw) {
  const lower = raw.toLowerCase()
  const banned = [
    "bearer ",
    "-----begin ",
    "api_key",
    "api-key",
    "password",
    "secret_value",
    "client_secret",
    "refresh_token",
    "access_token",
    "anchor_sha256",
    "blob_grant",
    "http://",
    "https://",
    "file://",
    "../",
    "/home/",
    "/etc/",
    "/workspace/",
    "baseline/",
    "research/",
    "sealed"
  ]
  for (const item of banned) {
    if (lower.indexOf(item) >= 0) return true
  }
  return false
}

function validateEnvelope(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 4096) {
    return { ok: false, reason: "envelope size out of bounds" }
  }
  for (const ch of raw) {
    const cp = ch.codePointAt(0)
    if (cp < 32 || cp === 127) return { ok: false, reason: "control characters forbidden" }
    if (cp === 0x200e || cp === 0x200f || cp === 0xfeff) return { ok: false, reason: "bidi/bom forbidden" }
    if (cp >= 0x202a && cp <= 0x202e) return { ok: false, reason: "bidi forbidden" }
    if (cp >= 0x2066 && cp <= 0x2069) return { ok: false, reason: "bidi forbidden" }
  }
  if (hasForbiddenMarkers(raw)) {
    return { ok: false, reason: "non-opaque or sensitive content rejected" }
  }
  let obj
  try {
    obj = JSON.parse(raw)
  } catch (_) {
    return { ok: false, reason: "malformed json" }
  }
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, reason: "object required" }
  }

  const allowedKeys = {
    version: true,
    kind: true,
    resource_hash: true,
    principal_hash: true,
    session_id: true,
    op_id: true,
    wake_id: true,
    nonce: true,
    issued_at: true,
    expires_at: true,
    expected_epoch: true,
    lease_ttl_s: true,
    deadline_s: true,
    checkpoint_seq: true,
    checkpoint_digest: true,
    read_proof_digest: true,
    provider_class: true,
    provider_receipt_digest: true,
    reconnect_attempt: true,
    worker_present: true,
    launcher_present: true,
    wake_http_status: true,
    wake_delivered: true,
    wake_retry_after_s: true,
    revision_digest: true,
    request_digest: true,
    receipt_digest: true,
    outcome: true,
    kid: true,
    sig_b64url: true
  }

  const keys = Object.keys(obj)
  for (const k of keys) {
    if (allowedKeys[k] !== true) {
      return { ok: false, reason: "unknown metadata key rejected" }
    }
  }

  if (obj.version !== 1) return { ok: false, reason: "unsupported schema version" }
  // Periodic heartbeat intentionally omitted (rejected fail-closed).
  const allowedKinds = {
    claim: true,
    enqueue: true,
    start: true,
    cancel: true,
    complete: true,
    fail: true,
    wake: true,
    wake_feedback: true,
    hibernate: true,
    disconnect: true,
    reconnect: true,
    terminate: true,
    mark_unavailable: true,
    provider_restart_ack: true,
    ack_checkpoint: true,
    verify_readiness: true
  }
  if (allowedKinds[obj.kind] !== true) return { ok: false, reason: "invalid kind" }

  if (!isLowerHex(obj.resource_hash, 64, 64)) return { ok: false, reason: "invalid resource_hash" }
  if (!isLowerHex(obj.principal_hash, 64, 64)) return { ok: false, reason: "invalid principal_hash" }
  if (!isLowerHex(obj.nonce, 16, 64)) return { ok: false, reason: "invalid nonce" }
  if (obj.session_id !== "" && !isLowerHex(obj.session_id, 16, 64)) return { ok: false, reason: "invalid session_id" }
  if (obj.op_id !== "" && !isLowerHex(obj.op_id, 16, 64)) return { ok: false, reason: "invalid op_id" }
  if (obj.wake_id !== "" && !isLowerHex(obj.wake_id, 16, 64)) return { ok: false, reason: "invalid wake_id" }
  if (obj.checkpoint_digest !== "" && !isLowerHex(obj.checkpoint_digest, 64, 64)) return { ok: false, reason: "invalid checkpoint_digest" }
  if (obj.read_proof_digest !== "" && !isLowerHex(obj.read_proof_digest, 64, 64)) return { ok: false, reason: "invalid read_proof_digest" }
  if (obj.provider_receipt_digest !== "" && !isLowerHex(obj.provider_receipt_digest, 64, 64)) return { ok: false, reason: "invalid provider_receipt_digest" }
  if (obj.revision_digest !== "" && !isLowerHex(obj.revision_digest, 64, 64)) return { ok: false, reason: "invalid revision_digest" }
  if (obj.request_digest !== "" && !isLowerHex(obj.request_digest, 64, 64)) return { ok: false, reason: "invalid request_digest" }
  if (obj.receipt_digest !== "" && !isLowerHex(obj.receipt_digest, 64, 64)) return { ok: false, reason: "invalid receipt_digest" }

  const allowedProviders = {
    "": true,
    local_supervisor: true,
    cloud_vm: true,
    container_runtime: true,
    durable_object: true
  }
  if (allowedProviders[obj.provider_class] !== true) return { ok: false, reason: "invalid provider_class" }

  const allowedOutcomes = { "": true, ok: true, error: true, cancelled: true }
  if (allowedOutcomes[obj.outcome] !== true) return { ok: false, reason: "invalid outcome" }
  if (!isSafeToken(obj.kid, 1, 32)) return { ok: false, reason: "invalid kid" }
  if (obj.sig_b64url !== "" && !isSafeToken(obj.sig_b64url, 32, 1024)) return { ok: false, reason: "invalid signature encoding" }

  if (typeof obj.issued_at !== "number" || typeof obj.expires_at !== "number") {
    return { ok: false, reason: "timestamps required" }
  }
  const maxTtl = (obj.kind === "wake" || obj.kind === "wake_feedback" || obj.kind === "reconnect" || obj.kind === "provider_restart_ack") ? 120 : 300
  if (obj.expires_at <= obj.issued_at || (obj.expires_at - obj.issued_at) > maxTtl) {
    return { ok: false, reason: "envelope ttl out of bounds" }
  }
  if (typeof obj.expected_epoch !== "number" || obj.expected_epoch < 0) {
    return { ok: false, reason: "invalid expected_epoch" }
  }
  if (typeof obj.lease_ttl_s !== "number" || obj.lease_ttl_s < 0 || obj.lease_ttl_s > 600) {
    return { ok: false, reason: "lease_ttl_s out of bounds" }
  }
  if (typeof obj.deadline_s !== "number" || obj.deadline_s < 0) {
    return { ok: false, reason: "invalid deadline_s" }
  }
  if (typeof obj.checkpoint_seq !== "number" || obj.checkpoint_seq < 0) {
    return { ok: false, reason: "invalid checkpoint_seq" }
  }
  if (typeof obj.reconnect_attempt !== "number" || obj.reconnect_attempt < 0 || obj.reconnect_attempt > 32) {
    return { ok: false, reason: "reconnect_attempt out of bounds" }
  }
  if (typeof obj.worker_present !== "boolean" || typeof obj.launcher_present !== "boolean") {
    return { ok: false, reason: "presence booleans required" }
  }
  if (typeof obj.wake_http_status !== "number" || obj.wake_http_status < 0 || obj.wake_http_status > 599) {
    return { ok: false, reason: "wake_http_status out of bounds" }
  }
  if (typeof obj.wake_delivered !== "boolean") {
    return { ok: false, reason: "wake_delivered boolean required" }
  }
  if (typeof obj.wake_retry_after_s !== "number" || obj.wake_retry_after_s < -1 || obj.wake_retry_after_s > 3600) {
    return { ok: false, reason: "wake_retry_after_s out of bounds" }
  }

  return { ok: true }
}

validateEnvelope(ENVELOPE)
