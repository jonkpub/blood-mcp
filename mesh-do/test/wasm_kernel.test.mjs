import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KERNEL_DIR = path.resolve(__dirname, "../blood-kernel");
const WASM_PATH = path.resolve(KERNEL_DIR, "out/mesh_kernel.wasm");

function readOrBuildKernelBytes() {
  if (fs.existsSync(WASM_PATH)) {
    return fs.readFileSync(WASM_PATH);
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "blood-kernel-test-"));
  const tmpWasm = path.join(tmpDir, "mesh_kernel.wasm");
  try {
    execFileSync(
      process.env.BLOOD_BIN || "blood",
      ["build", "--target", "wasm32-unknown-unknown", "--emit", "cdylib", "--opt", "z", "-o", tmpWasm],
      { cwd: KERNEL_DIR, stdio: "inherit" },
    );
    return fs.readFileSync(tmpWasm);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const CACHED_WASM_BYTES = readOrBuildKernelBytes();

const H64_A = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const H64_B = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const H32 = "0123456789abcdef0123456789abcdef";

function makeFullWake(overrides = {}) {
  return {
    version: 1,
    kind: "wake",
    resource_hash: H64_A,
    principal_hash: H64_B,
    session_id: H32,
    op_id: "",
    wake_id: "",
    nonce: H32,
    issued_at: 1700000000,
    expires_at: 1700000120,
    expected_epoch: 2,
    lease_ttl_s: 0,
    deadline_s: 0,
    checkpoint_seq: 0,
    checkpoint_digest: "",
    read_proof_digest: "",
    provider_class: "",
    provider_receipt_digest: "",
    reconnect_attempt: 0,
    worker_present: false,
    launcher_present: true,
    wake_http_status: 0,
    wake_delivered: false,
    wake_retry_after_s: -1,
    revision_digest: "",
    request_digest: "",
    receipt_digest: "",
    outcome: "",
    kid: "k1",
    sig_b64url: "",
    ...overrides,
  };
}

async function loadKernel() {
  const bytes = CACHED_WASM_BYTES;
  const mod = new WebAssembly.Module(bytes);
  assert.equal(WebAssembly.Module.imports(mod).length, 0, "kernel WASM must have zero host imports");
  const instance = await WebAssembly.instantiate(mod, {});
  const e = instance.exports;
  if (typeof e.__wasm_call_ctors === "function") {
    e.__wasm_call_ctors();
  }
  const encoder = new TextEncoder();

  function validateRawBytes(u8) {
    if (u8.length === 0) {
      return e.bm_validate_opaque(0, 0);
    }
    const ptr = e.blood_alloc(u8.length, 16) >>> 0;
    assert.notEqual(ptr, 0, "blood_alloc failed");
    try {
      new Uint8Array(e.memory.buffer, ptr, u8.length).set(u8);
      return e.bm_validate_opaque(ptr, u8.length);
    } finally {
      e.blood_free(ptr, u8.length);
    }
  }

  function validateStr(s) {
    return validateRawBytes(encoder.encode(s));
  }

  return { e, mod, validateRawBytes, validateStr };
}

test("kernel has zero imports, exports expected symbols, and bm_root anchor matches", async () => {
  const { e, mod } = await loadKernel();
  assert.equal(WebAssembly.Module.imports(mod).length, 0);
  const exportNames = new Set(WebAssembly.Module.exports(mod).map((x) => x.name));
  for (const name of [
    "memory",
    "blood_alloc",
    "blood_free",
    "bm_root",
    "bm_validate_opaque",
    "bm_wake_reserve",
    "bm_wake_feedback_wait",
    "bm_wake_ready_reset_next_at",
  ]) {
    assert.ok(exportNames.has(name), `missing export ${name}`);
  }
  assert.equal(e.bm_root() >>> 0, 0x424d4b31);
});

test("bm_validate_opaque accepts valid wake and long-TTL envelopes", async () => {
  const { validateStr } = await loadKernel();
  assert.equal(validateStr(JSON.stringify(makeFullWake())), 0);
  assert.equal(validateStr(JSON.stringify(makeFullWake({ kind: "wake_feedback", wake_id: H32 }))), 0);
  assert.equal(validateStr(JSON.stringify(makeFullWake({ kind: "reconnect" }))), 0);
  assert.equal(validateStr(JSON.stringify(makeFullWake({ kind: "provider_restart_ack" }))), 0);
  assert.equal(
    validateStr(JSON.stringify(makeFullWake({ kind: "claim", expires_at: 1700000300 }))),
    0,
  );
  assert.equal(
    validateStr(JSON.stringify(makeFullWake({ kind: "verify_readiness", expires_at: 1700000300 }))),
    0,
  );
});

test("bm_validate_opaque rejects bounds (1), control/bidi/BOM (2), forbidden markers (3), heartbeat (4), schema/TTL (5)", async () => {
  const { validateRawBytes, validateStr } = await loadKernel();

  // 1: empty and > 4096
  assert.equal(validateRawBytes(new Uint8Array(0)), 1);
  assert.equal(validateRawBytes(new Uint8Array(4097).fill(0x20)), 1);

  // 2: control chars and bidi/BOM UTF-8
  const validJson = JSON.stringify(makeFullWake());
  assert.equal(validateStr(validJson + "\n"), 2);
  assert.equal(validateStr("\t" + validJson), 2);
  assert.equal(validateStr(validJson + "\x7f"), 2);
  assert.equal(validateStr(validJson + "\u200e"), 2);
  assert.equal(validateStr(validJson + "\u200f"), 2);
  assert.equal(validateStr("\ufeff" + validJson), 2);
  assert.equal(validateStr(validJson + "\u202a"), 2);
  assert.equal(validateStr(validJson + "\u202e"), 2);
  assert.equal(validateStr(validJson + "\u2066"), 2);
  assert.equal(validateStr(validJson + "\u2069"), 2);

  // 3: forbidden markers (URL, path, PEM, bearer, sealed, secrets)
  for (const marker of [
    "Bearer tok",
    "-----BEGIN RSA PRIVATE KEY-----",
    "api_key=1",
    "API-KEY=1",
    "password123",
    "secret_value",
    "client_secret",
    "refresh_token",
    "access_token",
    "anchor_sha256",
    "blob_grant",
    "http://evil.invalid",
    "HTTPS://evil.invalid",
    "file:///etc/passwd",
    "../escape",
    "/home/user/x",
    "/etc/passwd",
    "/workspace/app",
    "baseline/placeholder.md",
    "research/notes.md",
    "SeAlEd_blob",
  ]) {
    assert.equal(validateStr(JSON.stringify(makeFullWake({ kid: marker }))), 3, `marker ${marker}`);
  }

  // 4: heartbeat denied
  assert.equal(validateStr('{"kind":"heartbeat"}'), 4);
  assert.equal(validateStr('{ "kind" : "heartbeat" }'), 4);
  assert.equal(validateStr(JSON.stringify(makeFullWake({ kind: "heartbeat" }))), 4);

  // 5: TTL > 120 for wake/reconnect/etc., malformed JSON, bad UTF-8, missing fields, unknown keys
  assert.equal(validateStr(JSON.stringify(makeFullWake({ kind: "wake", expires_at: 1700000121 }))), 5);
  assert.equal(
    validateStr(JSON.stringify(makeFullWake({ kind: "wake_feedback", expires_at: 1700000121 }))),
    5,
  );
  assert.equal(
    validateStr(JSON.stringify(makeFullWake({ kind: "reconnect", expires_at: 1700000121 }))),
    5,
  );
  assert.equal(
    validateStr(JSON.stringify(makeFullWake({ kind: "provider_restart_ack", expires_at: 1700000121 }))),
    5,
  );
  assert.equal(validateStr(JSON.stringify(makeFullWake({ kind: "claim", expires_at: 1700000301 }))), 5);
  assert.equal(validateStr(JSON.stringify(makeFullWake({ expires_at: 1700000000 }))), 5);
  assert.equal(validateStr("{bad json"), 5);
  assert.equal(validateRawBytes(new Uint8Array([0x7b, 0xff, 0x7d])), 5);
  assert.equal(validateStr(JSON.stringify({ ...makeFullWake(), extra: 1 })), 5);
  assert.equal(validateStr(JSON.stringify(makeFullWake({ wake_retry_after_s: 0.5 }))), 5);
  const missingPresence = makeFullWake();
  delete missingPresence.worker_present;
  assert.equal(validateStr(JSON.stringify(missingPresence)), 5);
});

test("bm_wake_reserve enforces 5 attempts / 120s window, 15s cooldown, and stopped", async () => {
  const { e } = await loadKernel();

  assert.equal(e.bm_wake_reserve(1000n, 0, 0n, 0n, 1), -1n);

  let now = 1000n;
  let attempts = 0;
  let deadline = 0n;
  let nextAt = 0n;

  for (let i = 1; i <= 5; i++) {
    if (i > 1) {
      // Mid-cooldown must return remaining seconds > 0
      assert.equal(e.bm_wake_reserve(now - 5n, attempts, deadline, nextAt, 0), 5n);
    }
    assert.equal(e.bm_wake_reserve(now, attempts, deadline, nextAt, 0), 0n);
    attempts += 1;
    if (deadline === 0n) deadline = now + 120n;
    nextAt = now + 15n;
    now += 15n;
  }

  // 6th attempt in same window is exhausted (-2)
  assert.equal(e.bm_wake_reserve(now, attempts, deadline, nextAt, 0), -2n);
  // Window expiry at +120s is also exhausted (-2)
  assert.equal(e.bm_wake_reserve(1120n, 1, 1120n, 1015n, 0), -2n);
});

test("bm_wake_feedback_wait handles delivered=true, 429 retry_after+jitter, and null hint stop", async () => {
  const { e } = await loadKernel();

  // Delivered returns 0 without resetting attempts
  assert.equal(e.bm_wake_feedback_wait(1000n, 200, 1, -1, 3, 1015n, 42n), 0n);

  // 429 retry_after=20, attempts=1 (2^1=2, cap=2, seed=5 -> jitter=5%3=2 -> 15+2=17 < 20) => 1020
  assert.equal(e.bm_wake_feedback_wait(1000n, 429, 0, 20, 1, 1015n, 5n), 1020n);

  // 429 retry_after=5, attempts=5 (min(30, 2^5)=30, seed=29 -> 29%31=29 -> 15+29=44 > 5) => 1044
  assert.equal(e.bm_wake_feedback_wait(1000n, 429, 0, 5, 5, 1015n, 29n), 1044n);

  // 200 delivered=0 with retry_after=10, attempts=3 (2^3=8, seed=7 -> 7%9=7 -> 15+7=22) => 1022
  assert.equal(e.bm_wake_feedback_wait(1000n, 200, 0, 10, 3, 1015n, 7n), 1022n);

  // Null/invalid hint or non-retryable status returns -1 (stop immediately)
  assert.equal(e.bm_wake_feedback_wait(1000n, 429, 0, -1, 1, 1015n, 0n), -1n);
  assert.equal(e.bm_wake_feedback_wait(1000n, 200, 0, -1, 1, 1015n, 0n), -1n);
  assert.equal(e.bm_wake_feedback_wait(1000n, 429, 0, 121, 1, 1015n, 0n), -1n);
  assert.equal(e.bm_wake_feedback_wait(1000n, 503, 0, 10, 1, 1015n, 0n), -1n);
});

test("bm_wake_ready_reset_next_at preserves host cooldown across generations", async () => {
  const { e } = await loadKernel();

  assert.equal(e.bm_wake_ready_reset_next_at(1000n, 0n, 0n), 0n);
  const preserved = e.bm_wake_ready_reset_next_at(1005n, 1000n, 0n);
  assert.equal(preserved, 1015n);

  // Even after attempts/window/stopped reset to 0 on verified readiness, host cooldown still blocks until 1015
  assert.equal(e.bm_wake_reserve(1005n, 0, 0n, preserved, 0), 10n);
  assert.equal(e.bm_wake_reserve(1015n, 0, 0n, preserved, 0), 0n);

  // Larger existing next_at (e.g., from 429 backoff) is preserved
  assert.equal(e.bm_wake_ready_reset_next_at(1005n, 1000n, 1040n), 1040n);
});
