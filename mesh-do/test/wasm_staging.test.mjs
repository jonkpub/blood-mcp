// Exercise BloodMeshWakeStagingDO against the real compiled Blood 0.0.28 WASM kernel.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KERNEL_DIR = path.resolve(__dirname, "../blood-kernel");
const WASM_PATH = path.resolve(KERNEL_DIR, "out/mesh_kernel.wasm");

function readOrBuildKernelBytes() {
  if (fs.existsSync(WASM_PATH)) {
    return fs.readFileSync(WASM_PATH);
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "blood-kernel-stg-"));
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

const wasmBytes = readOrBuildKernelBytes();
const wasmMod = new WebAssembly.Module(wasmBytes);

const hooks = registerHooks({
  resolve(name, ctx, next) {
    if (name === "cloudflare:workers") {
      const stub = "export class DurableObject { constructor(ctx,env){ this.ctx=ctx; this.env=env; } }";
      return { shortCircuit: true, url: "data:text/javascript," + encodeURIComponent(stub) };
    }
    if (name === "./mesh_kernel.wasm") {
      const stub = "export default globalThis.__BLOOD_TEST_WASM_MOD__;";
      return { shortCircuit: true, url: "data:text/javascript," + encodeURIComponent(stub) };
    }
    return next(name, ctx);
  },
});
globalThis.__BLOOD_TEST_WASM_MOD__ = wasmMod;
const { BloodMeshWakeStagingDO, canonicalRequest, default: worker } = await import("../src/staging.ts");
hooks.deregister();

const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const id = (n) => crypto.randomBytes(n).toString("hex");

function fixture(t) {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const principal = {
    principal_hash: id(32),
    kid: "stg1",
    revoked: false,
    scopes: ["mesh.coordinate", "mesh.lifecycle"],
    spki_b64: keys.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  };
  const resource = id(32);
  const env = {
    RESOURCE_HASH: resource,
    SESSION_ID: id(16),
    EPOCH: "2",
    PRINCIPALS_JSON: JSON.stringify([principal]),
    MESH_WAKE: {
      idFromName: (name) => ({ name }),
      get: (objId) => ({
        fetch: (req) => new BloodMeshWakeStagingDO({ id: objId, storage }, env).fetch(req),
      }),
    },
  };
  const storage = {
    sql: {
      exec(q, ...args) {
        const rows = db.prepare(q).all(...args);
        return { toArray: () => rows };
      },
    },
    transactionSync(fn) {
      db.exec("BEGIN IMMEDIATE");
      try {
        const result = fn();
        db.exec("COMMIT");
        return result;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
  };
  let now = 1700000000;
  t.mock.method(Date, "now", () => now * 1000);
  const sign = (changes = {}) => {
    const e = {
      version: 1,
      kind: "wake",
      resource_hash: env.RESOURCE_HASH,
      principal_hash: principal.principal_hash,
      session_id: env.SESSION_ID,
      op_id: "",
      wake_id: "",
      nonce: id(16),
      issued_at: now,
      expires_at: now + 120,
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
      kid: "stg1",
      ...changes,
    };
    e.sig_b64url = crypto
      .sign("sha256", Buffer.from(canonicalRequest(e)), keys.privateKey)
      .toString("base64url");
    return e;
  };
  async function dispatch(body, opts = {}) {
    const pathUrl = opts.path ?? `/mesh/${env.RESOURCE_HASH}/dispatch`;
    const req = new Request(`https://staging.example${pathUrl}`, {
      method: opts.method ?? "POST",
      headers: opts.headers ?? { "content-type": "application/json" },
      body: opts.method === "GET" ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    });
    const r = await worker.fetch(req, env);
    const text = await r.text();
    const json = text ? JSON.parse(text) : null;
    if (json && typeof json === "object") assert.notEqual(json.ready, true);
    return [r.status, json];
  }
  return { env, principal, sign, dispatch, advance: (n) => { now += n; } };
}

test("staging Worker routes /healthz, blocks / with 404, and enforces Blood WASM firewall", async (t) => {
  const { sign, dispatch } = fixture(t);
  const [hStatus, hBody] = await dispatch(undefined, { path: "/healthz", method: "GET" });
  assert.equal(hStatus, 200);
  assert.equal(hBody.kernel, "blood-0.0.28");
  assert.equal(hBody.kernel_root, "0x424d4b31");
  assert.equal(hBody.ready, false);

  assert.equal((await dispatch(undefined, { path: "/", method: "GET" }))[0], 404);
  assert.equal((await dispatch(undefined, { method: "GET" }))[0], 405);
  assert.equal((await dispatch(sign(), { headers: { "content-type": "text/plain" } }))[0], 415);

  // Forbidden marker (kernel_code=3)
  const [uStatus, uBody] = await dispatch(sign({ kid: "https://evil.invalid" }));
  assert.equal(uStatus, 400);
  assert.equal(uBody.kernel_code, 3);

  // Heartbeat denied (kernel_code=4)
  const [hbStatus, hbBody] = await dispatch(sign({ kind: "heartbeat" }));
  assert.equal(hbStatus, 400);
  assert.equal(hbBody.kernel_code, 4);

  // Control character denied (kernel_code=2)
  const [cStatus, cBody] = await dispatch(JSON.stringify(sign()) + "\n");
  assert.equal(cStatus, 400);
  assert.equal(cBody.kernel_code, 2);

  // Non-wake kind passes opaque firewall (0) but rejected by wake-only DO contract (400)
  assert.equal((await dispatch(sign({ kind: "claim" })))[0], 400);

  // Tampered nonce fails RS256 (401)
  assert.equal((await dispatch({ ...sign(), nonce: id(16) }))[0], 401);
});

test("staging DO enforces Blood WASM wake budget, replay 409, cooldown 429, delivered non-reset, and null stop", async (t) => {
  const { sign, dispatch, advance } = fixture(t);
  const w1 = sign();
  const [s1, b1] = await dispatch(w1);
  assert.equal(s1, 200);
  assert.equal(b1.attempts, 1);
  assert.equal(b1.ready, false);
  assert.equal(b1.kernel, "blood-0.0.28");

  // Exact replay
  assert.equal((await dispatch(w1))[0], 409);

  // Second wake inside 15s cooldown
  const [coolStatus, coolBody] = await dispatch(sign());
  assert.equal(coolStatus, 429);
  assert.equal(coolBody.retry_after, 15);

  // Delivered feedback does NOT reset attempts
  const [fbStatus, fbBody] = await dispatch(
    sign({ kind: "wake_feedback", wake_id: w1.nonce, wake_http_status: 200, wake_delivered: true }),
  );
  assert.equal(fbStatus, 200);
  assert.equal(fbBody.attempts, 1);

  advance(15);
  const w2 = sign();
  const [s2, b2] = await dispatch(w2);
  assert.equal(s2, 200);
  assert.equal(b2.attempts, 2);

  // 429 retry_after=20 extends cooldown
  const [r429s, r429b] = await dispatch(
    sign({ kind: "wake_feedback", wake_id: w2.nonce, wake_http_status: 429, wake_retry_after_s: 20 }),
  );
  assert.equal(r429s, 200);
  assert.equal(r429b.retry_after, 20);

  advance(20);
  const w3 = sign();
  assert.equal((await dispatch(w3))[1].attempts, 3);

  // Null retry hint (-1) stops budget permanently for this window
  const [stopS, stopB] = await dispatch(
    sign({ kind: "wake_feedback", wake_id: w3.nonce, wake_http_status: 200, wake_delivered: false, wake_retry_after_s: -1 }),
  );
  assert.equal(stopS, 200);
  assert.equal(stopB.retry_after, null);

  advance(30);
  const [blkS, blkB] = await dispatch(sign());
  assert.equal(blkS, 429);
  assert.equal(blkB.retry_after, null);
});
