// Exercise the actual TypeScript class. Node supplies local stand-ins for the
// Workers base class, synchronous transactions and SQL cursor interface only.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { registerHooks } from "node:module";

const hooks = registerHooks({
  resolve(name, ctx, next) {
    if (name !== "cloudflare:workers") return next(name, ctx);
    const stub = "export class DurableObject { constructor(ctx,env){ this.ctx=ctx; this.env=env; } }";
    return { shortCircuit: true, url: "data:text/javascript," + encodeURIComponent(stub) };
  },
});
const { BloodMeshWakeDO, canonicalRequest, default: worker } = await import("../src/index.ts");
hooks.deregister();

const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const id = n => crypto.randomBytes(n).toString("hex");

function fixture(t) {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const principal = {
    principal_hash: id(32), kid: "test", revoked: false,
    scopes: ["mesh.coordinate", "mesh.lifecycle"],
    spki_b64: keys.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  };
  const env = { RESOURCE_HASH: id(32), SESSION_ID: id(16), EPOCH: 2,
    PRINCIPALS_JSON: JSON.stringify([principal]) };
  const ctx = { id: { name: env.RESOURCE_HASH }, storage: {
    sql: { exec(q, ...args) {
      const rows = db.prepare(q).all(...args);
      return { toArray: () => rows };
    } },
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
  } };
  let now = 1700000000;
  t.mock.method(Date, "now", () => now * 1000);
  const sign = (changes = {}) => {
    const e = {
      version: 1, kind: "wake", resource_hash: env.RESOURCE_HASH,
      principal_hash: principal.principal_hash, session_id: env.SESSION_ID,
      op_id: "", wake_id: "", nonce: id(16), issued_at: now, expires_at: now + 120,
      expected_epoch: 2, lease_ttl_s: 0, deadline_s: 0, checkpoint_seq: 0,
      checkpoint_digest: "", read_proof_digest: "", provider_class: "",
      provider_receipt_digest: "", reconnect_attempt: 0, worker_present: false,
      launcher_present: true, wake_http_status: 0, wake_delivered: false,
      wake_retry_after_s: -1, revision_digest: "", request_digest: "",
      receipt_digest: "", outcome: "", kid: "test", ...changes,
    };
    e.sig_b64url = crypto.sign("sha256", Buffer.from(canonicalRequest(e)), keys.privateKey).toString("base64url");
    return e;
  };
  // Recreate the object for every event, retaining only SQLite state.
  async function send(e) {
    const r = await new BloodMeshWakeDO(ctx, env).submit(JSON.stringify(e));
    const body = await r.json();
    assert.notEqual(body.ready, true);
    return [r.status, body];
  }
  return { env, principal, sign, send, db, advance: n => { now += n; } };
}

test("real handler rejects arbitrary proof, unsupported transitions, payload, stale epochs and revocation", async t => {
  const { sign, send, env, principal } = fixture(t);
  assert.equal((await worker.fetch()).status, 404);
  for (const change of [{ kind: "verify_readiness", read_proof_digest: id(32) },
    { kind: "claim" }, { kind: "heartbeat" }, { text: "synthetic" }, { revision_digest: id(32) },
    { read_proof_digest: id(32) }, { wake_retry_after_s: 0.5 }, { checkpoint_seq: 1 }]) {
    assert.equal((await send(sign(change)))[0], 400);
  }
  for (const change of [{ expected_epoch: 1 }, { session_id: id(16) }, { resource_hash: id(32) }])
    assert.equal((await send(sign(change)))[0], 403);
  assert.equal((await send({ ...sign(), nonce: id(16) }))[0], 401);
  env.PRINCIPALS_JSON = JSON.stringify([{ ...principal, revoked: true }]);
  assert.equal((await send(sign()))[0], 403);
});

test("one budget survives reconstruction, replay, stale feedback and a null stop", async t => {
  const { sign, send, advance } = fixture(t);
  const w = sign();
  assert.equal((await send(w))[0], 200);
  assert.equal((await send(w))[0], 409);
  const fb = { kind: "wake_feedback", wake_id: w.nonce, wake_http_status: 429, wake_retry_after_s: 27 };
  assert.equal((await send(sign({ ...fb, wake_id: id(16) })))[0], 409);
  assert.equal((await send(sign(fb)))[1].retry_after, 27);
  assert.equal((await send(sign(fb)))[0], 409);
  advance(15);
  assert.deepEqual(await send(sign()), [429, { ok: false, ready: false, retry_after: 12 }]);
  advance(12);
  const second = sign();
  assert.equal((await send(second))[1].attempts, 2);
  const stop = sign({ ...fb, wake_http_status: 200, wake_id: second.nonce, wake_retry_after_s: -1 });
  assert.equal((await send(stop))[1].retry_after, null);
  advance(30);
  assert.equal((await send(sign()))[0], 429);
});

test("delivery never resets five wakes or the 120 second window", async t => {
  const { sign, send, advance } = fixture(t);
  for (let n = 1; n <= 5; n++) {
    const w = sign();
    assert.equal((await send(w))[1].attempts, n);
    const delivered = sign({ kind: "wake_feedback", wake_id: w.nonce, wake_http_status: 200, wake_delivered: true });
    assert.equal((await send(delivered))[1].attempts, n);
    advance(15);
  }
  assert.equal((await send(sign()))[0], 429);
});

test("storage failure rolls back nonce and a later retry expires", async t => {
  const { sign, send, advance, db } = fixture(t);
  const w = sign();
  await send(sign({ expected_epoch: 0 }));
  db.exec("CREATE TRIGGER fault BEFORE INSERT ON budget BEGIN SELECT RAISE(ABORT, 'fault'); END");
  assert.equal((await send(w))[0], 500);
  db.exec("DROP TRIGGER fault");
  assert.equal((await send(w))[1].attempts, 1);
  advance(120);
  assert.equal((await send(sign()))[0], 429);
});
