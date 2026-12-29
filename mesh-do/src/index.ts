// Local prototype only. This object tracks wake delivery, never project readiness.
// It exposes no public HTTP dispatch route. One trusted binding per opaque resource.
import { DurableObject } from "cloudflare:workers";

export type MeshKind = "wake" | "wake_feedback";

export interface MeshEnvelope {
  version: number;
  kind: MeshKind;
  resource_hash: string;
  principal_hash: string;
  session_id: string;
  op_id: string;
  wake_id: string;
  nonce: string;
  issued_at: number;
  expires_at: number;
  expected_epoch: number;
  lease_ttl_s: number;
  deadline_s: number;
  checkpoint_seq: number;
  checkpoint_digest: string;
  read_proof_digest: string;
  provider_class: "" | "local_supervisor" | "cloud_vm" | "container_runtime" | "durable_object";
  provider_receipt_digest: string;
  reconnect_attempt: number;
  worker_present: boolean;
  launcher_present: boolean;
  wake_http_status: number;
  wake_delivered: boolean;
  wake_retry_after_s: number;
  revision_digest: string;
  request_digest: string;
  receipt_digest: string;
  outcome: "" | "ok" | "error" | "cancelled";
  kid: string;
  sig_b64url: string;
}

export interface PrincipalEntry {
  principal_hash: string;
  kid: string;
  spki_b64: string;
  scopes: string[];
  revoked?: boolean;
}

export interface Env {
  MESH_WAKE: DurableObjectNamespace<BloodMeshWakeDO>;
  RESOURCE_HASH: string;
  PRINCIPALS_JSON: string;
  SESSION_ID: string;
  EPOCH: number;
}

const WAKE_COOLDOWN_S = 15;
const WAKE_MAX_ATTEMPTS = 5;
const WAKE_WINDOW_S = 120;
const WAKE_RETRY_HINT_MAX_S = 120;
const ALLOWED_KEYS = new Set([
  "version", "kind", "resource_hash", "principal_hash", "session_id", "op_id",
  "wake_id", "nonce", "issued_at", "expires_at", "expected_epoch", "lease_ttl_s",
  "deadline_s", "checkpoint_seq", "checkpoint_digest", "read_proof_digest",
  "provider_class", "provider_receipt_digest", "reconnect_attempt",
  "worker_present", "launcher_present", "wake_http_status", "wake_delivered",
  "wake_retry_after_s", "revision_digest", "request_digest",
  "receipt_digest", "outcome", "kid", "sig_b64url",
]);

function validate(raw: string): MeshEnvelope | undefined {
  if (typeof raw !== "string" || raw.length > 4096) return;
  let e: MeshEnvelope;
  try { e = JSON.parse(raw); } catch { return; }
  if (!e || typeof e !== "object" || Array.isArray(e)) return;
  const keys = Object.keys(e);
  if (keys.length !== ALLOWED_KEYS.size || keys.some(k => !ALLOWED_KEYS.has(k))) return;
  const hex = (v: unknown, n: number) =>
    typeof v === "string" && v.length === n && /^[a-f0-9]+$/.test(v);
  if (e.version !== 1 || !["wake", "wake_feedback"].includes(e.kind) ||
      !hex(e.resource_hash, 64) || !hex(e.principal_hash, 64) ||
      !hex(e.session_id, 32) || !hex(e.nonce, 32) ||
      typeof e.kid !== "string" || !/^[a-zA-Z0-9_-]{1,32}$/.test(e.kid) ||
      typeof e.sig_b64url !== "string" || !/^[a-zA-Z0-9_-]{342,1024}$/.test(e.sig_b64url)) return;
  if ([e.op_id, e.checkpoint_digest, e.read_proof_digest, e.provider_class,
       e.provider_receipt_digest, e.revision_digest, e.request_digest, e.receipt_digest,
       e.outcome].some(v => v !== "")) return;
  if ([e.lease_ttl_s, e.deadline_s, e.checkpoint_seq, e.reconnect_attempt].some(v => v !== 0)) return;
  if (![e.issued_at, e.expires_at, e.expected_epoch, e.wake_http_status, e.wake_retry_after_s]
        .every(Number.isSafeInteger) || e.expected_epoch < 0 || e.issued_at < 0 ||
      e.expires_at <= e.issued_at || e.expires_at - e.issued_at > 120 ||
      e.wake_http_status < 0 || e.wake_http_status > 599 ||
      e.wake_retry_after_s < -1 || e.wake_retry_after_s > 3600 ||
      typeof e.worker_present !== "boolean" || typeof e.launcher_present !== "boolean" ||
      typeof e.wake_delivered !== "boolean") return;
  if (e.kind === "wake" ? e.wake_id !== "" : !hex(e.wake_id, 32)) return;
  return e;
}

export function canonicalRequest(env: MeshEnvelope): string {
  return "blood-mesh-req-v1:" + JSON.stringify({
    version: env.version,
    kind: env.kind,
    resource_hash: env.resource_hash,
    principal_hash: env.principal_hash,
    session_id: env.session_id,
    op_id: env.op_id,
    wake_id: env.wake_id,
    nonce: env.nonce,
    issued_at: env.issued_at,
    expires_at: env.expires_at,
    expected_epoch: env.expected_epoch,
    lease_ttl_s: env.lease_ttl_s,
    deadline_s: env.deadline_s,
    checkpoint_seq: env.checkpoint_seq,
    checkpoint_digest: env.checkpoint_digest,
    read_proof_digest: env.read_proof_digest,
    provider_class: env.provider_class,
    provider_receipt_digest: env.provider_receipt_digest,
    reconnect_attempt: env.reconnect_attempt,
    worker_present: env.worker_present,
    launcher_present: env.launcher_present,
    wake_http_status: env.wake_http_status,
    wake_delivered: env.wake_delivered,
    wake_retry_after_s: env.wake_retry_after_s,
    revision_digest: env.revision_digest,
    request_digest: env.request_digest,
    receipt_digest: env.receipt_digest,
    outcome: env.outcome,
    kid: env.kid,
  });
}

function fromB64Url(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

type Budget = {
  attempts: number; deadline: number; next: number; stopped: boolean;
  nonce: string; principal: string; epoch: number; session: string;
};

function reply(status: number, fields: Record<string, unknown> = {}) {
  return { status, body: { ok: status === 200, ready: false, ...fields } };
}

export class BloodMeshWakeDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS budget (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS nonces (principal TEXT, nonce TEXT, expiry INTEGER, PRIMARY KEY(principal,nonce))");
  }

  async submit(raw: string): Promise<Response> {
    const e = validate(raw);
    if (!e) return Response.json({ ok: false }, { status: 400 });
    try {
      if (this.ctx.id.name !== this.env.RESOURCE_HASH || e.resource_hash !== this.env.RESOURCE_HASH ||
          e.expected_epoch !== this.env.EPOCH || e.session_id !== this.env.SESSION_ID) {
        return Response.json({ ok: false }, { status: 403 });
      }
      const principals: PrincipalEntry[] = JSON.parse(this.env.PRINCIPALS_JSON);
      const regs = principals.filter(p => p.principal_hash === e.principal_hash);
      const reg = regs[0];
      const scope = e.kind === "wake" ? "mesh.coordinate" : "mesh.lifecycle";
      if (regs.length !== 1 || reg.revoked !== false || reg.kid !== e.kid ||
          !Array.isArray(reg.scopes) || !reg.scopes.includes(scope)) {
        return Response.json({ ok: false }, { status: 403 });
      }
      const key = await crypto.subtle.importKey("spki", Uint8Array.from(atob(reg.spki_b64),
        c => c.charCodeAt(0)), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      if ((key.algorithm as RsaHashedKeyAlgorithm).modulusLength < 2048 ||
          !await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, fromB64Url(e.sig_b64url),
            new TextEncoder().encode(canonicalRequest(e)))) {
        return Response.json({ ok: false }, { status: 401 });
      }
      const result = this.ctx.storage.transactionSync(() => {
        const now = Math.floor(Date.now() / 1000);
        if (e.issued_at > now + 30 || e.expires_at <= now) return reply(401);
        const sql = this.ctx.storage.sql;
        sql.exec("DELETE FROM nonces WHERE expiry <= ?", now);
        if (sql.exec("SELECT nonce FROM nonces WHERE principal=? AND nonce=?",
                     e.principal_hash, e.nonce).toArray().length) return reply(409);
        if (sql.exec<{n: number}>("SELECT COUNT(*) AS n FROM nonces").toArray()[0].n >= 512)
          return reply(429, { retry_after: null });
        sql.exec("INSERT INTO nonces VALUES (?,?,?)", e.principal_hash, e.nonce, e.expires_at);
        const row = sql.exec<{data: string}>("SELECT data FROM budget WHERE id=1").toArray()[0];
        const b: Budget = row ? JSON.parse(row.data) : {
          attempts: 0, deadline: now + WAKE_WINDOW_S, next: 0, stopped: false,
          nonce: "", principal: "", epoch: e.expected_epoch, session: e.session_id,
        };
        if (b.stopped || now >= b.deadline) return reply(429, { retry_after: null });
        if (e.kind === "wake") {
          if (b.attempts >= WAKE_MAX_ATTEMPTS) return reply(429, { retry_after: null });
          if (now < b.next) return reply(429, { retry_after: b.next - now });
          b.attempts++;
          b.next = now + WAKE_COOLDOWN_S;
          b.nonce = e.nonce;
          b.principal = e.principal_hash;
          b.epoch = e.expected_epoch;
          b.session = e.session_id;
        } else {
          if (e.wake_id !== b.nonce || e.principal_hash !== b.principal ||
              e.expected_epoch !== b.epoch || e.session_id !== b.session) return reply(409);
          b.nonce = "";
          if (!(e.wake_http_status === 200 && e.wake_delivered)) {
            if ((e.wake_http_status !== 429 && e.wake_http_status !== 200) ||
                e.wake_retry_after_s < 1 || e.wake_retry_after_s > WAKE_RETRY_HINT_MAX_S) {
              b.stopped = true;
            } else {
              const jitter = crypto.getRandomValues(new Uint32Array(1))[0] % (1 + Math.min(30, 2 ** b.attempts));
              b.next = Math.max(b.next, now + e.wake_retry_after_s, now + WAKE_COOLDOWN_S + jitter);
            }
          }
        }
        sql.exec("INSERT OR REPLACE INTO budget VALUES (1,?)", JSON.stringify(b));
        return reply(200, { attempts: b.attempts, retry_after:
          b.stopped || b.attempts >= WAKE_MAX_ATTEMPTS || b.next >= b.deadline ? null : Math.max(0, b.next - now) });
      });
      return Response.json(result.body, { status: result.status });
    } catch {
      return Response.json({ ok: false }, { status: 500 });
    }
  }
}

export default {
  async fetch(): Promise<Response> { return new Response(null, { status: 404 }); },
};
