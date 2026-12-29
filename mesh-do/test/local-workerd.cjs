// Test-only RPC wrapper. No HTTP route to the object, no external requests.
const { Miniflare } = require("miniflare");
const { stripTypeScriptTypes } = require("node:module");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const assert = require("node:assert/strict");
const { bindings, requests } = JSON.parse(readFileSync(0, "utf8"));
const source = stripTypeScriptTypes(readFileSync(join(__dirname, "../src/index.ts"), "utf8"));
const mf = new Miniflare({
  host: "127.0.0.1", port: 0, compatibilityDate: "2026-01-01",
  modules: true, bindings,
  durableObjects: { MESH_WAKE: { className: "BloodMeshWakeDO", useSQLite: true } },
  script: source,
});

(async () => {
  try {
    const ns = await mf.getDurableObjectNamespace("MESH_WAKE");
    const stub = ns.get(ns.idFromName(bindings.RESOURCE_HASH));
    const results = [];
    for (const request of requests) {
      const r = await stub.submit(JSON.stringify(request));
      const body = await r.json();
      assert.notEqual(body.ready, true);
      results.push([r.status, body.attempts, body.retry_after]);
    }
    process.stdout.write(JSON.stringify(results));
  } finally {
    await mf.dispose();
  }
})().catch(err => { console.error(err.message); process.exitCode = 1; });
