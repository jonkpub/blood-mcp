// Local Workerd module-bundling gate. Load the actual staging module and its
// physical WASM import, not the Node registerHooks test substitution.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { stripTypeScriptTypes } = require("node:module");
const { Miniflare } = require("miniflare");
const root = path.resolve(__dirname, "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "blood-staging-bundle-"));
const resource = "1".repeat(64);

(async () => {
  let mf;
  try {
    const wasm = path.join(root, "src", "mesh_kernel.wasm");
    // Deliberately no fallback build, hook, or injected WebAssembly.Module.
    // The clean-checkout build must have populated this precise import path.
    assert.ok(fs.statSync(wasm).isFile());
    const mod = new WebAssembly.Module(fs.readFileSync(wasm));
    assert.equal(WebAssembly.Module.imports(mod).length, 0);
    const entry = path.join(tmp, "staging.mjs");
    fs.writeFileSync(entry, stripTypeScriptTypes(fs.readFileSync(path.join(root, "src/staging.ts"), "utf8")));
    fs.copyFileSync(wasm, path.join(tmp, "mesh_kernel.wasm"));
    // Miniflare's file-based module crawler resolves ./mesh_kernel.wasm as
    // a real CompiledWasm module and instantiates the actual Worker/DO.
    mf = new Miniflare({
      host: "127.0.0.1", port: 0, compatibilityDate: "2026-01-01", cf: false,
      modules: true, scriptPath: entry, modulesRoot: tmp,
      modulesRules: [{ type: "CompiledWasm", include: ["**/*.wasm"] }],
      bindings: { RESOURCE_HASH: resource, PRINCIPALS_JSON: "[]", SESSION_ID: "2".repeat(32), EPOCH: 0 },
      durableObjects: { MESH_WAKE: { className: "BloodMeshWakeStagingDO", useSQLite: true } },
    });
    const response = await mf.dispatchFetch("http://127.0.0.1/healthz");
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.kernel, "blood-0.0.28");
    assert.equal(body.kernel_root, "0x424d4b31");
    assert.equal(body.ready, false);
    assert.equal((await mf.dispatchFetch("http://127.0.0.1/")).status, 404);
    // Real DO route and WASM firewall, with only a synthetic malformed payload.
    const rejected = await mf.dispatchFetch(`http://127.0.0.1/mesh/${resource}/dispatch`, {
      method: "POST", headers: { "content-type": "application/json" }, body: "{}\n",
    });
    assert.equal(rejected.status, 400);
    const denied = await rejected.json();
    assert.equal(denied.kernel_code, 2);
    assert.equal(denied.ready, false);
    console.log("PASS staging Workerd static WASM module bundle and firewall (local only)");
  } finally {
    if (mf) await mf.dispose();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch(err => { console.error(err.message); process.exitCode = 1; });
