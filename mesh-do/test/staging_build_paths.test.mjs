// Synthetic path admission and publication races. No real compiler or Worker
// process is needed for these negative tests; use the audited fixture WASM.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const scriptName = "build-staging-kernel.sh";
const source = path.join(root, "src", "mesh_kernel.wasm");
const output = "mesh_kernel.wasm";

function fixture(t, action = "normal") {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "mesh-build-paths-")));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const dir = path.join(tmp, "mesh-do");
  const src = path.join(dir, "src");
  const outside = path.join(tmp, "outside");
  const marker = path.join(tmp, "compiler-ran");
  fs.mkdirSync(src, { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dir, "blood-kernel"), { mode: 0o700 });
  fs.mkdirSync(outside, { mode: 0o700 });
  fs.copyFileSync(path.join(root, scriptName), path.join(dir, scriptName));
  const fake = path.join(tmp, "blood");
  fs.writeFileSync(fake, `#!/bin/sh
set -eu
printf '%s\\n' invoked >> "$TEST_MARKER"
if [ "$1" = --version ]; then printf '%s\\n' '{"ok":true,"version":"0.0.28"}'; exit 0; fi
[ "$1" = build ]
while [ "$#" -gt 0 ]; do
  if [ "$1" = -o ]; then shift; out=$1; break; fi
  shift
done
case "$TEST_ACTION" in
  replace-src) mv "$TEST_SRC" "$TEST_SRC-held"; ln -s "$TEST_OUTSIDE" "$TEST_SRC" ;;
  directory-target) mkdir "$TEST_SRC/mesh_kernel.wasm" ;;
esac
cp "$TEST_WASM" "$out"
`, { mode: 0o700 });
  const env = { ...process.env, BLOOD_BIN: fake, TEST_ACTION: action,
    TEST_SRC: src, TEST_OUTSIDE: outside, TEST_WASM: source, TEST_MARKER: marker };
  return { tmp, dir, src, outside, marker, run(script = path.join(dir, scriptName)) {
    const result = spawnSync("sh", [script], { encoding: "utf8", env, timeout: 15000 });
    assert.ifError(result.error);
    return result;
  } };
}

test("staging build refuses symlinked src before invoking compiler", t => {
  const f = fixture(t);
  fs.rmdirSync(f.src);
  fs.symlinkSync(f.outside, f.src, "dir");
  assert.notEqual(f.run().status, 0);
  assert.equal(fs.existsSync(f.marker), false);
  assert.deepEqual(fs.readdirSync(f.outside), []);
});

test("staging build refuses symlinked root and output before invoking compiler", t => {
  const f = fixture(t);
  const alias = path.join(f.tmp, "alias");
  fs.symlinkSync(f.dir, alias, "dir");
  assert.notEqual(f.run(path.join(alias, scriptName)).status, 0);
  assert.equal(fs.existsSync(f.marker), false);
  const sentinel = path.join(f.outside, "keep.txt");
  fs.writeFileSync(sentinel, "keep");
  fs.symlinkSync(sentinel, path.join(f.src, output));
  assert.notEqual(f.run().status, 0);
  assert.equal(fs.existsSync(f.marker), false);
  assert.equal(fs.readFileSync(sentinel, "utf8"), "keep");
});

test("staging build holds replaced src identity and never publishes outside", t => {
  const f = fixture(t, "replace-src");
  assert.notEqual(f.run().status, 0);
  assert.equal(fs.existsSync(f.marker), true);
  assert.deepEqual(fs.readdirSync(f.outside), []);
  assert.deepEqual(fs.readdirSync(f.src + "-held"), []);
});

test("staging build refuses target directory created during build", t => {
  const f = fixture(t, "directory-target");
  assert.notEqual(f.run().status, 0);
  assert.equal(fs.existsSync(f.marker), true);
  assert.deepEqual(fs.readdirSync(path.join(f.src, output)), []);
  assert.deepEqual(fs.readdirSync(f.src), [output]);
});

test("staging build publishes exact audited bytes as private regular file", t => {
  const f = fixture(t);
  const result = f.run();
  assert.equal(result.status, 0, result.stderr);
  const file = path.join(f.src, output);
  assert.deepEqual(fs.readFileSync(file), fs.readFileSync(source));
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.deepEqual(fs.readdirSync(f.src), [output]);
});
