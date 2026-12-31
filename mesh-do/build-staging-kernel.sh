#!/bin/sh
# Build only the synthetic, freestanding staging kernel; no deploy or upload.
set -eu
umask 077
exec python3 - "$0" <<'PY'
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile

DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
UID = os.geteuid()
OUTPUT = "mesh_kernel.wasm"


def identity(info):
    return (info.st_dev, info.st_ino)


def admit_dir(fd, *, owned=False):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in ((UID,) if owned else (0, UID))
            or (info.st_mode & 0o022 and (owned or not info.st_mode & stat.S_ISVTX))):
        raise RuntimeError("untrusted staging directory")
    return fd


def open_absolute_dir(path):
    fd = os.open("/", DIR)
    try:
        admit_dir(fd)
        for part in path.split("/")[1:]:
            if part in ("", ".", ".."):
                raise RuntimeError("invalid staging root")
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            admit_dir(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_child(parent, name):
    child = os.open(name, DIR, dir_fd=parent)
    try:
        return admit_dir(child, owned=True)
    except BaseException:
        os.close(child)
        raise


def check_output(src):
    try:
        info = os.stat(OUTPUT, dir_fd=src, follow_symlinks=False)
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != UID
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise RuntimeError("unsafe staging output")


def check_current(path, root, src, kernel):
    current = open_absolute_dir(path)
    try:
        if identity(os.fstat(current)) != identity(os.fstat(root)):
            raise RuntimeError("staging root changed during build")
        for name, expected in (("src", src), ("blood-kernel", kernel)):
            child = open_child(current, name)
            try:
                if identity(os.fstat(child)) != identity(os.fstat(expected)):
                    raise RuntimeError("staging directory changed during build")
            finally:
                os.close(child)
    finally:
        os.close(current)


def build(root_path, root, src, kernel):
    check_output(src)
    blood = os.environ.get("BLOOD_BIN") or "blood"
    v = json.loads(subprocess.check_output([blood, "--version", "--json"], text=True))
    if v.get("ok") is not True or v.get("version") != "0.0.28":
        raise RuntimeError("staging kernel requires Blood 0.0.28")
    with tempfile.TemporaryDirectory(prefix="blood-mesh-kernel-") as work:
        work = os.path.realpath(work)
        artifact = os.path.join(work, OUTPUT)
        env = dict(os.environ, BLOOD_DB=os.path.join(work, "db"))
        check_current(root_path, root, src, kernel)
        # Use the admitted kernel directory itself as cwd, not a path that
        # could be redirected between admission and compiler spawn.
        previous = os.open(".", DIR)
        try:
            os.fchdir(kernel)
            subprocess.run([blood, "build", "--target", "wasm32-unknown-unknown",
                            "--emit", "cdylib", "--opt", "z", "-o", artifact],
                           env=env, check=True)
        finally:
            os.fchdir(previous)
            os.close(previous)
        with os.fdopen(os.open(artifact, FILE), "rb") as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != UID
                    or info.st_nlink != 1 or info.st_size > 16 * 1024 * 1024):
                raise RuntimeError("unsafe generated WASM")
            data = f.read(16 * 1024 * 1024 + 1)
            if len(data) != info.st_size:
                raise RuntimeError("generated WASM changed")

        # Audit exactly the bytes that will be published to the static import.
        subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
const fs = require('node:fs');
const mod = new WebAssembly.Module(fs.readFileSync(0));
assert.equal(WebAssembly.Module.imports(mod).length, 0, 'kernel must have zero host imports');
const e = new WebAssembly.Instance(mod, {}).exports;
if (typeof e.__wasm_call_ctors === 'function') e.__wasm_call_ctors();
assert.equal(e.bm_root() >>> 0, 0x424d4b31, 'kernel root mismatch');
assert.ok(e.memory instanceof WebAssembly.Memory);
for (const name of ['blood_alloc', 'blood_free', 'bm_validate_opaque', 'bm_wake_reserve',
                    'bm_wake_feedback_wait', 'bm_wake_ready_reset_next_at']) {
  assert.equal(typeof e[name], 'function', `missing kernel export ${name}`);
}
"""], input=data, check=True)

        check_current(root_path, root, src, kernel)
        check_output(src)
        stage = ".kernel-build." + secrets.token_hex(16)
        stage_identity = None
        try:
            fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=src)
            with os.fdopen(fd, "wb") as f:
                stage_identity = identity(os.fstat(f.fileno()))
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
                expected = identity(os.fstat(f.fileno()))
            check_current(root_path, root, src, kernel)
            check_output(src)
            # Both names are in the held directory; unlike mv, a destination
            # directory is never interpreted as an output location.
            os.replace(stage, OUTPUT, src_dir_fd=src, dst_dir_fd=src)
            actual = os.stat(OUTPUT, dir_fd=src, follow_symlinks=False)
            if (identity(actual) != expected or not stat.S_ISREG(actual.st_mode)
                    or stat.S_IMODE(actual.st_mode) != 0o600):
                raise RuntimeError("published staging output changed")
            check_current(root_path, root, src, kernel)
        finally:
            if stage_identity is not None:
                try:
                    current = os.stat(stage, dir_fd=src, follow_symlinks=False)
                    if identity(current) == stage_identity:
                        os.unlink(stage, dir_fd=src)
                except FileNotFoundError:
                    pass


script = sys.argv[1]
if ".." in script.split("/") or os.path.basename(script) != "build-staging-kernel.sh":
    raise SystemExit("invalid staging script path")
root_path = os.path.abspath(os.path.dirname(script))
root = open_absolute_dir(root_path)
src = kernel = None
try:
    admit_dir(root, owned=True)
    script_info = os.stat("build-staging-kernel.sh", dir_fd=root, follow_symlinks=False)
    if (not stat.S_ISREG(script_info.st_mode) or script_info.st_uid != UID
            or script_info.st_mode & 0o022):
        raise RuntimeError("unsafe staging script")
    src = open_child(root, "src")
    kernel = open_child(root, "blood-kernel")
    build(root_path, root, src, kernel)
finally:
    for fd in (kernel, src, root):
        if fd is not None:
            os.close(fd)
print("Verified staging WASM written to mesh-do/src/mesh_kernel.wasm")
PY
