"""Run the same signed wake and feedback through native SQLite and local workerd."""
import base64
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time

from observation import envelope
from test_blobs import ROOT, write
from test_observation import Fixture, nonce


def parity(root):
    Path("journal").mkdir()
    write("journal/session.json", dict(session=nonce(), checkpoint=7, signer=nonce()+nonce()))
    f = Fixture(root)
    f.setup(nonce()+nonce(), nonce()+nonce(), dict(revision="1"*40, sha256="2"*64))
    now = int(time.time())
    f.submit(envelope(f.pin, "claim", 0, nonce(), now, lease_ttl_s=90,
                      op_id=nonce(), wake_id=nonce()))
    f.submit(envelope(f.pin, "hibernate", 1, nonce(), now))
    wake = envelope(f.pin, "wake", 1, nonce(), now, worker_present=False)
    feedback = envelope(f.pin, "wake_feedback", 1, nonce(), now, wake_id=wake["nonce"],
                        wake_http_status=429, wake_retry_after_s=27)
    requests = []
    for msg, denied in [(wake, False), (wake, True), (feedback, False),
                        (dict(feedback, nonce=nonce()), True), (dict(wake, nonce=nonce()), True)]:
        result = f.submit(msg, reject=denied)
        if not denied:
            assert result["wake_attempts"] == 1 and not result["ready"]
            if msg == feedback:
                assert result["wake_next_at"] >= now + 27
        requests.append(json.loads((f.directory / "request.json").read_text()))
    key = sp.check_output(["openssl", "pkey", "-in", f.holder, "-pubout", "-outform", "DER"])
    reg = dict(principal_hash=wake["principal_hash"], kid="holder", revoked=False,
               scopes=["mesh.coordinate", "mesh.lifecycle"], spki_b64=base64.b64encode(key).decode())
    bindings = dict(PRINCIPALS_JSON=json.dumps([reg]), SESSION_ID=f.pin["session"],
                    RESOURCE_HASH=wake["resource_hash"], EPOCH=1)
    data = json.dumps(dict(bindings=bindings, requests=requests)).encode()
    results = json.loads(sp.check_output(["node", ROOT / "mesh-do/test/local-workerd.cjs"],
                                         input=data, timeout=30))
    assert [row[0] for row in results] == [200, 409, 200, 409, 429], results
    assert results[0][1:] == [1, 15] and results[2][1:] == [1, 27]
    print("PASS native and local workerd signed wake, replay, feedback, duplicate and cooldown")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        try:
            parity(Path(tmp).resolve())
        finally:
            os.chdir(ROOT)
