"""Synthetic only. Local RS256 countersignature after the pinned wake-stdio read."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import time

ROOT = Path(__file__).resolve().parents[1]
RESOURCE = "https://project.example.invalid/mcp"


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def envelope(pin, kind, epoch, nonce, issued, **changes):
    principal = digest(f"mesh-principal-v1|{RESOURCE}|user-b|client-b|ClientB|{pin['peer']}")
    fields = dict(version=1, kind=kind, resource_hash=digest("mesh-resource-v1|" + RESOURCE),
                  principal_hash=principal, session_id=pin["session"], op_id="", wake_id="",
                  nonce=nonce, issued_at=issued, expires_at=issued + 30, expected_epoch=epoch,
                  lease_ttl_s=0, deadline_s=0, checkpoint_seq=0, checkpoint_digest="",
                  read_proof_digest="", provider_class="", provider_receipt_digest="",
                  reconnect_attempt=0, worker_present=True, launcher_present=True,
                  wake_http_status=0, wake_delivered=False, wake_retry_after_s=-1,
                  revision_digest="", request_digest="", receipt_digest="", outcome="", kid="holder")
    if kind in ("claim", "reconnect", "verify_readiness"):
        fields.update(checkpoint_seq=pin["checkpoint"],
                      checkpoint_digest=digest(pin["revision_digest"] + pin["content_digest"]))
    fields.update(changes)
    return fields


def canonical(fields):
    return b"blood-mesh-req-v1:" + json.dumps(fields, separators=(",", ":")).encode()


def step(directory):
    result = sp.run([ROOT / "blood-mcp", "synthetic-mesh-step", directory],
                    env=dict(os.environ, BLOOD_MCP_HOME=str(ROOT)), capture_output=True,
                    stdin=sp.DEVNULL, timeout=5, check=True)
    return json.loads(result.stdout)


def attest(directory, journal, intent, observed, private, signed_intent):
    if not isinstance(signed_intent, (bytes, bytearray)):
        raise ValueError("untrusted observation")
    parsed_wake = json.loads(signed_intent)
    if (not isinstance(parsed_wake, dict)
            or parsed_wake.get("intent") != intent
            or not isinstance(parsed_wake.get("signature"), str)
            or len(parsed_wake["signature"]) != 128):
        raise ValueError("untrusted observation")
    pin = json.loads(private(directory / "pin.json"))
    issued = json.loads(private(directory / "request.json"))["issued_at"]
    now = int(time.time())
    if (type(issued) is not int or not issued <= now < issued + 30 <= intent["expires"]
            or pin["resource"] != RESOURCE or pin["session"] != journal["session"]
            or pin["checkpoint"] != journal["checkpoint"] or pin["server"] != journal["server"]
            or pin["owner"] != journal["signer"] or pin["peer"] != journal["peer"]
            or pin["revision_digest"] != digest(observed["revision"])
            or pin["content_digest"] != observed["sha256"]
            or private(directory / "enabled") != b"synthetic-local"):
        raise ValueError("untrusted observation")
    # Reconstruct the only permitted message. Never sign requester-selected bytes.
    fields = envelope(pin, "verify_readiness", intent["epoch"], intent["nonce"], issued,
                      op_id=intent["operation"], wake_id=intent["nonce"],
                      read_proof_digest=observed["sha256"], revision_digest=digest(observed["revision"]))
    message = f"blood-mesh-observed-v1|{pin['server']}|{pin['owner']}|".encode() + canonical(fields)
    key = directory / "observer.key"
    private(key)
    signature = sp.check_output(["openssl", "dgst", "-sha256", "-sign", key],
                                input=message, stderr=sp.DEVNULL, timeout=3)
    path = directory / "observation.sig"
    wake_path = directory / "wake.json"
    try:
        with path.open("xb") as f:
            f.write(base64.urlsafe_b64encode(signature).rstrip(b"="))
        with wake_path.open("xb") as f:
            f.write(signed_intent)
        result = step(directory)
        if not (result["ready"] and result["epoch"] == intent["epoch"]
                and result["session_id"] == journal["session"]
                and result["ack_checkpoint_seq"] == journal["checkpoint"]):
            raise ValueError("coordinator refused")
    finally:
        path.unlink(missing_ok=True)
        wake_path.unlink(missing_ok=True)
