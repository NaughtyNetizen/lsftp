"""Privilege-escalation suite (design doc §4, threats "越权" / "身份伪造").

Two low-privilege accounts (alice, bob) share one node certificate, exactly like
two users behind the same mTLS client. The suite tries every horizontal and
vertical move an attacker with the same node identity could attempt:

  * bob downloads / deletes alice's file            -> 403 (4031);
  * bob writes chunks into alice's upload session   -> 403 (4031);
  * bob completes alice's upload                    -> 403 (4031);
  * forged bearer token                             -> 401 (4011);
  * USER hitting the ADMIN audit API                -> 403 (4031).
"""

from __future__ import annotations

import base64
import os
import secrets

from lsftp_attack.frame import sha256_hex


def run(ctx):
    tag = ctx.cfg.tag
    alice = ctx.session("alice").ensure().client
    bob = ctx.session("bob").ensure().client

    payload = os.urandom(4096)
    done, file_id = alice.upload_bytes(f"alice-{tag}.bin", payload)
    if not ctx.check("victim file uploaded by alice", file_id is not None, done.describe()):
        return

    ctx.check("bob's catalog does not leak alice's file",
              all(f.get("fileId") != file_id for f in bob.files()),
              f"bob catalog size={len(bob.files())}")

    download = bob.request_file(file_id)
    ctx.check("bob cannot download alice's file (4031)",
              download.status == 403 and download.error_code == 4031, download.describe())

    delete = bob.delete(file_id)
    ctx.check("bob cannot delete alice's file (4031)",
              delete.status == 403 and delete.error_code == 4031, delete.describe())

    # In-flight upload hijack -------------------------------------------
    pending_data = b"B" * 16
    init = alice.upload_init(f"alice-pending-{tag}.bin", len(pending_data),
                             sha256_hex(pending_data))
    upload_id = (init.json() or {}).get("uploadId") if init.ok else None
    if ctx.check("alice opened an in-flight upload", upload_id is not None, init.describe()):
        hijack = bob.upload_chunk(upload_id, 0, pending_data)
        ctx.check("bob cannot append to alice's upload (4031)",
                  hijack.status == 403 and hijack.error_code == 4031, hijack.describe())
        complete = bob.upload_complete(upload_id)
        ctx.check("bob cannot complete alice's upload (4031)",
                  complete.status == 403 and complete.error_code == 4031, complete.describe())
        # release the server-side permit and clean up
        alice.upload_chunk(upload_id, 0, pending_data)
        alice.upload_complete(upload_id)

    # Forged / stolen credentials ---------------------------------------
    forged = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    forged_client = ctx.client("forged", token=forged)
    response = forged_client.heartbeat()
    ctx.check("randomly forged token is rejected (4011)",
              response.status == 401 and response.error_code == 4011, response.describe())

    # Vertical escalation: USER vs ADMIN API ------------------------------
    status, body = _admin_audit(bob, bob.token)
    ctx.check("bob (USER) cannot read the admin audit API (4031)", status == 403,
              f"HTTP {status} {body[:80]!r}")
    status, body = _admin_audit(alice, alice.token)
    ctx.check("alice (USER) cannot read the admin audit API (4031)", status == 403,
              f"HTTP {status} {body[:80]!r}")

    # Control: the owner still has full access ---------------------------
    own = alice.request_file(file_id)
    ctx.check("alice can still download her own file",
              own.ok and own.body == payload, f"{len(own.body)} bytes, {own.describe()}")
    ctx.check("alice can still delete her own file", alice.delete(file_id).ok,
              "DELETE 200")

    for entry in alice.files():
        if entry.get("filename", "").startswith(f"alice-pending-{tag}"):
            alice.delete(entry["fileId"])


def _admin_audit(client, token):
    conn = client.connect()
    conn.request("GET", "/admin/api/audit", headers={"LSFTP-Token": token or ""})
    response = conn.getresponse()
    body = response.read()
    return response.status, body
