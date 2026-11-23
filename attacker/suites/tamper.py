"""Integrity suite (design doc §4, threat "传输/存储篡改").

TLS protects the wire, but the protocol also carries per-chunk and whole-file
SHA-256 plus AES-GCM tags: a tampered chunk must be rejected *and* must leave the
upload offset untouched; a complete with the wrong digest must never commit.
"""

from __future__ import annotations

import os

from lsftp_attack.frame import sha256_hex


def run(ctx):
    client = ctx.session("alice").ensure().client
    tag = ctx.cfg.tag

    # ctx.retry is only used for control frames: a 4291 means the server did no
    # work (token bucket), so re-sending the frame cannot mask a validation bug.
    def init(name, size, digest):
        return ctx.retry(client.upload_init, name, size, digest)

    def chunk(upload_id, offset, data, chunk_sha=None):
        return ctx.retry(client.upload_chunk, upload_id, offset, data, chunk_sha)

    def complete(upload_id):
        return ctx.retry(client.upload_complete, upload_id)

    # 1. tampered chunk ------------------------------------------------
    data = os.urandom(1500)
    digest = sha256_hex(data)
    response = init(f"tamper-{tag}.bin", len(data), digest)
    upload_id = (response.json() or {}).get("uploadId") if response.ok else None
    if not ctx.check("upload_init for the integrity probe", upload_id is not None,
                     response.describe()):
        return

    flipped = bytes(byte ^ 0xFF for byte in data[:100])
    tampered = chunk(upload_id, 0, flipped, chunk_sha=sha256_hex(data[:100]))
    ctx.check("tampered chunk body is rejected (4001)",
              tampered.status == 400 and tampered.error_code == 4001, tampered.describe())

    wrong_header = chunk(upload_id, 0, data[:100], chunk_sha=sha256_hex(b"x"))
    ctx.check("chunk with a mismatching SHA-256 header is rejected (4001)",
              wrong_header.status == 400 and wrong_header.error_code == 4001,
              wrong_header.describe())

    # The rejected chunks must not have advanced the offset: the clean retry works.
    retry = chunk(upload_id, 0, data[:100])
    ctx.check("rejected chunks left the offset untouched", retry.ok, retry.describe())
    offset = 100
    while offset < len(data) and retry.ok:
        piece = data[offset:offset + 65536]
        retry = chunk(upload_id, offset, piece)
        offset += len(piece)
    committed = complete(upload_id)
    file_id = (committed.json() or {}).get("fileId") if committed.ok else None
    ctx.check("clean retry commits and the catalog digest matches",
              file_id is not None and any(
                  f.get("fileId") == file_id and f.get("sha256") == digest
                  for f in client.files()),
              committed.describe())
    if file_id:
        ctx.retry(client.delete, file_id)

    # 2. whole-file digest mismatch -------------------------------------
    payload = os.urandom(700)
    declared = sha256_hex(b"this-is-not-the-payload")
    response = init(f"tamper-full-{tag}.bin", len(payload), declared)
    upload_id = (response.json() or {}).get("uploadId") if response.ok else None
    if upload_id:
        chunk(upload_id, 0, payload)
        mismatch = complete(upload_id)
        ctx.check("UPLOAD_COMPLETE rejects a wrong whole-file SHA-256 (4001)",
                  mismatch.status == 400 and mismatch.error_code == 4001,
                  mismatch.describe())
        ctx.check("rejected upload never appears in the catalog",
                  all(f.get("filename") != f"tamper-full-{tag}.bin" for f in client.files()),
                  "catalog clean")

    # 3. truncated upload ------------------------------------------------
    truncated = os.urandom(1000)
    response = init(f"tamper-short-{tag}.bin", len(truncated), sha256_hex(truncated))
    upload_id = (response.json() or {}).get("uploadId") if response.ok else None
    if upload_id:
        chunk(upload_id, 0, truncated[:500])
        early = complete(upload_id)
        ctx.check("UPLOAD_COMPLETE rejects a truncated upload (4001)",
                  early.status == 400 and early.error_code == 4001, early.describe())
        # finish it cleanly so the suite leaves no half-open task behind
        chunk(upload_id, 500, truncated[500:])
        finished = complete(upload_id)
        ctx.check("resume after the rejected COMPLETE still commits",
                  finished.ok, finished.describe())
        short_id = (finished.json() or {}).get("fileId")
        if short_id:
            ctx.retry(client.delete, short_id)
