"""Golden path: prove the project itself works through the real TLS/mTLS stack.

This is the "is the source project valid?" gate of the suite: register, login,
chunked upload (4 x 64 KiB + a partial tail), catalog, full download, resumable
download from a chunk-aligned offset, SHA-256 comparison, delete.

Every later suite relies on this working, so a failure here invalidates the run.
"""

from __future__ import annotations

import os

from lsftp_attack.frame import CHUNK_SIZE, sha256_hex


def run(ctx):
    session = ctx.session("alice").ensure()
    client = session.client

    ctx.check(
        "mTLS handshake + token login",
        client.token is not None,
        f"user={session.username} tls={client.tls_version()} role=USER",
    )

    heartbeat = client.heartbeat()
    ctx.check("HEARTBEAT keeps the long-lived connection usable",
              heartbeat.ok and heartbeat.type == "41", heartbeat.describe())

    payload = os.urandom(4 * CHUNK_SIZE + 321)
    digest = sha256_hex(payload)
    name = f"smoke-{ctx.cfg.tag}.bin"
    done, file_id = client.upload_bytes(name, payload)
    if not ctx.check("upload in 64 KiB chunks (5 frames)", file_id is not None, done.describe()):
        return
    ctx.check("UPLOAD_COMPLETE echoes the whole-file SHA-256",
              (done.json() or {}).get("sha256") == digest, done.describe())

    entry = next((f for f in client.files() if f.get("fileId") == file_id), None)
    ctx.check("CATALOG lists the file with size and digest",
              entry is not None and entry.get("size") == len(payload)
              and entry.get("sha256") == digest,
              f"entry={entry}")

    download = client.request_file(file_id)
    ctx.check("download returns the exact bytes",
              download.ok and download.body == payload,
              f"{len(download.body)} bytes, {download.describe()}")
    ctx.check("download carries the metadata digest",
              download.headers.get("lsftp-file-sha256") == digest,
              download.headers.get("lsftp-file-sha256", ""))

    resume = client.request_file(file_id, offset=CHUNK_SIZE)
    ctx.check("chunk-aligned download resume (offset=64 KiB)",
              resume.ok and resume.body == payload[CHUNK_SIZE:],
              f"{len(resume.body)} bytes from offset {CHUNK_SIZE}, {resume.describe()}")

    deleted = client.delete(file_id)
    ctx.check("DELETE own file removes it from the catalog",
              deleted.ok and all(f.get("fileId") != file_id for f in client.files()),
              deleted.describe())
