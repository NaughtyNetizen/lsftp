"""Path-traversal suite (design doc §4, threat "路径穿越"; PDF p45 存储隔离).

The protocol never touches the filesystem with a user supplied name, but the
attacker still tries: traversal filenames, absolute paths, Windows reserved
devices, control characters, UUID/upload-id smuggling and chunk misalignment.
"""

from __future__ import annotations

from lsftp_attack.frame import sha256_hex

ILLEGAL_NAMES = [
    "../../etc/passwd",
    "..\\..\\windows\\win.ini",
    "/etc/shadow",
    "C:\\temp\\evil.txt",
    "a/b.txt",
    ".",
    "..",
    "x" * 280,
    "CON",
    "nul.txt",
    "evil\x00.txt",
    "line\nbreak.txt",
]

# Percent-encoded traversal is a legal *literal* filename: the point is that the
# server must not decode it into a path (and must store it verbatim).
LITERAL_NAMES = [
    "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "%252e%252e%252fetc%252fpasswd",
]

BAD_IDS = [
    "../../etc/passwd",
    "..%2f..%2fetc%2fpasswd",
    "9c1d/../../tmp",
    "",
]


def run(ctx):
    alice = ctx.session("alice").ensure().client
    one_byte = b"A"
    digest = sha256_hex(one_byte)

    rejected = 0
    for name in ILLEGAL_NAMES:
        response = alice.upload_init(name, 1, digest)
        if response.status == 400 and response.error_code == 4001:
            rejected += 1
        ctx.check(f"upload_init rejects {name[:32]!r}", response.status == 400,
                  response.describe())
    ctx.check("every traversal filename is rejected", rejected == len(ILLEGAL_NAMES),
              f"{rejected}/{len(ILLEGAL_NAMES)} rejected with 4001")

    for name in LITERAL_NAMES:
        init = alice.upload_init(name, len(one_byte), digest)
        if init.status == 200:
            upload_id = (init.json() or {}).get("uploadId")
            alice.upload_chunk(upload_id, 0, one_byte)
            done = alice.upload_complete(upload_id)
            file_id = (done.json() or {}).get("fileId")
            entry = next((f for f in alice.files() if f.get("fileId") == file_id), None)
            ctx.check(f"encoded traversal {name[:24]!r} stored literally, not decoded",
                      done.ok and entry is not None and entry.get("filename") == name,
                      f"stored={entry.get('filename') if entry else None!r}")
            if file_id:
                alice.delete(file_id)
        else:
            ctx.check(f"encoded traversal {name[:24]!r} rejected or literal",
                      init.status == 400 and init.error_code == 4001, init.describe())

    ctx.check("no traversal filename ever appears in the catalog",
              all(f.get("filename") not in ILLEGAL_NAMES for f in alice.files()),
              f"catalog size={len(alice.files())}")

    for identifier in BAD_IDS:
        if not identifier:
            continue
        download = alice.request_file(identifier)
        ctx.check(f"FILE_REQUEST rejects id {identifier[:24]!r}",
                  download.status == 400 and download.error_code == 4001, download.describe())
        delete = alice.delete(identifier)
        ctx.check(f"DELETE rejects id {identifier[:24]!r}",
                  delete.status == 400 and delete.error_code == 4001, delete.describe())

    smuggled = alice.call("35", b"A", extra_headers={
        "LSFTP-Upload-Id": "../../tmp/evil.part",
        "LSFTP-Offset": "0",
        "LSFTP-Chunk-Sha256": digest,
    })
    ctx.check("UPLOAD_CHUNK rejects a traversal upload id",
              smuggled.status == 400 and smuggled.error_code == 4001, smuggled.describe())

    # Chunk-alignment rules on real files --------------------------------
    payload = b"offset-probe" * 8
    done, file_id = alice.upload_bytes(f"offset-{ctx.cfg.tag}.bin", payload)
    if file_id:
        for offset, label in ((1, "unaligned"), (-65536, "negative"),
                              (len(payload) + 65536, "beyond EOF")):
            response = alice.request_file(file_id, offset=offset)
            ctx.check(f"download offset {label} ({offset}) rejected with 4001",
                      response.status == 400 and response.error_code == 4001,
                      response.describe())
        ctx.check("download offset 0 still works",
                  alice.request_file(file_id, offset=0).ok, "HTTP 200")
        alice.delete(file_id)
