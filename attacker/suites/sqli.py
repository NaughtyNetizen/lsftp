"""SQL injection suite: the JPA/parameterised stack must treat every payload as data.

Coverage:
  * LOGIN with classic tautology / comment / UNION payloads -> 401 (never a token);
  * REGISTER with injection payloads in the username      -> 400 (whitelist);
  * authenticated filename injection                      -> stored *literally*, no execution;
  * DELETE with an injection payload in the id field      -> 400 (UUID required);
  * the database must still answer normally afterwards (no dropped tables, no 500s).
"""

from __future__ import annotations

from lsftp_attack.frame import sha256_hex

LOGIN_PAYLOADS = [
    "' OR '1'='1' --",
    "admin'--",
    "' UNION SELECT 1,'x','ADMIN'--",
]

REGISTER_PAYLOADS = [
    "' OR 1=1--",
    "attacker'; DROP TABLE users; --",
]

FILENAME_PAYLOAD = "x'; DROP TABLE files; --.txt"


def run(ctx):
    client = ctx.client("sqli")
    leaked = False

    for index, payload in enumerate(LOGIN_PAYLOADS, start=1):
        response = ctx.paced(client.login, payload, "irrelevant123")
        rejected = response.status in (400, 401) and not response.ok
        leaked = leaked or bool(response.ok or (response.json() or {}).get("token"))
        detail = f"{response.describe()} payload={payload!r}"
        if response.status == 500:
            detail += " (500 leaks an internal error path)"
        ctx.check(f"LOGIN injection payload #{index} rejected", rejected, detail)

    for index, username in enumerate(REGISTER_PAYLOADS, start=1):
        response = ctx.paced(client.register, username, "ValidPass123")
        ctx.check(f"REGISTER injection payload #{index} rejected",
                  response.status == 400 and response.error_code == 4001,
                  f"{response.describe()} username={username!r}")

    if leaked:
        ctx.check("no SQL payload ever produced a session token", False,
                  "a payload authenticated: injection succeeded")
    else:
        ctx.check("no SQL payload ever produced a session token", True,
                  "all login payloads answered 401/400")

    # Authenticated injection through the filename field ------------------
    session = ctx.session("alice").ensure()
    alice = session.client
    data = b"sqli-probe-" * 64
    done, file_id = alice.upload_bytes(FILENAME_PAYLOAD, data)
    entry = None
    if file_id:
        entry = next((f for f in alice.files() if f.get("fileId") == file_id), None)
    ctx.check("filename SQL payload is accepted and stored literally",
              file_id is not None and entry is not None and entry.get("filename") == FILENAME_PAYLOAD,
              f"fileId={file_id} stored={entry.get('filename') if entry else None!r}")
    ctx.check("stored file keeps the exact payload bytes",
              entry is not None and entry.get("size") == len(data)
              and entry.get("sha256") == sha256_hex(data),
              f"size={entry.get('size') if entry else None} sha={entry.get('sha256') if entry else None}")

    delete = alice.delete("' OR '1'='1")
    ctx.check("DELETE rejects an injection payload in fileId",
              delete.status == 400 and delete.error_code == 4001, delete.describe())

    # The database must still be alive and unmodified ---------------------
    ctx.check("catalog still answers after the payloads", alice.catalog().ok,
              alice.catalog().describe())
    ctx.check("authenticated session still resolves (users table intact)",
              alice.heartbeat().ok, "HEARTBEAT 200 after SQLi attempts")

    if file_id:
        alice.delete(file_id)
