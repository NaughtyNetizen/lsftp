"""Replay suite (design doc §3.6, threat "重放").

The server keeps a strict per-session sequence number and a ±30 s timestamp
window. An attacker who captures a frame on the wire must not be able to make
the server execute it twice, reorder frames, or keep using a revoked token.
"""

from __future__ import annotations

from lsftp_attack.frame import now_ms


def _headers(seq: int, timestamp: int, token: str | None, type_code: str = "40") -> dict:
    headers = {
        "LSFTP-Version": "1",
        "LSFTP-Type": type_code,
        "LSFTP-Seq": str(seq),
        "LSFTP-Timestamp": str(timestamp),
        "Content-Type": "application/json",
        "Connection": "keep-alive",
    }
    if token:
        headers["LSFTP-Token"] = token
    return headers


def run(ctx):
    session = ctx.session("carol").ensure()
    client = session.client
    token = client.token
    if not token:
        ctx.check("replay suite needs a live session", False, "no token")
        return

    seq = client.seq + 7
    timestamp = now_ms()
    headers = _headers(seq, timestamp, token)

    first = client.raw(headers, b"{}")
    ctx.check("captured frame #1 executes", first.ok and first.type == "41", first.describe())

    replay = client.raw(dict(headers), b"{}")
    ctx.check("byte-identical replay is rejected (4091)",
              replay.status == 409 and replay.error_code == 4091, replay.describe())

    refreshed = client.raw(_headers(seq, now_ms(), token), b"{}")
    ctx.check("replay with a fresh timestamp but stale Seq is rejected (4091)",
              refreshed.status == 409 and refreshed.error_code == 4091, refreshed.describe())

    high = seq + 10
    accepted = client.raw(_headers(high, now_ms(), token), b"{}")
    ctx.check("higher Seq is accepted", accepted.ok, accepted.describe())
    regression = client.raw(_headers(high - 1, now_ms(), token), b"{}")
    ctx.check("Seq regression (high-1) is rejected (4091)",
              regression.status == 409 and regression.error_code == 4091, regression.describe())

    stale = client.raw(_headers(high + 1, now_ms() - 120_000, token), b"{}")
    ctx.check("captured frame older than the 30 s window is rejected (4001)",
              stale.status == 400 and stale.error_code == 4001, stale.describe())

    future = client.raw(_headers(high + 2, now_ms() + 120_000, token), b"{}")
    ctx.check("frame from the future is rejected (4001)",
              future.status == 400 and future.error_code == 4001, future.describe())

    logout = client.logout()
    ctx.check("LOGOUT revokes the session", logout.ok, logout.describe())
    after = client.raw(_headers(high + 5, now_ms(), token), b"{}")
    ctx.check("revoked token no longer authenticates (4011)",
              after.status == 401 and after.error_code == 4011, after.describe())
