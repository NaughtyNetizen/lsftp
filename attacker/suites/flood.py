"""Flood / resource-exhaustion suite (design doc §4, §6.3; PDF p33 "DDoS").

Scope note (also in the report): only the *application layer* is validated -
token buckets, the bounded transfer pool, per-user concurrency semaphores and
the frame size limit. The suite does not claim anything about network-layer
volumetric DDoS.

The request buckets are sized so a legitimate VIP transfer is never throttled
(10 MB/s ≈ 156 frames/s, buckets at 400/s IP and 300/s user), therefore the
flood has to be *parallel*: 16 connections sharing one session token push ≈1000
frames well above that rate until the buckets run dry.
"""

from __future__ import annotations

import os
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from lsftp_attack.frame import LsftpClient, sha256_hex


def run(ctx):
    alice = ctx.session("alice").ensure().client

    # A dedicated token for the flood: one session's Seq check-and-flush is
    # serialized, so reusing alice's token across 16 threads would leave her
    # client permanently behind lastSeq. Same user -> same USER bucket.
    flooder = LsftpClient(ctx.cfg)
    username, password = ctx.user("alice")
    login = ctx.paced(flooder.login, username, password)
    token = flooder.token if login.ok else alice.token
    if not ctx.check("flood session established", bool(token), login.describe()):
        return

    # 1. parallel request flood on an authenticated session ---------------
    threads, per_thread = 16, 94
    frame_count = threads * per_thread

    def worker(_):
        client = LsftpClient(ctx.cfg, token=token)
        codes = []
        try:
            for _ in range(per_thread):
                response = client.heartbeat()
                codes.append(response.error_code if response.error_code else response.status)
        except Exception as exc:  # noqa: BLE001 - a dropped connection under load is data
            codes.append(type(exc).__name__)
        finally:
            client.close()
        return codes

    started = time.time()
    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = [code for codes in pool.map(worker, range(threads)) for code in codes]
    elapsed = time.time() - started
    counts = Counter(results)
    flooder.close()

    ctx.check("token bucket rejects the excess requests (4291)",
              counts.get(4291, 0) > 0,
              f"{counts.get(4291, 0)}/{frame_count} rejected at ~{frame_count / elapsed:.0f} req/s, "
              f"statuses={dict(counts)}")
    ctx.check("flood produced no 5xx",
              500 not in counts and 5001 not in counts,
              f"statuses={dict(counts)}")
    ctx.check("some flooded frames were still served",
              counts.get(200, 0) > 0, f"200 x {counts.get(200, 0)}")

    time.sleep(1.5)  # let both buckets refill before the next phases
    ctx.check("the session is still usable after the flood", alice.heartbeat().ok,
              "HEARTBEAT 200 after the burst")

    # 2. oversized frame --------------------------------------------------
    oversized = alice.call("21", b"x" * (70 * 1024))
    ctx.check("a 70 KiB frame is rejected with 4131 (bounded read)",
              oversized.status == 413 and oversized.error_code == 4131, oversized.describe())
    ctx.check("the connection survives the oversized frame", alice.heartbeat().ok,
              "HEARTBEAT 200 after 4131")

    # 3. per-user transfer concurrency ------------------------------------
    payload = b"A"
    digest = sha256_hex(payload)
    init_results = []
    for index in range(4):
        response = alice.upload_init(f"flood-slot-{index}-{ctx.cfg.tag}.bin", 1, digest)
        init_results.append(response)
    accepted = [r for r in init_results if r.ok]
    rejected = [r for r in init_results if r.error_code == 4291]
    ctx.check("per-user upload semaphore caps concurrent uploads",
              len(accepted) <= 2 and len(rejected) >= 1,
              f"accepted={len(accepted)} rate-limited={len(rejected)}")
    for response in accepted:
        upload_id = (response.json() or {}).get("uploadId")
        alice.upload_chunk(upload_id, 0, payload)
        done = alice.upload_complete(upload_id)
        file_id = (done.json() or {}).get("fileId") if done.ok else None
        if file_id:
            alice.delete(file_id)

    time.sleep(1.0)

    # 4. parallel bogus-token connections ---------------------------------
    def probe(index):
        token_value = os.urandom(32).hex()
        client = LsftpClient(ctx.cfg, token=token_value)
        try:
            response = client.heartbeat()
            return response.error_code or response.status
        except Exception as exc:  # noqa: BLE001 - a dropped connection under load is data
            return type(exc).__name__
        finally:
            client.close()

    with ThreadPoolExecutor(max_workers=12) as pool:
        probe_results = list(pool.map(probe, range(24)))
    unexpected = [r for r in probe_results if r not in (4011, 4291)]
    ctx.check("24 parallel connections with bogus tokens are all refused",
              not unexpected, f"results={sorted(set(map(str, probe_results)))}")

    # 5. liveness after the flood -----------------------------------------
    time.sleep(1.5)
    heartbeat = alice.heartbeat()
    ctx.check("server still serves a legitimate request after the flood",
              heartbeat.ok, heartbeat.describe())
    data = os.urandom(2048)
    done, file_id = alice.upload_bytes(f"flood-after-{ctx.cfg.tag}.bin", data)
    ctx.check("upload/download still work after the flood",
              file_id is not None, done.describe())
    if file_id:
        download = alice.request_file(file_id)
        ctx.check("post-flood download integrity", download.ok and download.body == data,
                  f"{len(download.body)} bytes, {download.describe()}")
        alice.delete(file_id)
