#!/usr/bin/env python3
"""LSFTP v1 attack simulation runner (design doc §9).

Runs the whole suite against a live LSFTP server and writes
``attack_report.txt`` + ``attack_report.json``. Exit code 0 means every
simulated attack was blocked; 1 means at least one suite failed; 2 means the
target never became reachable.

Usage (inside the attacker container, or from a workstation with the certs):

    python run_attacks.py --target https://server:8443 \
        --ca /certs/ca-cert.pem \
        --cert /certs/client-a-cert.pem --key /certs/client-a-key.pem
"""

from __future__ import annotations

import argparse
import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lsftp_attack.config import Config  # noqa: E402
from lsftp_attack.report import Report  # noqa: E402
from lsftp_attack.runner import RunContext  # noqa: E402
from suites import brute, flood, mitm, privesc, replay, smoke, sqli, tamper, traversal  # noqa: E402

SUITES = [
    ("smoke", "golden path: mTLS login, chunked upload, download, SHA-256", smoke),
    ("mitm", "TLS MITM: missing/forged certificates and downgrade attempts", mitm),
    ("sqli", "SQL injection in login, register, filename and id fields", sqli),
    ("replay", "frame replay, Seq regression, timestamp window, revoked token", replay),
    ("privesc", "horizontal/vertical privilege escalation between users", privesc),
    ("traversal", "path traversal in filenames, ids and chunk offsets", traversal),
    ("tamper", "chunk/whole-file integrity and truncated commits", tamper),
    ("brute", "password brute force: IP rate limit and account lockout", brute),
    ("flood", "application-layer flood and resource exhaustion", flood),
]


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="LSFTP attack simulation suite")
    parser.add_argument("--target", help="base URL, e.g. https://server:8443")
    parser.add_argument("--ca", help="PEM CA that signs the server certificate")
    parser.add_argument("--cert", help="PEM client certificate (stolen node identity)")
    parser.add_argument("--key", help="PEM client private key")
    parser.add_argument("--tag", help="username suffix for this run")
    parser.add_argument("--report-dir", help="directory for attack_report.txt/.json")
    parser.add_argument("--timeout", type=float, help="per-request timeout in seconds")
    parser.add_argument("--ready-timeout", type=float, help="seconds to wait for the server")
    parser.add_argument("--only", default="", help="comma separated suite keys to run")
    parser.add_argument("--skip", default="", help="comma separated suite keys to skip")
    parser.add_argument("--list", action="store_true", help="list suites and exit")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.list:
        for key, title, _ in SUITES:
            print(f"{key:<10} {title}")
        return 0

    cfg = Config.create(args)
    print("=" * 78)
    print(" LSFTP attack simulation")
    print(f" target   : {cfg.target}")
    print(f" CA       : {cfg.ca or '(system trust store)'}")
    print(f" node cert: {cfg.cert or '(none)'}")
    print(f" run tag  : {cfg.tag}")
    print("=" * 78)

    ctx = RunContext(cfg)
    ready, detail = ctx.wait_ready()
    if not ready:
        print(f"[FATAL] target never became ready: {detail}")
        return 2
    print(f"[ready] {detail}\n")

    only = {key.strip() for key in args.only.split(",") if key.strip()}
    skip = {key.strip() for key in args.skip.split(",") if key.strip()}
    report = Report(cfg)

    for key, title, module in SUITES:
        if only and key not in only:
            continue
        if key in skip:
            continue
        ctx.begin(key, title)
        started = time.time()
        try:
            module.run(ctx)
        except Exception:  # noqa: BLE001 - a broken suite must be reported, not fatal
            ctx.fail(traceback.format_exc(limit=6))
        result = ctx.finish()
        report.add(result)
        status = "PASS" if result.passed else "FAIL"
        print(f"[{status}] {key:<10} {title}  ({result.duration:.1f}s)")
        for check in result.checks:
            if not check.ok and not check.skipped:
                print(f"       FAIL {check.name}: {check.detail}")
        if result.error:
            print(f"       ERROR {result.error.splitlines()[-1]}")
        sys.stdout.flush()
        # The authenticated USER bucket is 30 frames/s; a hot suite (flood)
        # must not starve the next one through its own rate limit.
        time.sleep(1.0)

    report.finished = ""
    text_path, json_path = report.write(cfg.report_dir)
    print()
    print("-" * 78)
    print(f"suites: {len(report.results)}  passed: {report.passed}  failed: {report.failed}")
    print(f"VERDICT: {report.verdict()}")
    print(f"report : {os.path.abspath(text_path)}")
    print(f"json   : {os.path.abspath(json_path)}")
    print("-" * 78)
    return 0 if report.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
