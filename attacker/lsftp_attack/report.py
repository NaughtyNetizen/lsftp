"""Attack report rendering (``attack_report.txt`` / ``attack_report.json``)."""

from __future__ import annotations

import dataclasses
import datetime
import json
import os

from .config import Config
from .runner import TestResult

RULE = "=" * 78
THIN = "-" * 78


class Report:
    cfg: Config
    results: list
    started: str
    finished: str

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.results = []
        self.started = _now()
        self.finished = ""

    def add(self, result: TestResult) -> None:
        self.results.append(result)

    # -- summary ---------------------------------------------------------
    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if not r.passed)

    @property
    def skipped(self) -> int:
        return sum(len(r.skipped_checks) for r in self.results)

    @property
    def all_passed(self) -> bool:
        return bool(self.results) and self.failed == 0

    def verdict(self) -> str:
        if self.all_passed:
            return "PASS - every simulated attack was blocked by the LSFTP defenses"
        if not self.results:
            return "EMPTY - no suite was executed"
        return "FAIL - at least one attack succeeded or the harness broke"

    # -- rendering -------------------------------------------------------
    def render_text(self) -> str:
        self.finished = _now()
        lines = [
            RULE,
            " LSFTP v1 attack simulation report",
            " 软件与系统安全 实验 1B - attacker/ suite (design doc §9)",
            RULE,
            f"started   : {self.started}",
            f"finished  : {self.finished}",
            f"target    : {self.cfg.target}",
            f"trust CA  : {self.cfg.ca or '(system default)'}",
            f"node cert : {self.cfg.cert or '(none - anonymous attacker)'}",
            f"run tag   : {self.cfg.tag}",
            THIN,
        ]
        for result in self.results:
            status = "PASS" if result.passed else "FAIL"
            lines.append(f"[{status}] {result.key:<10} {result.title}  ({result.duration:.1f}s)")
            for check in result.checks:
                if check.skipped:
                    mark = "SKIP"
                elif check.ok:
                    mark = "  ok"
                else:
                    mark = "FAIL"
                detail = f"  - {check.detail}" if check.detail else ""
                lines.append(f"    {mark} {check.name}{detail}")
            if result.error:
                lines.append(f"    !! {result.error}")
            lines.append("")
        lines.append(THIN)
        lines.append(f"suites: {len(self.results)}   passed: {self.passed}   "
                     f"failed: {self.failed}   skipped checks: {self.skipped}")
        lines.append(f"VERDICT: {self.verdict()}")
        lines.append(RULE)
        return "\n".join(lines) + "\n"

    def to_json(self) -> dict:
        return {
            "started": self.started,
            "finished": self.finished or _now(),
            "target": self.cfg.target,
            "tag": self.cfg.tag,
            "passed": self.passed,
            "failed": self.failed,
            "skippedChecks": self.skipped,
            "verdict": self.verdict(),
            "suites": [
                {
                    "key": r.key,
                    "title": r.title,
                    "passed": r.passed,
                    "durationSeconds": round(r.duration, 3),
                    "error": r.error,
                    "checks": [dataclasses.asdict(c) for c in r.checks],
                }
                for r in self.results
            ],
        }

    def write(self, directory: str) -> tuple[str, str]:
        os.makedirs(directory, exist_ok=True)
        text_path = os.path.join(directory, "attack_report.txt")
        json_path = os.path.join(directory, "attack_report.json")
        with open(text_path, "w", encoding="utf-8") as handle:
            handle.write(self.render_text())
        with open(json_path, "w", encoding="utf-8") as handle:
            json.dump(self.to_json(), handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        return text_path, json_path


def _now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")
