"""Runtime configuration for the attack suite.

Every value can come from an environment variable (the compose attacker node
sets them) or from a command line flag, flags winning.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse


DEFAULT_TARGET = "https://server:8443"


@dataclass
class Config:
    target: str = DEFAULT_TARGET
    ca: str | None = None
    cert: str | None = None
    key: str | None = None
    timeout: float = 15.0
    ready_timeout: float = 180.0
    # LOGIN_IP bucket is 5/min per source IP (1 token every 12 s). The suite paces
    # anonymous frames instead of tripping over its own rate limit.
    login_refill_wait: float = 12.6
    report_dir: str = "output"
    tag: str = ""

    # -- derived ---------------------------------------------------------
    @property
    def url(self):
        return urlparse(self.target)

    @property
    def scheme(self) -> str:
        return self.url.scheme or "https"

    @property
    def host(self) -> str:
        return self.url.hostname or "server"

    @property
    def port(self) -> int:
        return self.url.port or (443 if self.scheme == "https" else 80)

    # -- construction ----------------------------------------------------
    @classmethod
    def create(cls, args=None) -> "Config":
        cfg = cls.from_env()
        if args is not None:
            for field in ("target", "ca", "cert", "key", "tag", "report_dir"):
                value = getattr(args, field, None)
                if value:
                    setattr(cfg, field, value)
            for field in ("timeout", "ready_timeout"):
                value = getattr(args, field, None)
                if value:
                    setattr(cfg, field, float(value))
        if not cfg.tag:
            cfg.tag = os.environ.get("LSFTP_ATTACK_TAG", "") or _default_tag()
        return cfg

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            target=os.environ.get("LSFTP_TARGET", DEFAULT_TARGET),
            ca=os.environ.get("LSFTP_CA") or None,
            cert=os.environ.get("LSFTP_CLIENT_CERT") or None,
            key=os.environ.get("LSFTP_CLIENT_KEY") or None,
            timeout=float(os.environ.get("LSFTP_ATTACK_TIMEOUT", "30")),
            ready_timeout=float(os.environ.get("LSFTP_ATTACK_READY_TIMEOUT", "180")),
            report_dir=os.environ.get("LSFTP_REPORT_DIR", "output"),
            tag=os.environ.get("LSFTP_ATTACK_TAG", ""),
        )


def _default_tag() -> str:
    # Usernames must match [a-zA-Z0-9_]{3,32}; a short run tag keeps reruns from
    # colliding on the same database (a duplicate register is tolerated anyway).
    import time

    return time.strftime("%H%M%S")
