"""Suite runner primitives: sessions, checks, per-test results."""

from __future__ import annotations

import dataclasses
import ssl
import sys
import time

from .config import Config
from .frame import LsftpClient, FrameResponse


@dataclasses.dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    skipped: bool = False


@dataclasses.dataclass
class TestResult:
    key: str
    title: str
    checks: list = dataclasses.field(default_factory=list)
    error: str | None = None
    duration: float = 0.0

    @property
    def passed(self) -> bool:
        if self.error:
            return False
        return all(check.ok or check.skipped for check in self.checks)

    @property
    def failed_checks(self):
        return [check for check in self.checks if not check.ok and not check.skipped]

    @property
    def skipped_checks(self):
        return [check for check in self.checks if check.skipped]


class SessionError(RuntimeError):
    pass


class Session:
    """A registered + logged-in low-privilege user (the attacker's stolen account)."""

    def __init__(self, ctx: "RunContext", key: str):
        self.ctx = ctx
        self.key = key
        self.username = f"atk_{key}_{ctx.cfg.tag}"[:32]
        self.password = "AtkPass123"
        self.client = ctx.client(f"session:{key}")
        self.ready = False

    def ensure(self) -> "Session":
        if self.ready:
            return self
        register = self.ctx.paced(
            self.client.register, self.username, self.password,
            # A rerun against the same database answers 4001 "username already exists".
            accept=lambda r: r.ok or (r.status == 400 and r.error_code == 4001),
        )
        if not register.ok and register.error_code != 4001:
            raise SessionError(f"register {self.username} failed: {register.describe()}")
        login = self.ctx.paced(self.client.login, self.username, self.password)
        if not login.ok:
            raise SessionError(f"login {self.username} failed: {login.describe()}")
        self.ready = True
        return self


class RunContext:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.clients: dict[str, LsftpClient] = {}
        self.sessions: dict[str, Session] = {}
        self.checks: list[Check] = []
        self.notes: list[str] = []
        self.key = ""
        self.title = ""
        self.started = 0.0
        self.error = None

    # -- clients / sessions ---------------------------------------------
    def client(self, key: str = "default", **kwargs) -> LsftpClient:
        client = self.clients.get(key)
        if client is None:
            client = LsftpClient(self.cfg, **kwargs)
            self.clients[key] = client
        return client

    def session(self, key: str) -> Session:
        session = self.sessions.get(key)
        if session is None:
            session = Session(self, key)
            self.sessions[key] = session
        return session

    def user(self, key: str):
        """(username, password) without registering/logging in."""
        session = self.session(key)
        return session.username, session.password

    # -- pacing ----------------------------------------------------------
    def retry(self, call, *args, wait: float = 1.0, attempts: int = 4, **kwargs) -> FrameResponse:
        """Retry a *setup* frame that was refused by the token bucket (not processed).

        Security assertions never use this: a 4291 means the server did no work,
        so re-sending a control frame (init/chunk/complete/delete) is safe.
        """
        response = call(*args, **kwargs)
        tries = 1
        while response.error_code == 4291 and tries < attempts:
            time.sleep(wait)
            response = call(*args, **kwargs)
            tries += 1
        return response

    def paced(self, call, *args, accept=None, attempts: int = 8, **kwargs) -> FrameResponse:
        """Call a login/register-ish endpoint, waiting out the 5/min LOGIN_IP bucket."""
        response = call(*args, **kwargs)
        tries = 1
        while response.error_code == 4291 and tries < attempts:
            self.note(f"LOGIN_IP bucket exhausted, waiting {self.cfg.login_refill_wait:.1f}s "
                      f"(paced anonymous frame {tries})")
            time.sleep(self.cfg.login_refill_wait)
            response = call(*args, **kwargs)
            tries += 1
        if accept is not None and not accept(response) and response.error_code == 4291:
            raise SessionError(f"still rate limited after {tries} attempts: {response.describe()}")
        return response

    # -- checks ----------------------------------------------------------
    def begin(self, key: str, title: str):
        self.key = key
        self.title = title
        self.checks = []
        self.notes = []
        self.error = None
        self.started = time.time()

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append(Check(name, bool(ok), detail))
        return bool(ok)

    def skip(self, name: str, detail: str = "") -> None:
        self.checks.append(Check(name, True, detail, skipped=True))

    def note(self, text: str) -> None:
        self.notes.append(text)
        print(f"       .. {text}")
        sys.stdout.flush()

    def fail(self, message: str) -> None:
        self.error = message

    def finish(self) -> TestResult:
        result = TestResult(self.key, self.title, self.checks, self.error,
                            time.time() - self.started)
        if result.error:
            result.checks.append(Check("suite crashed", False, result.error))
        return result

    # -- readiness -------------------------------------------------------
    def wait_ready(self) -> tuple[bool, str]:
        """Wait for TLS + the frame endpoint (a malformed REGISTER answers 400, so no side effect)."""
        deadline = time.time() + self.cfg.ready_timeout
        last = ""
        probe = self.client("ready")
        while time.time() < deadline:
            try:
                response = probe.call("00", b"{}", token=None)
                if response.status in (400, 401, 413, 415, 429, 500) or response.ok:
                    return True, response.describe()
                last = f"unexpected readiness answer: {response.describe()}"
            except (OSError, ssl.SSLError, ssl.SSLCertVerificationError) as exc:
                last = f"{type(exc).__name__}: {exc}"
                probe.close()
            time.sleep(2.0)
        return False, last
