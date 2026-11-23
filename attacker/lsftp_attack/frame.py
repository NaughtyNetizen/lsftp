"""LSFTP v1 frame client (attack side).

Speaks exactly the wire protocol from design doc §3: one POST per frame to
``/lsftp/v1/frame``, control frames are JSON, data frames are raw bytes, all
headers are ``LSFTP-*``. TLS 1.3 + the attacker's (stolen) client certificate is
handled here so the suites can focus on the attack itself.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import socket
import ssl
import time

from .config import Config

FRAME_PATH = "/lsftp/v1/frame"
CHUNK_SIZE = 64 * 1024
_UNSET = object()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now_ms() -> int:
    return int(time.time() * 1000)


class FrameResponse:
    """One HTTP answer, plus the LSFTP error frame when the server rejected us."""

    __slots__ = ("status", "headers", "body")

    def __init__(self, status: int, headers, body: bytes):
        self.status = int(status)
        self.headers = {str(k).lower(): str(v) for k, v in dict(headers).items()}
        self.body = body or b""

    # -- protocol views --------------------------------------------------
    @property
    def type(self):
        return self.headers.get("lsftp-type")

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None

    @property
    def error_code(self):
        payload = self.json()
        if isinstance(payload, dict) and "code" in payload:
            return payload["code"]
        return None

    @property
    def message(self):
        payload = self.json()
        if isinstance(payload, dict):
            return payload.get("message")
        return None

    @property
    def ok(self) -> bool:
        return self.status == 200

    def describe(self) -> str:
        code = self.error_code
        text = f"HTTP {self.status}"
        if code is not None:
            text += f" code={code}"
        if not self.ok and self.message:
            text += f" ({self.message})"
        return text

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<FrameResponse {self.describe()}>"


class LsftpClient:
    """A single keep-alive LSFTP session (one TCP/TLS connection, monotonic Seq)."""

    def __init__(self, cfg: Config, *, token: str | None = None, client_cert: bool = True,
                 tls_max=None, tls_min=None):
        self.cfg = cfg
        self.token = token
        self.seq = 0
        self._conn = None
        self._client_cert = client_cert
        self._tls_min = tls_min
        self._tls_max = tls_max

    # ------------------------------------------------------------------
    # transport
    # ------------------------------------------------------------------
    def _context(self) -> ssl.SSLContext:
        if self.cfg.ca:
            context = ssl.create_default_context(cafile=self.cfg.ca)
        else:
            context = ssl.create_default_context()
        context.check_hostname = True
        if self._tls_min is not None:
            context.minimum_version = self._tls_min
        elif self._tls_max is None:
            # The server only enables TLS 1.3 (application.yml enabled-protocols).
            context.minimum_version = ssl.TLSVersion.TLSv1_3
        if self._tls_max is not None:
            context.maximum_version = self._tls_max
        if self._client_cert and self.cfg.cert:
            context.load_cert_chain(self.cfg.cert, self.cfg.key)
        return context

    def connect(self):
        if self._conn is not None:
            return self._conn
        if self.cfg.scheme == "https":
            self._conn = http.client.HTTPSConnection(
                self.cfg.host, self.cfg.port, context=self._context(), timeout=self.cfg.timeout)
        else:
            self._conn = http.client.HTTPConnection(
                self.cfg.host, self.cfg.port, timeout=self.cfg.timeout)
        self._conn.connect()
        return self._conn

    def close(self):
        conn, self._conn = self._conn, None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def tls_version(self):
        conn = self._conn
        if conn is None or conn.sock is None:
            return None
        try:
            return conn.sock.version()
        except (OSError, ValueError):
            return None

    # ------------------------------------------------------------------
    # frame transport
    # ------------------------------------------------------------------
    def raw(self, headers: dict, body: bytes = b"") -> FrameResponse:
        """Send one frame with the exact headers given (used to replay frames)."""
        # Keep the local counter in sync when a caller supplies an explicit Seq,
        # otherwise the next auto-numbered frame would look like a regression.
        try:
            sent = int(headers.get("LSFTP-Seq", 0))
            if sent > self.seq:
                self.seq = sent
        except (TypeError, ValueError):
            pass
        attempts = 0
        while True:
            conn = self.connect()
            try:
                conn.request("POST", FRAME_PATH, body=body, headers=headers)
                response = conn.getresponse()
                payload = response.read()
                return FrameResponse(response.status, response.getheaders(), payload)
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError,
                    socket.timeout, TimeoutError):
                # A keep-alive connection the server already retired (or a stalled
                # proxy hop): reconnect once and resend.
                self.close()
                attempts += 1
                if attempts >= 2:
                    raise

    def call(self, type_code: str, body=b"", *, token=_UNSET, seq=None, timestamp=None,
             extra_headers=None, content_type=None) -> FrameResponse:
        if isinstance(body, str):
            body = body.encode("utf-8")
        if content_type is None:
            content_type = "application/octet-stream" if type_code in ("35",) else "application/json"
        if seq is None:
            self.seq += 1
            seq = self.seq
        if timestamp is None:
            timestamp = now_ms()
        token_value = self.token if token is _UNSET else token

        headers = {
            "LSFTP-Version": "1",
            "LSFTP-Type": type_code,
            "LSFTP-Seq": str(seq),
            "LSFTP-Timestamp": str(timestamp),
            "Content-Type": content_type,
            "Connection": "keep-alive",
        }
        if token_value:
            headers["LSFTP-Token"] = token_value
        if extra_headers:
            headers.update(extra_headers)
        return self.raw(headers, body)

    # ------------------------------------------------------------------
    # protocol operations (design doc §3.3)
    # ------------------------------------------------------------------
    def register(self, username: str, password: str) -> FrameResponse:
        return self.call("00", json.dumps({"username": username, "password": password}), token=None)

    def login(self, username: str, password: str) -> FrameResponse:
        response = self.call("11", json.dumps({"username": username, "password": password}), token=None)
        if response.ok and response.json():
            self.token = response.json().get("token")
        return response

    def logout(self) -> FrameResponse:
        response = self.call("13", b"{}")
        if response.ok:
            self.token = None
        return response

    def heartbeat(self) -> FrameResponse:
        return self.call("40", b"{}")

    def catalog(self) -> FrameResponse:
        return self.call("21", b"{}")

    def files(self):
        response = self.catalog()
        if not response.ok:
            return []
        return (response.json() or {}).get("files", [])

    def upload_init(self, filename: str, size: int, sha256: str) -> FrameResponse:
        body = json.dumps({"filename": filename, "size": size, "sha256": sha256})
        return self.call("34", body)

    def upload_chunk(self, upload_id: str, offset: int, chunk: bytes,
                     chunk_sha: str | None = None) -> FrameResponse:
        return self.call(
            "35", chunk,
            extra_headers={
                "LSFTP-Upload-Id": upload_id,
                "LSFTP-Offset": str(offset),
                "LSFTP-Chunk-Sha256": chunk_sha if chunk_sha is not None else sha256_hex(chunk),
            },
        )

    def upload_complete(self, upload_id: str) -> FrameResponse:
        return self.call("36", json.dumps({"uploadId": upload_id}))

    def resume_query(self, filename: str, size: int, sha256: str) -> FrameResponse:
        body = json.dumps({"filename": filename, "size": size, "sha256": sha256})
        return self.call("37", body)

    def request_file(self, file_id: str, offset: int = 0) -> FrameResponse:
        return self.call("31", json.dumps({"fileId": file_id, "offset": offset}))

    def delete(self, file_id: str) -> FrameResponse:
        return self.call("38", json.dumps({"fileId": file_id}))

    # ------------------------------------------------------------------
    # convenience helpers
    # ------------------------------------------------------------------
    def upload_bytes(self, filename: str, data: bytes):
        """Init + chunk + complete. Returns ``(final_response, file_id_or_None)``."""
        init = self.upload_init(filename, len(data), sha256_hex(data))
        if not init.ok:
            return init, None
        payload = init.json() or {}
        upload_id = payload.get("uploadId")
        offset = int(payload.get("receivedOffset", 0) or 0)
        while offset < len(data):
            chunk = data[offset:offset + CHUNK_SIZE]
            response = self.upload_chunk(upload_id, offset, chunk)
            if not response.ok:
                return response, None
            offset += len(chunk)
        done = self.upload_complete(upload_id)
        file_id = (done.json() or {}).get("fileId") if done.ok else None
        return done, file_id
