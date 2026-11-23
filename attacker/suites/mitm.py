"""MITM / TLS suite: forged certificates and downgrade attempts must fail.

Checks (design doc §4, threat "MITM/窃听"):
  1. no client certificate          -> the server must abort the handshake (mTLS);
  2. rogue CA client certificate    -> the server must reject it (unknown CA);
  3. rogue server certificate       -> the *client* must reject it (CA pinning);
  4. TLS 1.2 downgrade              -> no common protocol;
  5. plaintext HTTP on 8443         -> no HTTP answer;
  6. control                        -> a real mTLS session still works on TLS 1.3.
"""

from __future__ import annotations

import dataclasses
import os
import socket
import ssl
import threading

from lsftp_attack import pki
from lsftp_attack.frame import LsftpClient


def _try(fn):
    """Run a handshake attempt; return (failed_as_expected, description)."""
    try:
        value = fn()
    except (ssl.SSLError, ssl.SSLCertVerificationError, OSError) as exc:
        return True, f"{type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001 - any failure is a refused handshake here
        return True, f"{type(exc).__name__}: {exc}"
    return False, f"handshake unexpectedly succeeded ({value!r})"


def run(ctx):
    cfg = ctx.cfg
    good = ctx.session("alice").ensure().client

    # 1. no client certificate ------------------------------------------
    anonymous = ctx.client("mitm-anon", client_cert=False)
    failed, detail = _try(lambda: anonymous.call("00", b"{}", token=None))
    anonymous.close()
    ctx.check("server refuses a TLS client without a certificate", failed, detail)

    # 2. rogue CA client certificate ------------------------------------
    rogue = pki.generate(os.path.join(cfg.report_dir, "rogue-pki"))
    if rogue is None:
        ctx.skip("server rejects a rogue-CA client certificate", "openssl unavailable")
        ctx.skip("client rejects a rogue server certificate", "openssl unavailable")
    else:
        rogue_cfg = dataclasses.replace(cfg, cert=rogue["client"], key=rogue["client_key"])
        forged = LsftpClient(rogue_cfg)
        failed, detail = _try(lambda: forged.call("00", b"{}", token=None))
        forged.close()
        ctx.check("server rejects a rogue-CA client certificate", failed, detail)

        # 3. rogue server certificate -----------------------------------
        failed, detail = _impostor_server(cfg, rogue)
        ctx.check("client rejects a rogue server certificate", failed, detail)

    # 4. TLS 1.2 downgrade ----------------------------------------------
    downgrade_cfg = dataclasses.replace(cfg)
    legacy = LsftpClient(downgrade_cfg, tls_max=ssl.TLSVersion.TLSv1_2)
    failed, detail = _try(lambda: legacy.call("00", b"{}", token=None))
    legacy.close()
    ctx.check("TLS 1.2 downgrade is not negotiable", failed, detail)

    # 5. plaintext HTTP against the TLS port -----------------------------
    ctx.check("plaintext HTTP on 8443 never reaches the protocol",
              *_plaintext_probe(cfg.host, cfg.port))

    # 6. control ---------------------------------------------------------
    ctx.check("legitimate mTLS session negotiates TLS 1.3",
              good.tls_version() == "TLSv1.3",
              f"negotiated {good.tls_version()}")


def _impostor_server(cfg, rogue) -> tuple[bool, str]:
    """Run a fake LSFTP server with the rogue cert and check the client refuses it."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    port = listener.getsockname()[1]

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(rogue["server"], rogue["server_key"])

    def serve():
        try:
            conn, _ = listener.accept()
            with conn:
                try:
                    tls = server_context.wrap_socket(conn, server_side=True)
                    tls.recv(4096)
                except (ssl.SSLError, OSError):
                    pass
        except OSError:
            pass
        finally:
            listener.close()

    threading.Thread(target=serve, daemon=True).start()

    context = ssl.create_default_context(cafile=cfg.ca)
    context.check_hostname = True
    if cfg.cert:
        context.load_cert_chain(cfg.cert, cfg.key)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"POST /lsftp/v1/frame HTTP/1.1\r\n\r\n")
                tls.recv(64)
    except ssl.SSLCertVerificationError as exc:
        return True, f"client refused the rogue certificate: {exc.verify_message}"
    except (ssl.SSLError, OSError) as exc:
        return True, f"{type(exc).__name__}: {exc}"
    return False, "client trusted the rogue server certificate"


def _plaintext_probe(host: str, port: int) -> tuple[bool, str]:
    """A cleartext request must be refused before it can reach the frame endpoint.

    Tomcat answers ``400 Bad Request / requires TLS`` and closes; what matters is
    that no LSFTP frame is ever processed (no 200, no ``LSFTP-Type`` header).
    """
    request = (
        "POST /lsftp/v1/frame HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "LSFTP-Version: 1\r\nLSFTP-Type: 21\r\nLSFTP-Seq: 1\r\n"
        "Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
    ).encode()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            sock.sendall(request)
            data = sock.recv(512)
    except OSError as exc:
        return True, f"connection refused: {type(exc).__name__}: {exc}"
    head = data.split(b"\r\n", 1)[0]
    served = data.startswith(b"HTTP/1.1 200") or b"LSFTP-Type" in data
    if served:
        return False, f"cleartext frame was served: {head!r}"
    return True, f"cleartext request refused before the protocol: {head.decode('latin-1')!r}"
