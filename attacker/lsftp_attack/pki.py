"""Rogue PKI generation for the MITM suite.

The attacker owns its own CA and can mint certificates for any name it likes.
Those certs must never be accepted by the server or by a legitimate client,
because neither trusts the rogue CA. Generation shells out to ``openssl``
(present in the attacker image; the suite degrades to SKIP without it).
"""

from __future__ import annotations

import os
import shutil
import subprocess


SERVER_EXT = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:server,DNS:localhost,IP:127.0.0.1
"""

CLIENT_EXT = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
"""


def available() -> bool:
    return shutil.which("openssl") is not None


def _run(directory: str, args: list[str]) -> None:
    subprocess.run(["openssl", *args], cwd=directory, check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _leaf(directory: str, name: str, common_name: str, ext_text: str) -> None:
    with open(os.path.join(directory, f"{name}.ext"), "w", encoding="ascii") as handle:
        handle.write(ext_text)
    _run(directory, ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                     "-keyout", f"{name}.key", "-out", f"{name}.csr",
                     "-subj", f"/CN={common_name}"])
    _run(directory, ["x509", "-req", "-in", f"{name}.csr",
                     "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                     "-out", f"{name}.pem", "-days", "2", "-sha256",
                     "-extfile", f"{name}.ext"])


def generate(directory: str) -> dict | None:
    """Create a complete rogue PKI (CA + server leaf + client leaf).

    Returns a dict of absolute paths, or ``None`` when openssl is unavailable or
    generation failed (the caller then reports SKIP).
    """
    if not available():
        return None
    os.makedirs(directory, exist_ok=True)
    try:
        _run(directory, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                         "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
                         "-subj", "/CN=LSFTP-Rogue-CA"])
        _leaf(directory, "server", "server", SERVER_EXT)
        _leaf(directory, "client", "client-a", CLIENT_EXT)
    except (subprocess.CalledProcessError, OSError):
        return None
    absolute = lambda name: os.path.abspath(os.path.join(directory, name))  # noqa: E731
    return {
        "ca": absolute("ca.pem"),
        "ca_key": absolute("ca.key"),
        "server": absolute("server.pem"),
        "server_key": absolute("server.key"),
        "client": absolute("client.pem"),
        "client_key": absolute("client.key"),
    }
