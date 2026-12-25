"""RFC 6238 TOTP for multi-factor login, with replay protection."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote

import segno


def new_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret: str, step: int, digits: int = 6) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def now_step(t: float | None = None, period: int = 30) -> int:
    return int((time.time() if t is None else t) // period)


def verify(secret: str, code: str, *, t: float | None = None, window: int = 1,
           last_used_step: int | None = None) -> tuple[bool, int | None]:
    """Return ``(ok, matched_step)``. Codes from an already-used step are rejected (replay)."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return False, None
    current = now_step(t)
    for step in range(current - window, current + window + 1):
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(code_at(secret, step), code):
            return True, step
    return False, None


def provisioning_uri(secret: str, account: str, issuer: str = "ALA") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits=6&period=30")


def qr_image(uri: str) -> str:
    """The setup link as a QR code for Google Authenticator and similar apps: an SVG image in a ``data:`` URI.

    The link holds the secret key, so the image is drawn here and never by an online QR service. Black on white
    with the full quiet zone, because phones often fail to read inverted or tightly cropped codes.
    """
    return segno.make(uri, error="m", micro=False).svg_data_uri(border=4, dark="#000", light="#fff", omitsize=True)
