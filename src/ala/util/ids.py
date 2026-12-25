"""Identifier helpers. Stable IDs make replays idempotent (FR-ING-4, idempotent SIEM writes)."""
from __future__ import annotations

import hashlib
import secrets


def stable_id(*parts: object, prefix: str = "", length: int = 24) -> str:
    joined = "\x1f".join("" if p is None else str(p) for p in parts)
    return f"{prefix}{hashlib.sha256(joined.encode('utf-8', 'surrogatepass')).hexdigest()[:length]}"


def random_id(prefix: str = "", nbytes: int = 12) -> str:
    return f"{prefix}{secrets.token_hex(nbytes)}"


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()
