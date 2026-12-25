"""JSON helpers: canonical encoding (for signatures and hashes) and size-limited loading."""
from __future__ import annotations

import base64
import json
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from .timeutil import to_iso

DEFAULT_MAX_BYTES = 8 * 1024 * 1024


def _default(o: Any) -> Any:
    if isinstance(o, datetime):
        return to_iso(o)
    if isinstance(o, date):
        return o.isoformat()
    if isinstance(o, (set, frozenset)):
        return sorted(o, key=str)
    if isinstance(o, (bytes, bytearray)):
        return base64.b64encode(bytes(o)).decode()
    if isinstance(o, Decimal):
        return float(o)
    if hasattr(o, "to_dict"):
        return o.to_dict()
    if hasattr(o, "tolist"):  # numpy arrays and scalars
        return o.tolist()
    return str(o)


def dumps(obj: Any, **kw: Any) -> str:
    return json.dumps(obj, default=_default, ensure_ascii=False, **kw)


def canonical_json(obj: Any) -> str:
    """Deterministic encoding used for hashing, signing and the audit chain."""
    return json.dumps(obj, default=_default, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def safe_loads(data: str | bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """``json.loads`` with a size cap and protection against pathological nesting."""
    if isinstance(data, (bytes, bytearray)):
        if len(data) > max_bytes:
            raise ValueError(f"JSON document larger than {max_bytes} bytes")
        data = bytes(data).decode("utf-8", errors="replace")
    elif len(data) > max_bytes:
        raise ValueError(f"JSON document larger than {max_bytes} bytes")
    try:
        return json.loads(data)
    except RecursionError as exc:  # deeply nested input is an attack, not a log
        raise ValueError("JSON nesting too deep") from exc


def to_jsonable(obj: Any) -> Any:
    return json.loads(dumps(obj))
