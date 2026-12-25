"""Parser contract.

A parser turns one :class:`RawRecord` into zero or more ECS events. Parsers may keep state
(auditd groups multi-line records, Zeek TSV remembers its header), so the normaliser keeps
one parser instance per (tenant, source).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar

from ..schema.event import Event, new_event
from ..util.errors import ParseError
from ..util.jsonutil import safe_loads
from ..util.timeutil import parse_time, tz_offset, utcnow

MAX_RECORD_BYTES = 1024 * 1024  # one log record larger than 1 MiB is rejected (quarantined)


def as_dict(value: Any) -> dict:
    """The value if it is a JSON object, else an empty one (fields from logs can have any type)."""
    return value if isinstance(value, dict) else {}


def as_text(value: Any) -> str | None:
    """Strings as-is, numbers as text, anything else (objects, lists, booleans) as missing."""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return str(value)
    return None


def to_float(value: Any, default: float | None = None) -> float | None:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else default
    if isinstance(value, str):
        try:
            f = float(value.strip())
        except ValueError:
            return default
        return f if math.isfinite(f) else default
    return default


def to_int(value: Any, default: int | None = None) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    f = to_float(value)
    return int(f) if f is not None and abs(f) < 2 ** 63 else default


# A shipper that signs in with an ingest token has parsed the line itself and may name its Sigma log source.
SHIPPER_FIELDS = frozenset({"product", "service", "category", "auth_method", "privileged_group", "audit_service",
                            "raw_event_id"})


def strip_reserved(doc: dict[str, Any], origin: str | None) -> dict[str, Any]:
    """Remove ALA's own fields from a record that ALA did not make itself."""
    if origin == "internal":
        return doc
    keep = SHIPPER_FIELDS if origin == "shipper" else frozenset()
    out = {k: v for k, v in doc.items() if k != "ala" and not str(k).startswith("ala.")}
    ala = doc.get("ala")
    if keep and isinstance(ala, dict):
        kept = {k: v for k, v in ala.items() if k in keep and (v is None or isinstance(v, (str, bool, int)))}
        if kept:
            out["ala"] = kept
    if origin != "shipper":
        out.pop("_id", None)            # the event ID comes from the source system, not from the log's own text
    return out


class SkipRecord(Exception):
    """The record is valid but carries nothing to analyse (headers, stats, heartbeats)."""


@dataclass
class RawRecord:
    tenant: str
    source_id: str
    source_type: str
    payload: Any
    received_at: datetime | None = None
    raw_event_id: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    checkpoint: Any = None

    def text(self) -> str:
        p = self.payload
        if isinstance(p, (bytes, bytearray)):
            if len(p) > MAX_RECORD_BYTES:
                raise ParseError("record too large")
            return bytes(p).decode("utf-8", errors="replace")
        if isinstance(p, str):
            if len(p) > MAX_RECORD_BYTES:
                raise ParseError("record too large")
            return p
        raise ParseError(f"expected text payload, got {type(p).__name__}")

    def json(self) -> Any:
        p = self.payload
        if isinstance(p, (dict, list)):
            return p
        try:
            return safe_loads(self.text(), max_bytes=MAX_RECORD_BYTES)
        except ValueError as exc:
            raise ParseError(f"invalid JSON: {exc}") from exc

    def to_dict(self) -> dict[str, Any]:
        return {"tenant": self.tenant, "source_id": self.source_id, "source_type": self.source_type,
                "payload": self.payload if not isinstance(self.payload, (bytes, bytearray))
                else bytes(self.payload).decode("utf-8", "replace"),
                "raw_event_id": self.raw_event_id, "meta": self.meta, "checkpoint": self.checkpoint}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RawRecord":
        return cls(tenant=d["tenant"], source_id=d["source_id"], source_type=d["source_type"],
                   payload=d["payload"], raw_event_id=d.get("raw_event_id"), meta=d.get("meta") or {},
                   checkpoint=d.get("checkpoint"))


class Parser:
    names: ClassVar[tuple[str, ...]] = ()

    def parse(self, rec: RawRecord) -> list[Event]:
        raise NotImplementedError

    def flush(self) -> list[Event]:
        return []

    # helpers ----------------------------------------------------------------
    @staticmethod
    def make(rec: RawRecord, ts_value: Any, *, original: Any = None, raw_event_id: Any = None,
             product: str | None = None, service: str | None = None, category: str | None = None,
             kind: str = "event") -> Event:
        ts = parse_time(ts_value) if ts_value not in (None, "") else (rec.received_at or utcnow())
        ev = new_event(tenant=rec.tenant, source_id=rec.source_id, source_type=rec.source_type, ts=ts,
                       original=original if original is not None else (rec.payload if isinstance(rec.payload, str)
                                                                          else None),
                       raw_event_id=raw_event_id or rec.raw_event_id, product=product, service=service,
                       category=category, kind=kind)
        off = tz_offset(ts_value) if isinstance(ts_value, str) else None
        if off and off != "+00:00":
            ev["event"]["timezone"] = off
        if rec.meta.get("observer"):
            ev["observer"] = {"name": rec.meta["observer"]}
        return ev
