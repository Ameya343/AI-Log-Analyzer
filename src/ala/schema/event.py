"""ECS event helpers.

Events are plain nested dicts in Elastic Common Schema layout. ALA-specific metadata
lives under ``ala.*`` (tenant, source, product/category/service for rule dispatch,
resolved entities). The original log line is kept in ``event.original`` and the
source system's own event ID in ``ala.raw_event_id`` (FR-NRM-2).
"""
from __future__ import annotations

import math
from datetime import datetime
from functools import lru_cache
from typing import Any, Iterable

from ..util.ids import stable_id
from ..util.jsonutil import canonical_json
from ..util.net import norm_ip, parse_ip
from ..util.text import scrub_surrogates
from ..util.timeutil import to_iso, utcnow

Event = dict

MAX_ORIGINAL = 16384  # keep raw messages bounded


@lru_cache(maxsize=4096)
def _split(path: str) -> tuple[str, ...]:
    return tuple(path.split("."))


def get(doc: Any, path: str, default: Any = None) -> Any:
    """Dotted lookup that also understands literal dotted keys (``{"id.orig_h": ...}``)."""
    if not isinstance(doc, dict):
        return default
    cur: Any = doc
    for part in _split(path):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            break
    else:
        return cur
    return _get_slow(doc, _split(path), default)


def _get_slow(doc: dict, parts: tuple[str, ...], default: Any) -> Any:
    """Fallback for documents with literal dotted keys (Zeek ``id.orig_h``, flattened exports)."""
    cur: Any = doc
    i = 0
    n = len(parts)
    while i < n:
        if not isinstance(cur, dict):
            return default
        for j in range(n, i, -1):
            key = parts[i] if j == i + 1 else ".".join(parts[i:j])
            if key in cur:
                cur = cur[key]
                i = j
                break
        else:
            return default
    return cur


def set_path(doc: dict, path: str, value: Any) -> None:
    parts = path.split(".")
    cur = doc
    for p in parts[:-1]:
        nxt = cur.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[p] = nxt
        cur = nxt
    cur[parts[-1]] = value


def set_if(doc: dict, path: str, value: Any) -> None:
    """Set only meaningful values (skip None, empty strings and ``-`` placeholders)."""
    if value is None:
        return
    if isinstance(value, str):
        value = value.strip()
        if value in ("", "-", "N/A", "n/a", "(null)", "%%1793"):
            return
    set_path(doc, path, value)


def add_unique(doc: dict, path: str, value: Any) -> None:
    if value is None or value == "":
        return
    cur = get(doc, path)
    if cur is None:
        set_path(doc, path, [value])
    elif isinstance(cur, list):
        if value not in cur:
            cur.append(value)
    elif cur != value:
        set_path(doc, path, [cur, value])


def add_related(doc: dict, kind: str, value: Any) -> None:
    if kind == "ip":
        value = norm_ip(value)
    if value:
        add_unique(doc, f"related.{kind}", value)


def failed_logon(ev: Event) -> bool:
    return get(ev, "event.outcome") == "failure" and "authentication" in as_list(get(ev, "event.category"))


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def flatten(doc: dict, prefix: str = "", out: dict | None = None) -> dict:
    out = {} if out is None else out
    for k, v in doc.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            flatten(v, key, out)
        else:
            out[key] = v
    return out


def compact(doc: Any) -> Any:
    if isinstance(doc, dict):
        res = {}
        for k, v in doc.items():
            cv = compact(v)
            if cv is None or cv == {} or cv == [] or cv == "":
                continue
            res[k] = cv
        return res
    if isinstance(doc, list):
        return [compact(x) for x in doc if x is not None]
    return doc


def new_event(*, tenant: str, source_id: str, source_type: str, ts: datetime,
              original: str | None = None, raw_event_id: Any = None, product: str | None = None,
              service: str | None = None, category: str | None = None, kind: str = "event") -> Event:
    ev: Event = {
        "@timestamp": to_iso(ts),
        "event": {"kind": kind},
        "ala": {"tenant": tenant, "source": {"id": source_id, "type": source_type}},
    }
    if original is not None:
        text = original if isinstance(original, str) else canonical_json(original)
        ev["event"]["original"] = text[:MAX_ORIGINAL]
        if len(text) > MAX_ORIGINAL:
            ev["ala"]["truncated"] = True
    if raw_event_id not in (None, ""):
        ev["ala"]["raw_event_id"] = str(raw_event_id)
    if product:
        ev["ala"]["product"] = product
    if service:
        ev["ala"]["service"] = service
    if category:
        ev["ala"]["category"] = category
    return ev


# Core ECS fields the rest of ALA relies on. Parsers see attacker-influenced input, so the types are
# enforced once here rather than trusted: a dict where a user name should be would otherwise break
# storage of the whole batch, rules, the graph and the UI.
STR_FIELDS = ("user.name", "user.domain", "user.id", "user.target.name", "user.effective.name", "host.name",
              "host.hostname", "process.name", "process.executable", "process.command_line", "process.parent.name",
              "process.parent.executable", "process.parent.command_line", "dns.question.name", "event.code",
              "event.action", "event.outcome", "event.reason", "network.transport", "network.protocol",
              "network.direction", "ala.category", "cloud.account.id", "cloud.provider", "cloud.region",
              "user_agent.original", "url.original", "url.domain", "url.path", "file.path", "file.name",
              "service.name", "group.name", "rule.name", "rule.id", "destination.domain", "source.domain",
              "agent.name", "observer.name")
IP_FIELDS = ("source.ip", "destination.ip", "client.ip", "server.ip")
PORT_FIELDS = ("source.port", "destination.port", "client.port", "server.port")
INT_FIELDS = ("process.pid", "process.parent.pid", "event.severity", "source.bytes", "destination.bytes",
              "network.bytes", "network.packets", "http.response.status_code")
LIST_STR_FIELDS = ("event.category", "event.type", "host.ip")


def _delete(doc: dict, path: str) -> None:
    parts = path.split(".")
    cur: Any = doc
    for p in parts[:-1]:
        cur = cur.get(p) if isinstance(cur, dict) else None
        if cur is None:
            return
    if isinstance(cur, dict):
        cur.pop(parts[-1], None)


def _as_int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and math.isfinite(v) and v.is_integer():
        return int(v)
    if isinstance(v, str) and v.strip().lstrip("-").isdigit() and len(v.strip()) <= 20:
        return int(v.strip())
    return None


def _scrub(obj: Any) -> Any:
    """Values no store or JSON consumer accepts: NaN/Infinity become null, lone surrogates become U+FFFD."""
    if isinstance(obj, str):
        return scrub_surrogates(obj)
    if isinstance(obj, float) and not math.isfinite(obj):
        return None
    if isinstance(obj, dict):
        for k, v in list(obj.items()):
            if isinstance(v, (dict, list, str, float)):
                obj[k] = _scrub(v)
            if isinstance(k, str) and scrub_surrogates(k) is not k:
                obj[scrub_surrogates(k)] = obj.pop(k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list, str, float)):
                obj[i] = _scrub(v)
    return obj


def enforce_schema(ev: Event) -> list[str]:
    """Coerce or drop core fields with the wrong type; returns the dropped paths (kept in ``ala.schema_dropped``)."""
    dropped: list[str] = []
    for path in STR_FIELDS:
        v = get(ev, path)
        if v is None or isinstance(v, str):
            continue
        if (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, float) and math.isfinite(v)):
            set_path(ev, path, str(v))                     # event.code 4625 -> "4625"
        else:
            _delete(ev, path)
            dropped.append(path)
    for path in IP_FIELDS:
        v = get(ev, path)
        if v is not None and (not isinstance(v, str) or parse_ip(v) is None):
            _delete(ev, path)
            dropped.append(path)
    for path in PORT_FIELDS:
        v = get(ev, path)
        if v is None:
            continue
        n = _as_int(v)
        if n is None or not 0 <= n <= 65535:
            _delete(ev, path)
            dropped.append(path)
        elif n is not v:
            set_path(ev, path, n)
    for path in INT_FIELDS:
        v = get(ev, path)
        if v is None:
            continue
        n = _as_int(v)
        if n is None:
            _delete(ev, path)
            dropped.append(path)
        elif n is not v:
            set_path(ev, path, n)
    for path in LIST_STR_FIELDS:
        v = get(ev, path)
        if v is None:
            continue
        items = v if isinstance(v, list) else [v]
        clean = [x if isinstance(x, str) else str(x) for x in items
                 if isinstance(x, str) or (isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x))]
        if path == "host.ip":
            clean = [x for x in clean if parse_ip(x) is not None]
        if clean != v:
            if clean:
                set_path(ev, path, clean)
            else:
                _delete(ev, path)
            dropped.append(path)
    _scrub(ev)
    if dropped:
        ev.setdefault("ala", {})["schema_dropped"] = sorted(set(dropped))
    return dropped


# (product, service) whose own event IDs are unique across the whole vendor
VENDOR_WIDE_IDS = {("aws", "cloudtrail"): "aws", ("aws", "guardduty"): "aws-finding", ("aws", "securityhub"): "aws-finding",
                   ("azure", "signinlogs"): "entra", ("azure", "auditlogs"): "entra", ("azure", "riskdetection"): "entra",
                   ("azure", "activitylogs"): "azure", ("azure", "defender"): "defender", ("gcp", "gcp.audit"): "gcp",
                   ("okta", "okta"): "okta", ("oci", "audit"): "oci", ("alibaba", "actiontrail"): "alibaba",
                   **{("m365", s): "m365" for s in ("audit", "exchange", "threat_management")}}


def finalize(ev: Event, *, ingested: datetime | None = None) -> Event:
    """Enforce the core schema, assign the idempotent event ID and ingest time; fill ``related.*``."""
    enforce_schema(ev)
    ala = ev.setdefault("ala", {})
    raw_id = ala.get("raw_event_id")
    basis = raw_id if raw_id else (get(ev, "event.original") or canonical_json(
        {k: v for k, v in ev.items() if k != "ala"}))
    vendor = VENDOR_WIDE_IDS.get((str(ala.get("product")), str(ala.get("service")))) if raw_id else None
    if vendor:                  # the same event fetched by two routes (say, directly and from Splunk) stays one event
        ala["vendor_id"] = True
    ev.setdefault("event", {})["id"] = stable_id(
        ala.get("tenant"), vendor or ala.get("source", {}).get("id"), ev.get("@timestamp") if not raw_id else "", basis,
        prefix="evt-", length=20)
    ev["event"].setdefault("ingested", to_iso(ingested or utcnow()))
    for path in ("source.ip", "destination.ip", "host.ip", "client.ip", "server.ip"):
        for ip in as_list(get(ev, path)):
            add_related(ev, "ip", ip)
    for path in ("user.name", "user.target.name", "user.effective.name"):
        v = get(ev, path)
        if v and isinstance(v, str):
            add_related(ev, "user", v)
    for path in ("host.name", "destination.domain", "source.domain"):
        v = get(ev, path)
        if v and isinstance(v, str):
            add_related(ev, "hosts", v)
    return ev


def event_id(ev: Event) -> str:
    return get(ev, "event.id", "")


def tenant_of(ev: Event) -> str:
    return get(ev, "ala.tenant", "default")


def summary(ev: Event, max_len: int = 240) -> dict[str, Any]:
    """Compact view of an event carried inside detections (keeps alerts small)."""
    out: dict[str, Any] = {"id": event_id(ev), "ts": ev.get("@timestamp")}
    for key, path in (("action", "event.action"), ("category", "event.category"), ("outcome", "event.outcome"),
                      ("code", "event.code"), ("host", "host.name"), ("user", "user.name"),
                      ("src_ip", "source.ip"), ("dst_ip", "destination.ip"), ("dst_port", "destination.port"),
                      ("process", "process.executable"), ("command_line", "process.command_line"),
                      ("parent", "process.parent.executable"), ("dns", "dns.question.name"),
                      ("cloud", "cloud.provider"), ("source_type", "ala.source.type"),
                      ("raw_event_id", "ala.raw_event_id"), ("message", "message")):
        v = get(ev, path)
        if v not in (None, "", []):
            out[key] = v[:max_len] if isinstance(v, str) else v
    if "cloud" in out:                                    # which part of which cloud
        for key, paths in (("cloud_account", ("cloud.account.id", "cloud.project.id")), ("cloud_region", ("cloud.region",)),
                           ("service", ("event.provider", "event.dataset"))):
            v = next((x for x in (get(ev, p) for p in paths) if isinstance(x, str) and x), None)
            if v:
                out[key] = v[:max_len]
    return out


def iter_entity_values(ev: Event) -> Iterable[tuple[str, str]]:
    ents = get(ev, "ala.entities") or {}
    for etype, values in ents.items():
        for v in as_list(values):
            yield etype, v
