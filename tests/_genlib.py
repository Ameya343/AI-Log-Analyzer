"""Shared helpers for the generated test suites: seed corpora and deterministic mutators.

Everything is seeded, so a failing case is reproducible from its test ID alone.
"""
from __future__ import annotations

import collections
import copy
import json
import math
import random
from functools import lru_cache
from pathlib import Path

import yaml

from ala.schema.event import get
from ala.util.net import parse_ip
from ala.util.timeutil import parse_time

SAMPLES = Path(__file__).resolve().parent / "data" / "samples"

# Values attackers (or broken collectors) put where a parser expects something else.
WEIRD = [None, 0, -1, 2 ** 70, 3.5, float("nan"), True, False, [], {}, [1, "a"], {"x": {"y": 1}}, "",
         "\x00\ud800", "A" * 5000, "1.2.3.4.5", "999.1.1.1", "2026-13-45T99:99:99Z", "-1", "65536",
         "<script>alert(1)</script>", "' OR 1=1 --", "${jndi:ldap://x/a}", "\r\nInjected: header"]


@lru_cache(maxsize=1)
def corpus() -> dict[str, list]:
    """Realistic records per source type: the simulator plus the hand-written sample library."""
    from ala.sim.generator import Simulator
    out: dict[str, list] = collections.defaultdict(list)
    for r in Simulator(seed=3, days=1).raw_records():
        out[r.source_type.lower()].append(r.payload)
    for entry in yaml.safe_load((SAMPLES / "manifest.yaml").read_text(encoding="utf-8")):
        lines = [ln for ln in (SAMPLES / entry["file"]).read_text(encoding="utf-8").splitlines() if ln.strip()]
        types = entry.get("source_types") or [entry["source_type"]]
        for i, ln in enumerate(lines):
            out[types[i % len(types)].lower()].append(ln)
    from cloud_samples import DEVICES
    from cloud_samples import SAMPLES as CLOUD
    for source_type, payload, *_ in [*CLOUD.values(), *DEVICES.values()]:
        out[source_type.lower()].append(payload)
    return dict(out)


def parser_classes() -> dict[type, str]:
    """One registered name per parser class (aliases share a class)."""
    from ala.parsers import _REGISTRY
    out: dict[type, str] = {}
    for name, cls in sorted(_REGISTRY.items()):
        out.setdefault(cls, name)
    return out


def seeds_for(cls: type) -> list:
    c = corpus()
    found = [p for n in cls.names for p in c.get(n.lower(), [])]
    return found or ['{"message": "hello"}', "plain text line"]


def _swap(obj, rng: random.Random):
    if isinstance(obj, dict) and obj:
        o = dict(obj)
        k = rng.choice(list(o))
        r = rng.random()
        if r < 0.45:
            o[k] = copy.deepcopy(rng.choice(WEIRD))
        elif r < 0.55:
            del o[k]
        else:
            o[k] = _swap(o[k], rng)
        return o
    if isinstance(obj, list) and obj:
        o = list(obj)
        i = rng.randrange(len(o))
        o[i] = _swap(o[i], rng)
        return o
    return copy.deepcopy(rng.choice(WEIRD))


def mutate(base, rng: random.Random):
    """Type-swap JSON structures; flip, truncate or splice bytes of text records."""
    payload = base
    if not isinstance(base, (dict, list)):
        try:
            payload = json.loads(base)
        except (TypeError, ValueError):
            payload = base
    if isinstance(payload, (dict, list)):
        payload = copy.deepcopy(payload)
        for _ in range(rng.randint(1, 4)):
            payload = _swap(payload, rng)
        return payload
    b = bytearray(str(payload), "utf-8")
    op = rng.random()
    if op < 0.4:
        for _ in range(rng.randint(1, 6)):
            if b:
                b[rng.randrange(len(b))] = rng.randrange(256)
    elif op < 0.7 and b:
        b = b[: rng.randrange(len(b))]
    else:
        junk = rng.choice(WEIRD)
        pos = rng.randint(0, len(b))
        b[pos:pos] = str(junk).encode("utf-8", "surrogatepass")
    return bytes(b)


# ------------------------------------------------------------------ event checks
STR_FIELDS = ["user.name", "user.domain", "user.target.name", "user.effective.name", "host.name", "process.name",
              "process.executable", "process.command_line", "process.parent.name", "process.parent.executable",
              "dns.question.name", "event.code", "event.action", "event.outcome", "network.transport",
              "ala.category", "cloud.account.id", "cloud.provider", "user_agent.original", "url.original",
              "file.path", "service.name", "group.name", "rule.name", "event.id"]
IP_FIELDS = ["source.ip", "destination.ip", "client.ip", "server.ip"]
PORT_FIELDS = ["source.port", "destination.port", "client.port", "server.port"]
INT_FIELDS = ["process.pid", "process.parent.pid", "event.severity"]
LIST_STR_FIELDS = ["event.category", "event.type", "related.ip", "related.user", "related.hosts"]


def well_formed(ev: dict) -> list[str]:
    problems = []
    ts = ev.get("@timestamp")
    if not isinstance(ts, str):
        problems.append(f"@timestamp {ts!r}")
    else:
        parse_time(ts)
    if get(ev, "ala.tenant") != "t":
        problems.append("tenant not taken from the connector")
    for f in STR_FIELDS:
        v = get(ev, f)
        if v is not None and not isinstance(v, str):
            problems.append(f"{f} is {type(v).__name__}: {str(v)[:40]!r}")
    for f in IP_FIELDS:
        v = get(ev, f)
        if v is not None and (not isinstance(v, str) or parse_ip(v) is None):
            problems.append(f"{f} not an IP: {str(v)[:40]!r}")
    for f in PORT_FIELDS:
        v = get(ev, f)
        if v is not None and (isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 65535):
            problems.append(f"{f} not a port: {v!r}")
    for f in INT_FIELDS:
        v = get(ev, f)
        if v is not None and (isinstance(v, bool) or not isinstance(v, int)):
            problems.append(f"{f} not an int: {v!r}")
    for f in LIST_STR_FIELDS:
        v = get(ev, f)
        if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
            problems.append(f"{f} not a list of strings: {str(v)[:40]!r}")
    for ip in get(ev, "related.ip") or []:
        if isinstance(ip, str) and parse_ip(ip) is None:
            problems.append(f"related.ip has non-IP {ip[:40]!r}")
    for v in _leaves(ev):
        if isinstance(v, float) and not math.isfinite(v):
            problems.append("non-finite number in event")
            break
    return problems


def _leaves(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _leaves(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _leaves(v)
    else:
        yield obj


def is_context_of_the_attacked(det, attacked):
    """Ordinary work of a person or machine that an attack touched, kept as context and not as an alert."""
    names = {str(v).lower() for d in attacked for k in ("user", "host", "cloud_identity") for v in (d.entities or {}).get(k, [])}
    return "context" in det.labels and str(det.entity_value).lower() in names
