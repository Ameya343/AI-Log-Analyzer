"""Pivot links that take the analyst from an alert straight into Wireshark or their SIEM."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from ..explain.builder import leading
from ..util.net import norm_ip
from ..util.timeutil import parse_time, to_iso


def _q(v: Any) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"')


def _addr(ip: str) -> str:
    return f"{'ipv6' if ':' in ip else 'ip'}.addr == {ip}"


def wireshark_filter(evidence: list[dict]) -> str | None:
    clauses = []
    for e in evidence[:5]:
        parts = []
        src, dst = norm_ip(e.get("src_ip")), norm_ip(e.get("dst_ip"))
        if src and dst:                                     # no packet has an IPv4 and an IPv6 address at once
            parts.append(f"({_addr(src)} {'&&' if (':' in src) == (':' in dst) else '||'} {_addr(dst)})")
        elif src or dst:
            parts.append(_addr(src or dst))
        port = e.get("dst_port")
        if port and parts:
            parts.append(f"(tcp.port == {int(port)} || udp.port == {int(port)})")
        if e.get("dns"):
            parts.append(f'dns.qry.name contains "{_q(e["dns"])}"')
        if parts:
            clause = " && ".join(parts)
            if clause not in clauses:
                clauses.append(clause)
    if not clauses:
        return None
    return " || ".join(f"({c})" for c in clauses)


def siem_queries(entity_type: str, entity_value: str, first_seen: str, last_seen: str,
                 evidence: list[dict]) -> dict[str, str]:
    """Queries to paste into the search bar of each SIEM, from 15 minutes before the first event to 15 after the last."""
    try:
        a, z = parse_time(first_seen) - timedelta(minutes=15), parse_time(last_seen) + timedelta(minutes=15)
        start, end = to_iso(a), to_iso(z)
        # Splunk documents month/day/year in the user's time zone, or UNIX time, but no ISO times
        spl_time = f" earliest={int(a.timestamp())} latest={int(z.timestamp()) + 1}"
    except ValueError:
        start, end, spl_time = first_seen, last_seen, ""
    v = _q(entity_value)
    spl_field = {"ip": "src_ip", "user": "user", "host": "host", "domain": "query"}.get(entity_type, "host")
    ecs_field = {"ip": "source.ip", "user": "user.name", "host": "host.name",
                 "domain": "dns.question.registered_domain"}.get(entity_type, "host.name")
    # Wazuh keeps a domain in a different field for every source, so it is searched for as text
    wazuh_field = {"ip": "data.srcip:", "user": "data.dstuser:", "domain": ""}.get(entity_type, "agent.name:")
    raw_ids = list(dict.fromkeys(e["raw_event_id"] for e in evidence if e.get("raw_event_id")))[:10]
    q = {"splunk": f'index=* ({spl_field}="{v}" OR "{v}"){spl_time}',
         "elastic_kql": f'{ecs_field}:"{v}" and @timestamp >= "{start}" and @timestamp <= "{end}"',
         "esql": f'FROM logs-* | WHERE {ecs_field} == "{v}" AND @timestamp >= "{start}" AND @timestamp <= "{end}"',
         "wazuh": f'{wazuh_field}"{v}"'}
    if raw_ids:
        q["source_event_ids"] = ", ".join(str(r) for r in raw_ids)
    return q


def build_pivots(entity_type: str, entity_value: str, first_seen: str, last_seen: str,
                 evidence: list[dict]) -> dict[str, Any]:
    out: dict[str, Any] = {"siem": siem_queries(entity_type, entity_value, first_seen, last_seen, evidence)}
    wf = wireshark_filter(evidence)
    if wf:
        out["wireshark_filter"] = wf
    return out


def incident_pivots(detections: list[Any]) -> dict[str, Any]:
    """The same for a whole incident: the entity of its leading alert, over the time of all its alerts."""
    if not detections:
        return {}
    best = leading(detections)
    return build_pivots(best.entity_type, best.entity_value, min(d.first_seen for d in detections),
                        max(d.last_seen for d in detections), [e for d in detections for e in d.evidence])
