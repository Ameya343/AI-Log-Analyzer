"""ECS alert documents with embedded explanation, ATT&CK tags, pivots and a signature.

Shape follows the SRS example (section 13): standard ECS fields so every SIEM can index it,
plus ``ala.*`` carrying the explanation and evidence. ``ala.signature`` is an Ed25519
signature over the canonical document, verifiable with the tenant public key.
"""
from __future__ import annotations

import copy
from typing import Any

from .. import ATTACK_RELEASE
from ..mitre.attack import AttackDB
from ..schema.models import Detection, Incident
from ..security.crypto import KeyManager
from ..util.timeutil import parse_time, to_iso, utcnow


def _threat(attack: AttackDB, techniques: list[str], tactics: list[str]) -> dict[str, Any]:
    techs = [t for t in techniques if attack.resolve(t)]
    parents = list(dict.fromkeys(t.split(".")[0] for t in techs))
    subs = [t for t in techs if "." in t]
    out: dict[str, Any] = {"framework": "MITRE ATT&CK",
                           "tactic": {"id": [attack.tactic_id(t) for t in tactics if attack.tactic_id(t)],
                                      "name": [attack.tactic_name(t) for t in tactics]},
                           "technique": {"id": parents, "name": [attack.technique_name(t) for t in parents]}}
    if subs:
        out["technique"]["subtechnique"] = {"id": subs, "name": [attack.technique_name(t) for t in subs]}
    return out


def _cloud(summary: dict[str, Any]) -> dict[str, Any]:
    """Which cloud, account, region and service an alert is about, in ECS."""
    out: dict[str, Any] = {}
    if summary.get("cloud"):
        out["provider"] = summary["cloud"]
        if summary.get("cloud_account"):
            out["account"] = {"id": summary["cloud_account"]}
        if summary.get("cloud_region"):
            out["region"] = summary["cloud_region"]
        if summary.get("service"):
            out["service"] = {"name": summary["service"]}
    return out


def _first(entities: dict[str, list[str]], kind: str) -> str | None:
    vals = entities.get(kind) or []
    return vals[0] if vals else None


def detection_alert(det: Detection, attack: AttackDB, incident: Incident | None = None) -> dict[str, Any]:
    ents = det.entities or {}
    doc: dict[str, Any] = {
        "@timestamp": det.last_seen,
        "event": {"kind": "alert", "severity": det.score, "created": det.created_at, "ingested": to_iso(utcnow()),
                  "id": det.id,
                  "module": "ala", "dataset": "ala.alerts", "start": det.first_seen, "end": det.last_seen},
        "rule": {"id": det.rule_ids[0] if det.rule_ids else f"ala-ml-{det.family}", "name": det.title,
                 "ruleset": "ala"},
        "threat": _threat(attack, det.techniques, det.tactics),
        "message": (det.explanation or {}).get("summary", det.title),
        "related": {"ip": ents.get("ip", [])[:20], "user": ents.get("user", [])[:20],
                    "hosts": ents.get("host", [])[:20]},
        "ala": {
            "alert": True, "type": "detection", "tenant": det.tenant, "detection_id": det.id,
            "incident_id": det.incident_id, "score": det.score, "severity": det.severity,
            "entity": {"type": det.entity_type, "value": det.entity_value}, "family": det.family,
            "count": det.count, "components": det.components, "labels": det.labels,
            "explanation": det.explanation, "evidence_event_ids": det.event_ids[:50], "pivots": det.pivots,
            "model": det.model, "attack_release": ATTACK_RELEASE, "status": det.status,
        },
    }
    by = next((r["credit"] for r in (det.explanation or {}).get("rule_reasons", []) if r.get("credit")), None)
    if by:                              # ECS has fields for exactly this
        doc["rule"].update(author=[by["author"]], license=by["license"], reference=by["url"])
    seen = next((e for e in reversed(det.evidence) if e.get("cloud")), det.evidence[-1] if det.evidence else {})
    if seen.get("action"):
        doc["event"]["action"] = seen["action"]
    cloud = _cloud(seen)
    if cloud:
        doc["cloud"] = cloud
    if incident is not None:
        doc["ala"]["incident"] = {"id": incident.id, "score": incident.score, "severity": incident.severity,
                                  "title": incident.title}
    for kind, path in (("host", "host"), ("user", "user")):
        v = _first(ents, kind)
        if v:
            doc[path] = {"name": v}
    ip = _first(ents, "ip")
    if ip:
        doc["source"] = {"ip": ip}
    return doc


def incident_alert(inc: Incident, attack: AttackDB) -> dict[str, Any]:
    ents = inc.entities or {}
    return {
        "@timestamp": inc.last_seen,
        "event": {"kind": "alert", "severity": inc.score, "created": inc.created_at, "ingested": to_iso(utcnow()),
                  "id": inc.id, "module": "ala",
                  "dataset": "ala.incidents", "start": inc.first_seen, "end": inc.last_seen},
        "rule": {"id": "ala-incident", "name": inc.title, "ruleset": "ala"},
        "threat": _threat(attack, inc.techniques, inc.tactics),
        "message": inc.summary or inc.title,
        "related": {"ip": ents.get("ip", [])[:30], "user": ents.get("user", [])[:30],
                    "hosts": ents.get("host", [])[:30]},
        "ala": {"alert": True, "type": "incident", "tenant": inc.tenant, "incident_id": inc.id, "score": inc.score,
                "severity": inc.severity, "detection_ids": inc.detection_ids[:200], "stage_order": inc.stage_order,
                "score_breakdown": inc.score_breakdown, "explanation": inc.explanation, "status": inc.status,
                "breach": inc.breach, "attack_release": ATTACK_RELEASE},
    }


def sign_alert(doc: dict[str, Any], keys: KeyManager) -> dict[str, Any]:
    tenant = doc["ala"]["tenant"]
    body = copy.deepcopy(doc)
    body["ala"].pop("signature", None)
    doc["ala"]["signature"] = keys.sign(tenant, body)
    return doc


def verify_alert(doc: dict[str, Any], keys: KeyManager) -> bool:
    body = copy.deepcopy(doc)
    sig = body.get("ala", {}).pop("signature", None)
    return keys.verify(body["ala"]["tenant"], body, sig)


def own_alert_checker(ctx: Any) -> Any:
    """Tells ALA's own alerts, read back from a SIEM, from logs that merely claim to be one. A log that could
    pass itself off as an ALA alert would be skipped and so escape detection, hence the signature check."""
    def check(tenant: str, doc: dict[str, Any]) -> bool:
        ala = doc.get("ala") or {}
        if not isinstance(ala.get("tenant"), str):
            return False
        if not doc.get("compact"):                    # the short Wazuh line has no signature, only an ID
            try:
                if verify_alert(doc, ctx.keys):
                    return True
            except (KeyError, TypeError, ValueError, AttributeError):
                return False
            if ctx.settings.security.sign_alerts:
                return False
        did, iid = ala.get("detection_id"), ala.get("incident_id")       # not signed: is it one we made?
        return bool((isinstance(did, str) and ctx.store.get_detection(tenant, did))
                    or (isinstance(iid, str) and ctx.store.get_incident(tenant, iid)))
    return check


def doc_id(doc: dict[str, Any]) -> str:
    return str(doc["event"]["id"])


def epoch(doc: dict[str, Any]) -> float:
    return parse_time(doc["@timestamp"]).timestamp()
