"""The index template for ALA's alert documents. ``integrations/elastic`` and ``integrations/opensearch`` hold the same
template as a file, for people who set up their SIEM by hand (a test keeps them equal)."""
from __future__ import annotations

from typing import Any

_K: dict[str, Any] = {"type": "keyword"}
_DATE = {"type": "date"}
_IP = {"type": "ip", "ignore_malformed": True}
_OFF = {"type": "object", "enabled": False}


def _obj(**props: Any) -> dict[str, Any]:
    return {"properties": props}


def index_template(lifecycle: bool) -> dict[str, Any]:
    """``lifecycle``: attach the Elasticsearch ILM policy (OpenSearch attaches its own policy by index pattern)."""
    named = _obj(id=_K, name=_K)
    settings: dict[str, Any] = {"index.number_of_shards": 1, "index.mapping.total_fields.limit": 1000}
    if lifecycle:
        settings["index.lifecycle.name"] = "ala-alerts"
    return {
        "index_patterns": ["ala-alerts-*"], "priority": 200,
        "_meta": {"description": "ALA signed alerts and incidents (ECS). Unknown fields stay in _source but are not indexed."},
        "template": {"settings": settings, "mappings": {"dynamic": False, "properties": {
            "@timestamp": _DATE, "message": {"type": "text"},
            "event": _obj(kind=_K, severity={"type": "long"}, created=_DATE, ingested=_DATE, id=_K, module=_K, dataset=_K,
                          start=_DATE, end=_DATE, action=_K),
            "rule": _obj(id=_K, name={**_K, "fields": {"text": {"type": "text"}}}, ruleset=_K, author=_K, license=_K,
                         reference=_K),
            "threat": _obj(framework=_K, tactic=named, technique=_obj(id=_K, name=_K, subtechnique=named)),
            "related": _obj(ip=_IP, user=_K, hosts=_K), "host": _obj(name=_K), "user": _obj(name=_K), "source": _obj(ip=_IP),
            "cloud": _obj(provider=_K, account=_obj(id=_K), region=_K, service=_obj(name=_K)),
            "ala": _obj(
                alert={"type": "boolean"}, type=_K, tenant=_K, detection_id=_K, incident_id=_K, score={"type": "integer"},
                severity=_K, status=_K, family=_K, count={"type": "long"}, labels=_K, attack_release=_K,
                entity=_obj(type=_K, value=_K), evidence_event_ids=_K, detection_ids=_K,
                explanation=_obj(summary={"type": "text"}),
                incident=_obj(id=_K, score={"type": "integer"}, severity=_K, title=_K),
                signature={"type": "keyword", "index": False, "doc_values": False}, components=_OFF, pivots=_OFF, model=_OFF,
                stage_order=_OFF, score_breakdown=_OFF, breach=_OFF)}}}}
