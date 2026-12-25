"""Stateless detectors run in the normalise stage.

* External alerts (Suricata, Snort, Zeek notices, Wazuh, GuardDuty, CEF) become RuleHits so
  IDS/IPS findings join ALA's own detections in one incident and one graph.
* Prompt-injection text inside log fields is flagged (ATT&CK v20 T1698 Indirect Prompt
  Injection, T1685.007 Impair Autonomous Defenses): attackers can plant instructions in
  user agents, usernames or DNS names hoping an AI assistant obeys them.
"""
from __future__ import annotations

from ..features.families import default_family_for
from ..mitre.attack import AttackDB
from ..schema.event import event_id, get
from ..schema.models import RuleHit
from ..security.injection import find_strong

IDS_CATEGORY_TECHNIQUES = {
    "a network trojan was detected": ["T1071"], "malware command and control activity detected": ["T1071"],
    "attempted administrator privilege gain": ["T1068"], "attempted user privilege gain": ["T1068"],
    "successful administrator privilege gain": ["T1068"], "web application attack": ["T1190"],
    "detection of a network scan": ["T1046"], "attempted information leak": ["T1046"],
    "exploit kit activity detected": ["T1189"], "attempted denial of service": ["T1498"],
    "denial of service": ["T1498"], "executable code was detected": ["T1105"], "spyware": ["T1071"],
    "command and control": ["T1071"], "attempted-user": ["T1078"], "attempted-admin": ["T1068"],
}


def level_for_score(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "informational"


def external_hit(ev: dict, attack: AttackDB) -> RuleHit | None:
    ea = get(ev, "ala.external_alert")
    if not ea:
        return None
    techs, tacs = attack.normalize(ea.get("techniques") or [], ea.get("tactics") or [])
    if not techs:
        cat = str(ea.get("category") or "").lower()
        fallback = IDS_CATEGORY_TECHNIQUES.get(cat) or next(
            (v for k, v in IDS_CATEGORY_TECHNIQUES.items() if k in cat), [])
        techs, tacs2 = attack.normalize(fallback, [])
        tacs = tacs or tacs2
    score = int(ea.get("score") or 50)
    src = get(ev, "source.ip")
    fam, etype, evalue = ("ids", "ip", str(src)) if src else default_family_for(ev)
    conditions = [{"selection": "external", "field": "rule.name", "op": "equals", "expected": ea.get("name"),
                   "actual": ea.get("name")}]
    if ea.get("category"):
        conditions.append({"selection": "external", "field": "rule.category", "op": "equals",
                           "expected": ea.get("category"), "actual": ea.get("category")})
    if ea.get("action"):
        conditions.append({"selection": "external", "field": "action", "op": "equals", "expected": ea.get("action"),
                           "actual": ea.get("action")})
    return RuleHit(rule_id=f"{ea.get('source')}:{ea.get('id')}", title=f"{str(ea.get('source')).upper()}: "
                   f"{ea.get('name')}", level=level_for_score(score), source="ids", family=fam, techniques=techs,
                   tactics=tacs, conditions=conditions, event_ids=[event_id(ev)], entity_type=etype,
                   entity_value=evalue, score=score, labels=[f"sensor:{ea.get('source')}"])


_FIELDS = ("message", "process.command_line", "user_agent.original", "url.original", "url.path", "user.name",
           "dns.question.name", "file.path", "powershell.file.script_block_text", "http.request.body.content")


def prompt_injection_hit(ev: dict) -> RuleHit | None:
    for f in _FIELDS:
        v = get(ev, f)
        if not isinstance(v, str) or len(v) < 12:
            continue
        found = find_strong(v[:8192])
        if found:
            fam, etype, evalue = default_family_for(ev)
            return RuleHit(rule_id="ala-an-llm-prompt-injection",
                           title="Text crafted to manipulate an AI assistant found in log data", level="medium",
                           source="analytic", family=fam, techniques=["T1698", "T1685.007"],
                           conditions=[{"selection": "analytic", "field": f, "op": "contains instruction-like text",
                                        "expected": "prompt-injection pattern", "actual": found[:120]}],
                           event_ids=[event_id(ev)], entity_type=etype, entity_value=evalue, score=50,
                           labels=["llm-prompt-injection"])
    return None
