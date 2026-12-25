"""ATT&CK coverage report and Navigator layer (FR-MIT-3)."""
from __future__ import annotations

from typing import Any

from .. import ATTACK_RELEASE
from ..features.families import ML_FAMILIES
from ..detect.scoring import FAMILY_TECHNIQUE, FEATURE_TECHNIQUE
from .attack import AttackDB

ANALYTIC_TECHNIQUES = ["T1110", "T1078", "T1204.002", "T1059", "T1071.004", "T1048", "T1557", "T1584.002",
                       "T1568.002", "T1046", "T1018", "T1071", "T1573", "T1041", "T1567.002", "T1021", "T1570",
                       "T1040", "T1571", "T1098.001", "T1530", "T1580", "T1526", "T1698", "T1685.007"]


def coverage(attack: AttackDB, rules: list, correlations: list, detections: list | None = None,
             guidance: dict[str, Any] | None = None) -> dict[str, Any]:
    sources: dict[str, set[str]] = {}
    n_rules: dict[str, int] = {}

    def add(tid: str, src: str) -> None:
        r = attack.resolve(tid)
        if r:
            sources.setdefault(r, set()).add(src)

    for r in rules:
        if r.generate:
            for t in r.techniques:
                add(t, "sigma")
                n_rules[t] = n_rules.get(t, 0) + 1
    for c in correlations:
        for t in c.techniques:
            add(t, "correlation")
            n_rules[t] = n_rules.get(t, 0) + 1
    for t in ANALYTIC_TECHNIQUES:
        add(t, "analytic")
    for fam in ML_FAMILIES:
        for t in FAMILY_TECHNIQUE.get(fam, []):
            add(t, "ml")
    for (_, _), ts in FEATURE_TECHNIQUE.items():
        for t in ts:
            add(t, "ml")
    fired: dict[str, int] = {}
    for d in detections or []:
        for t in d.techniques:
            r = attack.resolve(t)
            if r:
                fired[r] = fired.get(r, 0) + 1
    by_tactic: dict[str, list[dict[str, Any]]] = {t["shortname"]: [] for t in attack.tactics}
    for tid, srcs in sorted(sources.items()):
        for tac in attack.tactics_for(tid):
            by_tactic.setdefault(tac, []).append({"id": tid, "name": attack.technique_name(tid),
                                                  "sources": sorted(srcs), "fired": fired.get(tid, 0)})
    advice = (guidance or {}).get("techniques", {})
    techniques = []
    for tid, info in attack.techniques.items():
        status = ("fired" if tid in fired else "covered" if tid in sources else
                  "outside" if info["platforms"] == ["PRE"] else "guidance" if tid in advice else "open")
        techniques.append({"id": tid, "name": info["name"], "sub": info["sub"], "tactics": info["tactics"], "status": status,
                           "rules": n_rules.get(tid, 0), "sources": sorted(sources.get(tid, ())), "fired": fired.get(tid, 0)})
    return {"release": attack.release, "covered_techniques": len(sources), "fired_techniques": len(fired),
            "total_techniques": len(techniques), "by_tactic": by_tactic, "fired": fired, "techniques": techniques,
            "tactics": [{"id": t["shortname"], "name": t["name"]} for t in attack.tactics]}


def navigator_layer(attack: AttackDB, cov: dict[str, Any], name: str = "ALA coverage") -> dict[str, Any]:
    techniques = []
    for tac, items in cov["by_tactic"].items():
        for it in items:
            techniques.append({"techniqueID": it["id"], "tactic": tac, "score": min(100, 50 + 10 * it["fired"]),
                               "color": "#e8524a" if it["fired"] else "#5aa469",
                               "comment": f"sources: {', '.join(it['sources'])}; fired {it['fired']}x",
                               "enabled": True})
    return {"name": name, "versions": {"attack": ATTACK_RELEASE.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack", "description": "Techniques with ALA detections (green) and techniques that "
            "fired (red).", "techniques": techniques, "gradient": {"colors": ["#5aa469", "#e8524a"],
                                                                   "minValue": 0, "maxValue": 100}}
