"""Build the explanation attached to every alert and incident (FR-XAI-1..5).

* ML alerts: top SHAP contributions with direction and size, readable names, a sentence
* rule alerts: matched rule and its conditions (FR-XAI-4)
* both: evidence event IDs to open the raw logs (FR-XAI-5)
* incidents: contributions summed over detections and the detection that contributed most
"""
from __future__ import annotations

import math
from typing import Any

from ..schema.models import LEVEL_FLOOR
from .features_text import display_name, human_bytes, phrase, value_text

TOP_N = 5
# Words for what correlations count and group by, one and many. Any other field keeps its own name.
FIELD_WORDS = {
    **dict.fromkeys(("c-ip", "src_ip", "source.ip", "SourceIp", "IpAddress", "sourceIPAddress"), ("address", "addresses")),
    **dict.fromkeys(("user.name", "ala.user.canonical", "User", "TargetUserName", "SubjectUserName"), ("user", "users")),
    **dict.fromkeys(("host.name", "Computer", "ComputerName"), ("computer", "computers")),
    "url.domain": ("web site", "web sites"), "dns.question.registered_domain": ("domain", "domains"),
    "dns.answers": ("answer", "answers"), "cs-uri-stem": ("page", "pages"), "c-uri": ("web address", "web addresses"),
    "process.command_line": ("command", "commands"), "event.action": ("action", "actions"),
    "cloud.provider": ("cloud", "clouds")}
# the short names in web server logs; names such as CommandLine or url.path speak for themselves
WEB_WORDS = {"c-ip": "address", "cs-method": "request method", "cs-uri-stem": "page", "cs-uri-query": "query", "c-uri": "web address",
             "cs-user-agent": "user agent", "c-useragent": "user agent", "cs-referer": "referrer", "cs-referrer": "referrer",
             "cs-host": "web site", "cs-cookie": "cookie", "cs-username": "user", "sc-status": "status code"}
# what ALA's own behaviour rules measure (features/families.py)
MEASURES = {
    "failed_logins_src_5m": "failed sign-ins from this address in 5 minutes", "username": "user",
    "travel_speed_kmh": "speed needed between the two places in km/h", "distance_km": "distance between the two places in km",
    "countries": "country", "source.geo.country_iso_code": "country", "process.tree": "programs that started each other",
    "distinct_subdomains_10m": "different names looked up under this domain in 10 minutes",
    "subdomain_entropy": "randomness of these names", "longest_label": "characters in the longest part of a name",
    "dns.resolved_ip": "answer", "ttl_anomaly": "unusually short lifetime of the answer",
    "distinct_nx_domains_5m": "different domains looked up in 5 minutes that do not exist",
    "distinct_dst_ports_5m": "ports tried in 5 minutes", "distinct_dst_hosts_5m": "computers tried in 5 minutes",
    "beacon_score": "regularity of the connections (1 = like a clock)", "bytes_out_to_dst_1h": "data sent there in 1 hour",
    "internal_hosts_on_admin_ports_10m": "internal computers contacted on administration ports in 10 minutes",
    "dormant_days": "days without activity", "GetObject_1h": "files read from cloud storage in 1 hour",
    "distinct_denied_apis_10m": "different cloud calls refused in 10 minutes"}
SEEN = 200                                                  # how much of a long value a reason shows
OPS = {"startswith": "starts with", "endswith": "ends with", "cidr": "is in", "equals": "is", "gt": ">", "gte": ">=",
       "lt": "<", "lte": "<="}


def _fmt(v: Any) -> str:
    if isinstance(v, list):
        shown = ", ".join(_fmt(x) for x in v[:4])
        return f"[{shown}{', ...' if len(v) > 4 else ''}]" if len(v) > 1 else shown
    return str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)


def excerpt(value: Any, found: Any) -> Any:
    """A long value cut to the part around what the rule found in it; the event itself has all of it."""
    text = value if isinstance(value, str) else str(value) if isinstance(value, (dict, list)) else ""
    if len(text) <= SEEN:
        return value
    low = text.lower()
    places = [low.find(str(f).lower()) for f in (found if isinstance(found, list) else [found]) if f]
    a = max(0, min((p for p in places if p >= 0), default=0) - SEEN // 3)
    return ("…" if a else "") + text[a:a + SEEN] + ("…" if a + SEEN < len(text) else "")


def describe_measure(c: dict) -> str:
    """One condition of a behaviour rule: what was measured, and the limit."""
    words, op, exp, act = MEASURES.get(c["field"], c["field"]), c["op"], c.get("expected"), c.get("actual")
    if op == ">=":
        size = human_bytes if c["field"].startswith("bytes_") else _fmt
        return f"{words}: {size(act)} (limit {size(exp)})"
    if op == "not in baseline":
        return f"{words} {_fmt(act)} is new" + (f" (known: {_fmt(exp)})" if exp else "")
    if op == "changed":
        return f"{words} changed from {_fmt(exp)} to {_fmt(act)}" if exp else f"{words} is {_fmt(act)}"
    if c["field"] == "ttl_anomaly":
        return words if act else "the answer has a normal lifetime"
    if op in ("matches", "observed"):
        return f"{words}: {_fmt(act)}"
    if op == "in threat intel":
        return f"{words} {_fmt(act)} is on a threat-intelligence list" + (f" ({_fmt(exp)})" if exp else "")
    if op.startswith("not standard for"):
        return f"{words} {_fmt(act)} is {op} (usual: {_fmt(exp)})"
    return f"{words} is {_fmt(act)}"


def describe_condition(c: dict) -> str:
    """One condition in words. Of a long list only what was found in the event is named."""
    field, op = c.get("label") or c.get("field"), c.get("op") or "equals"
    exp, act = c.get("found") or c.get("expected"), c.get("actual")
    if c.get("selection") == "analytic":
        return describe_measure(c)
    if field == "keywords":
        return f"the line contains {_fmt(exp)}"
    if act is not None and (op == "equals" or "re" in op.split("|")):       # a pattern says less than what it matched
        return f"{field} is {_fmt(act)}"
    if exp is None:
        return f"{field} {op}" + (f" {_fmt(act)}" if act is not None else "")
    return f"{field} {OPS.get(op, op.replace('|', ' '))} {_fmt(exp)}" + (f" (saw {_fmt(act)})" if act is not None else "")


def span(seconds: float) -> str:
    for size, word in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            n = int(seconds // size)
            return f"{n} {word}{'s' if n != 1 else ''}"
    return f"{int(seconds)} second{'s' if int(seconds) != 1 else ''}"


def describe_correlation(m: dict) -> str:
    """What a correlation counted: "Web sign-in refused" 10 times within 5 minutes, address 203.0.113.9."""
    names = [f"\"{s['title']}\"" for s in m["steps"]]
    if m["kind"] == "event_count":
        what = f"{' or '.join(names)} {m['metric']} times"
    elif m["kind"] == "value_count":
        f = str(m.get("distinct_field"))
        what = f"{m['metric']} different {FIELD_WORDS.get(f, (f, f'values of {f}'))[1]} in {' or '.join(names)}"
    elif m["kind"] == "temporal":
        what = " and ".join(names)
    else:
        what = ", then ".join(n + (f" {s['times']} times" if s["times"] > 1 else "") for n, s in zip(names, m["steps"]))
    group = "".join(f", {FIELD_WORDS.get(k, (k, k))[0]} {v}" for k, v in (m.get("group") or {}).items())
    return f"{what} within {span(m['window_seconds'])}{group}"


def strength(r: dict) -> int:
    """How much a rule counts for: the score it states itself, or what its level stands for."""
    s = r.get("score")
    return int(s) if s is not None else LEVEL_FLOOR.get(str(r.get("level")), 45)


def rule_reason(hit: dict) -> dict:
    conds = []
    for c in hit.get("conditions") or []:
        c = {**c, "actual": excerpt(c.get("actual"), c.get("found") or c.get("expected"))}
        if c.get("selection") == "analytic":
            c["text"] = describe_measure(c)
        elif c.get("field") in WEB_WORDS:
            c["label"] = WEB_WORDS[c["field"]]
        conds.append(c)
    text = hit.get("summary")
    if text:
        try:
            measured = dict(hit.get("measured") or {})
            measured.setdefault("group", ", ".join(f"{k}={v}" for k, v in (measured.get("group") or {}).items()))
            text = text.format(**measured)
        except (KeyError, IndexError, ValueError):
            pass
    else:
        m = hit.get("measured") or {}
        parts = [describe_correlation(m)] if m.get("steps") else [describe_condition(c) for c in conds[:4]]
        text = f"{hit.get('title')}: " + "; ".join(parts) if parts else str(hit.get("title"))
    return {"rule_id": hit.get("rule_id"), "title": hit.get("title"), "level": hit.get("level"),
            "source": hit.get("source"), "techniques": hit.get("techniques", []), "conditions": conds,
            "text": text, "measured": hit.get("measured") or {}, **{k: hit[k] for k in ("score", "credit") if hit.get(k)}}


def credits(explanation: dict | None) -> list[str]:
    """One line per community rule that matched; its licence asks to name the author in every message."""
    out = []
    for r in (explanation or {}).get("rule_reasons", []):
        c = r.get("credit")
        if c:
            out.append(f"Rule \"{r.get('title')}\" by {c['author']} ({c['source']}, {c['license']})")
    return list(dict.fromkeys(out))


def shap_reasons(ml_expl: dict, features: dict[str, float], ctx: dict[str, Any], top_n: int = TOP_N) -> dict:
    names = ml_expl.get("feature_names") or list(features)
    vals = ml_expl.get("values") or []
    pairs = [(n, v) for n, v in zip(names, vals) if abs(v) > 1e-12]
    total = sum(abs(v) for _, v in pairs) or 1.0
    pairs.sort(key=lambda p: abs(p[1]), reverse=True)
    top = []
    for name, v in pairs[:top_n]:
        fv = float(features.get(name, 0.0))
        top.append({"name": name, "display_name": display_name(name, ctx), "value": fv,
                    "value_text": value_text(name, fv), "shap": round(float(v), 4),
                    "share": round(abs(v) / total, 3), "effect": "raises" if v > 0 else "lowers",
                    "phrase": phrase(name, fv, v > 0, ctx)})
    return {"model_kind": ml_expl.get("model_kind"), "space": ml_expl.get("space"),
            "base_value": round(float(ml_expl.get("base_value", 0.0)), 4),
            "output": round(float(ml_expl.get("output", 0.0)), 4), "top_features": top}


def _join(parts: list[str]) -> str:
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def summary_sentence(rule_reasons: list[dict], shap: dict | None) -> str:
    """``rule_reasons`` has the strongest rule first; the alert has its title, so the sentence must be about it too."""
    sentences = []
    if shap and shap.get("top_features"):
        ups = [f["phrase"] for f in shap["top_features"] if f["effect"] == "raises" and f["share"] >= 0.05][:3]
        downs = [f["phrase"] for f in shap["top_features"] if f["effect"] == "lowers" and f["share"] >= 0.05][:1]
        if ups:
            sentences.append("Flagged mainly because " + _join(ups) + ".")
        if downs:
            sentences.append("Partly offset because " + downs[0] + ".")
    if rule_reasons:
        lead = rule_reasons[0]["text"]
        others = len(rule_reasons) - 1
        rule_sentence = f"Matched {lead}" if not lead.lower().startswith("matched") else lead
        if others:
            rule_sentence += f" (and {others} more rule{'s' if others > 1 else ''})"
        sentences.insert(0, rule_sentence.rstrip(".") + ".")
    text = " ".join(sentences) or "Flagged by the combined detection score."
    return text[0].upper() + text[1:]


def build_explanation(rule_hits: list[dict], ml: dict | None, evidence_ids: list[str],
                      ctx: dict[str, Any] | None = None) -> dict:
    reasons = sorted((rule_reason(h) for h in rule_hits), key=strength, reverse=True)
    shap = None
    if ml and ml.get("explanation"):
        shap = shap_reasons(ml["explanation"], ml.get("features") or {}, ctx or ml.get("context") or {})
        shap["model"] = ml.get("model")
    method = "hybrid" if reasons and shap else ("shap" if shap else "rule")
    return {"method": method, "rule_reasons": reasons, "shap": shap, "summary": summary_sentence(reasons, shap),
            "evidence_event_ids": list(dict.fromkeys(evidence_ids))[:100]}


def certainty(shap: dict) -> float:
    """How sure the model was, in whole percent: beyond that, two results do not differ for a reader."""
    out = max(-50.0, min(50.0, float(shap.get("output") or 0.0)))
    return round(sigmoid(out), 2) if shap.get("space") == "log_odds" else round(abs(out), 2)


def merge_explanations(old: dict, new: dict) -> dict:
    """Combine explanations when duplicate detections merge (FR-COR-5)."""
    if not old:
        return new
    reasons = {r["rule_id"]: r for r in old.get("rule_reasons", [])}
    for r in new.get("rule_reasons", []):
        reasons[r["rule_id"]] = r
    shap = new.get("shap") or old.get("shap")
    if old.get("shap") and new.get("shap"):             # equally sure: the later one has seen more, so its counts say more
        shap = new["shap"] if certainty(new["shap"]) >= certainty(old["shap"]) else old["shap"]
    rr = sorted(reasons.values(), key=strength, reverse=True)
    evidence = list(dict.fromkeys(old.get("evidence_event_ids", []) + new.get("evidence_event_ids", [])))[:100]
    method = "hybrid" if rr and shap else ("shap" if shap else "rule")
    return {"method": method, "rule_reasons": rr, "shap": shap, "summary": summary_sentence(rr, shap),
            "evidence_event_ids": evidence}


def leading(detections: list[Any]) -> Any:
    """The detection an incident is named after: the highest score and, of equal ones, the latest step."""
    return max(detections, key=lambda d: (d.score, d.first_seen, d.title, d.id))


def incident_explanation(detections: list[Any], stage_order: list[dict], attack_names: dict[str, str], best: Any = None) -> dict:
    """FR-XAI-3: aggregate contributions over the incident and name the detection that contributed most."""
    feature_totals: dict[str, float] = {}
    feature_names: dict[str, str] = {}
    rule_counts: dict[str, int] = {}
    best = best or (leading(detections) if detections else None)
    for d in detections:
        ex = d.explanation or {}
        for f in (ex.get("shap") or {}).get("top_features", []):
            feature_totals[f["name"]] = feature_totals.get(f["name"], 0.0) + abs(float(f["shap"]))
            feature_names[f["name"]] = f.get("display_name", f["name"])
        for r in ex.get("rule_reasons", []):
            rule_counts[r["title"]] = rule_counts.get(r["title"], 0) + 1
    top_features = sorted(feature_totals.items(), key=lambda kv: kv[1], reverse=True)[:5]
    stages = [attack_names.get(s["tactic"], s["tactic"]) for s in stage_order]
    hosts = {v for d in detections for v in d.entities.get("host", [])}
    users = {v for d in detections for v in d.entities.get("user", [])}
    lines = []
    if len(detections) > 1:
        where = [f"{len(v)} {word}{'s' if len(v) != 1 else ''}" for v, word in ((hosts, "host"), (users, "user")) if v]
        if not where:                       # an attack from outside may name no computer and no person, only addresses
            ips = {v for d in detections for v in d.entities.get("ip", [])}
            where = [f"{len(ips)} address{'es' if len(ips) != 1 else ''}"] if ips else []
        lines.append(f"{len(detections)} related detections" + (f" across {' and '.join(where)}" if where else "")
                     + (f" follow {len(stages)} ATT&CK stage{'s' if len(stages) != 1 else ''}: "
                        + " → ".join(stages) if stages else "") + ".")
    if best is not None:
        lines.append(f"Most significant step: {best.title} on {best.entity_value} (score {best.score}).")
    if top_features:
        lines.append("Strongest behavioural signals: " + ", ".join(feature_names[n] for n, _ in top_features[:3]) + ".")
    return {"summary": " ".join(lines), "top_contributing_detection": best.id if best else None,
            "feature_contributions": [{"name": n, "display_name": feature_names[n], "total_abs_shap": round(v, 4)}
                                      for n, v in top_features],
            "rule_counts": rule_counts, "stages": stages}


def sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))
