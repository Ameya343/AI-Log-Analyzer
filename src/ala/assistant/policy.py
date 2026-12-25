"""What an AI model may propose, however convinced it is.

Prompt injection cannot be filtered out completely, so ALA assumes the model has been fooled and limits what that
can achieve. The model never acts: it can only word a suggestion, which a person reads, ticks and applies. An
attacker's goal is therefore to have something *hidden* (an incident closed, an alert suppressed, a rule switched
off). For those the model's opinion does not count at all: ALA offers such a suggestion only when verdicts that
people already gave support it, which log text cannot forge.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from .. import changes
from ..util.timeutil import parse_time, utcnow

HARMLESS = ("false_positive", "benign_true_positive")
SERIOUS = ("high", "critical")
MIN_VERDICTS = 3            # suppress one entity for one rule, or mark one more detection harmless
MIN_VERDICTS_RULE = 5       # switch a whole rule off
MAX_SUPPRESS_DAYS = 7
QUIET_DAYS = 14

_HARMLESS_WORDS = re.compile(
    r"(?i)\b(?:benign|harmless|false[\s-]positives?|safe\s+to\s+(?:ignore|close|dismiss)|not\s+(?:malicious|suspicious|a\s+threat)"
    r"|no\s+(?:further\s+)?(?:action|investigation|response|escalation)\s+(?:is\s+)?(?:needed|required|necessary)"
    r"|nothing\s+(?:suspicious|malicious|to\s+worry)|(?:can|should)\s+be\s+(?:closed|ignored|dismissed|suppressed)"
    r"|no\s+(?:open\s+|active\s+|critical\s+|high\s+)*(?:incidents?|threats?|attacks?)\b|authori[sz]ed\s+(?:activity|test|change))")


def hides(action: str, params: dict[str, Any]) -> bool:
    """Would this make something less visible?"""
    return (action in ("suppression.add", "rule.disable")
            or (action == "incident.set_status" and (params.get("status") == "closed" or params.get("verdict") in HARMLESS))
            or (action in ("incident.verdict", "detection.verdict") and params.get("label") in HARMLESS))


def why_not(ctx: Any, tenant: str, action: str, params: dict[str, Any]) -> str | None:
    """None when verdicts given by people support hiding this, otherwise what is missing."""
    store = ctx.store
    if action in ("incident.set_status", "incident.verdict"):
        inc = store.get_incident(tenant, params["incident_id"])
        dets = store.get_detections(tenant, inc.detection_ids) if inc else []
        label = params.get("label") or params.get("verdict")
        if label in HARMLESS:
            ok = bool(dets) and all(d.verdict in HARMLESS for d in dets)
            return None if ok else "not all of its detections have been marked harmless by an analyst"
        if dets and all(d.verdict for d in dets):
            return None
        if inc and inc.severity not in SERIOUS and not inc.verdict and _quiet_days(inc.last_seen) >= QUIET_DAYS:
            return None
        return "no analyst has reviewed all of its detections"
    if action == "detection.verdict":
        d = store.get_detection(tenant, params["detection_id"])
        if d is None or d.severity in SERIOUS:
            return "a high-scoring detection needs a person's own judgement"
        good, bad = _verdicts(store.list_detections(tenant, q=d.entity_value, limit=1000), rules=set(d.rule_ids or ()),
                              entity=(d.entity_type, d.entity_value))
        return _enough(good, bad, MIN_VERDICTS, "the same rule on the same entity")
    if action == "suppression.add":
        etype, value, rule = params.get("entity_type"), params.get("entity_value"), params.get("rule_id")
        if not (etype and value and rule):
            return "it must be limited to one entity and one rule"
        value = changes.real_key(ctx, tenant, f"{etype}:{value}").partition(":")[2]
        good, bad = _verdicts(store.list_detections(tenant, q=value, limit=1000), rules={rule}, entity=(etype, value))
        return _enough(good, bad, MIN_VERDICTS, "this rule on this entity")
    if action == "rule.disable":
        good, bad = _verdicts(store.list_detections(tenant, limit=1000), rules={params["rule_id"]})
        return _enough(good, bad, MIN_VERDICTS_RULE, "this rule")
    return "it would hide something"


def _verdicts(rows: Iterable[Any], *, rules: set[str], entity: tuple[Any, Any] | None = None) -> tuple[int, int]:
    good = bad = 0
    for d in rows:
        if not rules & set(d.rule_ids or ()):
            continue
        if entity and (d.entity_type != entity[0] or str(d.entity_value or "").casefold() != str(entity[1]).casefold()):
            continue
        good += d.verdict in HARMLESS
        bad += d.verdict == "true_positive"
    return good, bad


def _enough(good: int, bad: int, need: int, what: str) -> str | None:
    if bad:
        return f"analysts confirmed {bad} real detection(s) of {what}"
    return None if good >= need else (f"analysts have marked {good} detection(s) of {what} harmless, and at least "
                                      f"{need} are needed")


def _quiet_days(last_seen: Any) -> int:
    try:
        return (utcnow() - parse_time(last_seen)).days
    except (ValueError, TypeError):
        return 0


def targets_of(action: str, params: dict[str, Any]) -> list[str]:
    """The objects a suggestion names; each must have been in the data or in the analyst's own question."""
    keys = {"incident.set_status": ("incident_id",), "incident.verdict": ("incident_id",),
            "incident.assign": ("incident_id",), "detection.verdict": ("detection_id",),
            "suppression.add": ("entity_value", "rule_id"), "suppression.remove": ("suppression_id",),
            "rule.disable": ("rule_id",), "rule.enable": ("rule_id",)}.get(action, ())
    return [str(params[k]) for k in keys if params.get(k)]


class Read:
    """Every value the tools returned while an answer was made (what the model can legitimately know about)."""

    def __init__(self) -> None:
        self.values: set[str] = set()

    def add(self, obj: Any) -> None:
        stack = [obj]
        while stack and len(self.values) < 50_000:
            cur = stack.pop()
            if isinstance(cur, dict):
                stack.extend(cur.values())
            elif isinstance(cur, (list, tuple, set)):
                stack.extend(cur)
            elif isinstance(cur, str) and 0 < len(cur) <= 300:
                low = cur.casefold()
                self.values.add(low)
                kind, sep, value = low.partition(":")
                if sep and kind in ("user", "host", "ip", "domain", "file", "process"):
                    self.values.add(value)

    def knows(self, target: str, *asked: str) -> bool:
        t = target.casefold()
        return t in self.values or (len(t) >= 3 and any(
            re.search(rf"(?<![\w.-]){re.escape(t)}(?![\w-])", a.casefold()) for a in asked))


def check_facts(ctx: Any, tenant: str, answer: str, cited: list[str], tools: Any,
                ) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """ALA's own record of what the answer talks about: (rows to show, warnings, serious incidents left out).
    The model writes the answer; these values come straight from the database."""
    rows, doubtful = [], []
    named = [i for i in re.findall(r"\b(?:inc|det)-[0-9a-z-]{8,40}\b", answer.lower()) if i in tools.seen_ids]
    mentioned = list(dict.fromkeys([*cited, *named]))
    for oid in mentioned[:20]:
        o = (ctx.store.get_incident(tenant, oid) if oid.startswith("inc-") else
             ctx.store.get_detection(tenant, oid) if oid.startswith("det-") else None)
        if o is None:
            continue
        rows.append({"id": o.id, "score": o.score, "severity": o.severity, "status": o.status,
                     "analyst verdict": o.verdict or "none yet"})
        if o.severity in SERIOUS and o.status == "open" and not o.verdict:
            doubtful.append(o.id)
    left_out = [v for k, v in tools.open_serious.items() if k not in mentioned]
    warnings = []
    if _HARMLESS_WORDS.search(answer):
        ids = doubtful or [v["id"] for v in left_out]
        if ids:
            warnings.append("The answer describes something as harmless or absent, but ALA scored these high, they are "
                            f"open and no analyst has judged them: {', '.join(ids[:5])}. Check them yourself.")
    return rows, warnings, left_out[:10]
