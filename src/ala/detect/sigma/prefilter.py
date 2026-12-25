"""Finds the few rules that can match an event, so thousands of rules cost little more than a hundred.

For every rule the compiler knows a *necessary* condition: a set of texts of which at least one must occur somewhere
in the event ("mimikatz" or "sekurlsa"), or a set of Windows event IDs. ``RuleIndex`` looks these up in one pass over
the event. A rule without such a condition is always tested. The index only rules out what cannot match: the rule
itself is still evaluated in full afterwards (``tests/test_rulepack.py`` compares both ways on every kind of event).
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from .fields import resolve

GRAM = 4
ID = "\x00"                                  # marks an event ID, which cannot be mistaken for text
EVENT_ID_FIELDS = ("EventID", "EventCode")
_COMMON = (".exe", "powershell", "cmd.exe", "\\windows\\", "system32", "http", "software\\microsoft", "currentversion",
           "\\users\\", "appdata", "program files", ".dll", "microsoft", "/bin/", "true", "false", "success", "admin")
_BUSY_IDS = {ID + i for i in ("1", "3", "7", "10", "11", "13", "4103", "4104", "4624", "4625", "4688")}


def event_strings(value: Any, limit: int, skip_original: bool = False) -> list[str]:
    """Every text a rule can see in the event, written the way the matcher reads it."""
    out: list[str] = []
    stack: list[Any] = [value]
    if skip_original and isinstance(value, dict) and isinstance(value.get("event"), dict) \
            and "original" in value["event"]:
        stack = [v for k, v in value.items() if k != "event"]
        stack.append({k: v for k, v in value["event"].items() if k != "original"})
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            out.append(v if len(v) <= limit else v[:limit])
        elif isinstance(v, dict):
            out.extend(str(k) for k in v)       # rules may search a whole object, names included
            stack.extend(v.values())
        elif isinstance(v, (list, tuple)):
            stack.extend(v)
        elif isinstance(v, bool):
            out.append("true" if v else "false")
        else:
            out.append("null" if v is None else str(v))
    return out


def cost(clause: Iterable[str]) -> float:
    """Rough guess of how often the clause is true; the least common one becomes the rule's key."""
    total = 0.0
    for n in clause:
        if n.startswith(ID):
            total += 0.5 if n in _BUSY_IDS else 0.05
        elif any(n in c for c in _COMMON):
            total += 0.8
        else:
            total += (1.0, 0.9, 0.5)[len(n) - 1] if len(n) < 4 else 0.4 / (len(n) - 2)
    return total


def best(clauses: Iterable[frozenset[str] | None]) -> frozenset[str] | None:
    usable = [c for c in clauses if c]
    return min(usable, key=lambda c: (cost(c), len(c))) if usable else None


def union(clauses: Iterable[frozenset[str] | None]) -> frozenset[str] | None:
    out: set[str] = set()
    for c in clauses:
        if not c:
            return None
        out |= c
    return frozenset(out) or None


def necessary(node: tuple, selections: dict[str, Any]) -> frozenset[str] | None:
    """The clause that must hold for the condition tree to be true; None if there is none."""
    kind = node[0]
    if kind == "sel":
        return union(best(c.needles for c in alt) for alt in selections[node[1]].alternatives)
    if kind == "and":
        return best(necessary(c, selections) for c in node[1])
    if kind == "or":
        return union(necessary(c, selections) for c in node[1])
    if kind == "atleast" and node[1] >= 1:
        return union(necessary(c, selections) for c in node[2])
    return None


class RuleIndex:
    def __init__(self, rules: tuple, limit: int) -> None:
        self.rules, self.limit = rules, limit
        self.always: list[int] = []
        self.ids: dict[str, list[int]] = {}
        needles: dict[str, list[int]] = {}
        for i, r in enumerate(rules):
            clause = union(necessary(c, r.selections) for c in r.conditions)
            if clause is None:
                self.always.append(i)
            for n in clause or ():
                (self.ids if n.startswith(ID) else needles).setdefault(n, []).append(i)
        self.short = [(n, ix) for n, ix in needles.items() if len(n) < GRAM]
        seen = Counter(n[i:i + GRAM] for n in needles for i in range(len(n) - GRAM + 1))
        for c in _COMMON:
            for i in range(len(c) - GRAM + 1):
                seen[c[i:i + GRAM]] += 10_000
        self.grams: dict[str, list[tuple[str, list[int]]]] = {}
        for n, ix in needles.items():
            if len(n) >= GRAM:
                g = min((n[i:i + GRAM] for i in range(len(n) - GRAM + 1)), key=lambda x: (seen[x], x))
                self.grams.setdefault(g, []).append((n, ix))
        self._keys = self.grams.keys()
        self.needs_original = any(c.field in (None, "event.original") for r in rules
                                  for s in r.selections.values() for alt in s.alternatives for c in alt)

    def candidates(self, ev: dict) -> list[Any]:
        found = set(self.always)
        if self.ids:
            from .rule import _as_numbers, _as_strings, _fmt_num
            for f in EVENT_ID_FIELDS:
                v = resolve(ev, f)
                for t in {ID + s.lower() for s in _as_strings(v)} | {ID + _fmt_num(n) for n in _as_numbers(v)}:
                    found.update(self.ids.get(t, ()))
        if self.grams or self.short:
            text = "\n".join(event_strings(ev, self.limit, not self.needs_original)).lower()
            if not text.isascii():                 # letters that a case-insensitive pattern treats like s and i
                text = text.replace("\u017f", "s").replace("\u0131", "i")
            for g in self._keys & {text[i:i + GRAM] for i in range(len(text) - GRAM + 1)}:
                for needle, ix in self.grams[g]:
                    if needle in text:
                        found.update(ix)
            for needle, ix in self.short:
                if needle in text:
                    found.update(ix)
        return [self.rules[i] for i in sorted(found)]
