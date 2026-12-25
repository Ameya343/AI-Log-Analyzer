"""Builds, for a Sigma rule, an event that should trigger it. Used to prove that every rule in the packs can fire."""
from __future__ import annotations

import base64
import random
import re
import re._constants as sc
import re._parser as sre
from typing import Any

from ala.detect.sigma.rule import SigmaRule, _wildcard_tokens, _windash

_CLASS = {sc.CATEGORY_DIGIT: "7", sc.CATEGORY_NOT_DIGIT: "x", sc.CATEGORY_SPACE: " ", sc.CATEGORY_NOT_SPACE: "x",
          sc.CATEGORY_WORD: "w", sc.CATEGORY_NOT_WORD: "-"}


def regex_text(pattern: str, rng: random.Random, flags: int = 0) -> str:
    """A text the pattern finds (look-arounds and the like are left to chance; the caller checks the result)."""
    groups: dict[int, str] = {}

    def item(op: Any, av: Any) -> str:
        if op is sc.LITERAL:
            return chr(av)
        if op is sc.NOT_LITERAL:
            return "x" if av != ord("x") else "y"
        if op is sc.ANY:
            return "x"
        if op is sc.IN:
            return char(av)
        if op in (sc.MAX_REPEAT, sc.MIN_REPEAT, getattr(sc, "POSSESSIVE_REPEAT", None)):
            lo, hi, body = av
            n = lo if lo else rng.choice((0, 1)) if hi else 0
            return "".join(seq(body) for _ in range(n))
        if op is sc.SUBPATTERN:
            text = seq(av[3])
            if av[0]:
                groups[av[0]] = text
            return text
        if op is sc.BRANCH:
            return seq(rng.choice(av[1]))
        if op is sc.GROUPREF:
            return groups.get(av, "")
        return ""                                        # anchors and look-arounds

    def char(av: list) -> str:
        if av and av[0][0] is sc.NEGATE:
            bad = re.compile("[" + "".join(_show(x) for x in av[1:]) + "]")
            return next((c for c in "xX1 -_%\u00e9~@" if not bad.match(c)), "\u20ac")
        op, v = rng.choice(av)
        return chr(v) if op is sc.LITERAL else chr(rng.randint(v[0], min(v[1], v[0] + 25))) if op is sc.RANGE \
            else _CLASS.get(v, "x")

    def seq(body: Any) -> str:
        return "".join(item(op, av) for op, av in body)

    return seq(sre.parse(pattern, flags))


def _show(x: tuple) -> str:
    op, v = x
    if op is sc.LITERAL:
        return re.escape(chr(v))
    if op is sc.RANGE:
        return f"{re.escape(chr(v[0]))}-{re.escape(chr(v[1]))}"
    return {sc.CATEGORY_DIGIT: r"\d", sc.CATEGORY_NOT_DIGIT: r"\D", sc.CATEGORY_SPACE: r"\s",
            sc.CATEGORY_NOT_SPACE: r"\S", sc.CATEGORY_WORD: r"\w", sc.CATEGORY_NOT_WORD: r"\W"}.get(v, "")


def _literal(value: Any) -> str:
    if value == "*":
        return "anything"
    return "".join(v if k == "lit" else "" if k == "star" else "q" for k, v in _wildcard_tokens(str(value)))


def _encode(text: str, mods: list[str]) -> str:
    enc = "utf-16-le" if {"wide", "utf16le"} & set(mods) else "utf-16-be" if "utf16be" in mods else \
        "utf-16" if "utf16" in mods else "utf-8"
    return base64.b64encode(text.encode(enc)).decode()


class _Field:
    """Everything one field has to satisfy."""

    def __init__(self) -> None:
        self.whole: Any = None
        self.has_whole = False
        self.start = self.end = self.before = self.after = ""
        self.inside: list[str] = []

    def add(self, mods: list[str], value: Any, rng: random.Random) -> None:
        if "windash" in mods:
            value = rng.choice(_windash(str(value)))
        if {"base64", "base64offset"} & set(mods):
            value = _encode(_literal(value), mods)
        if "re" in mods:
            text = regex_text(str(value), rng, re.IGNORECASE if "i" in mods else 0)
            if str(value).startswith("^"):
                self.start = self.start or text
            elif str(value).endswith("$"):
                self.end = self.end or text
            else:
                self.inside.append(text)
        elif "contains" in mods:
            self.inside.append(_literal(value))
        elif "startswith" in mods:
            self.start = max(self.start, _literal(value), key=len)
        elif "endswith" in mods:
            self.end = max(self.end, _literal(value), key=len)
        elif "cidr" in mods:
            self.whole, self.has_whole = str(value).split("/")[0], True
        elif {"gt", "gte", "lt", "lte"} & set(mods):
            self.whole, self.has_whole = float(value) + (1 if {"gt", "gte"} & set(mods) else -1), True
        else:
            self.whole, self.has_whole = (_literal(value) if isinstance(value, str) else value), True

    def text(self) -> Any:
        if self.has_whole:
            return self.whole
        need = [x for x in dict.fromkeys(self.inside)
                if x.lower() not in (self.start + "\0" + self.end).lower()]
        middle = " ".join(x for x in need if not any(x != y and x.lower() in y.lower() for y in need))
        if self.start and self.end and self.start.lower().endswith(self.end.lower()) and not middle:
            return self.start
        return (self.start or self.before) + middle + (self.end or self.after)


def _pick(node: tuple, rng: random.Random) -> list[str]:
    """Names of the selections to make true."""
    kind = node[0]
    if kind == "sel":
        return [node[1]]
    if kind == "and":
        return [n for c in node[1] for n in _pick(c, rng)]
    if kind == "or":
        return _pick(rng.choice(node[1]), rng)
    if kind == "atleast":
        return [n for c in rng.sample(list(node[2]), max(1, node[1])) for n in _pick(c, rng)]
    if kind == "not":
        return []
    raise AssertionError(kind)


def event_for(rule: SigmaRule, seed: int = 0, tries: int = 60) -> dict | None:
    ls = {k: str(v).lower() for k, v in rule.logsource.items() if k in ("product", "service", "category")}
    for n in range(tries):
        rng = random.Random(f"{rule.id}|{seed}|{n}")
        fields: dict[str | None, _Field] = {}
        native: dict[str, Any] = {}
        refs: list[tuple[str, str]] = []
        for name in _pick(rng.choice(rule.conditions), rng):
            for cond in rng.choice(rule.selections[name].alternatives):
                m = cond.modifiers
                if "exists" in m:
                    if cond.expected[0]:
                        native.setdefault(cond.field, "present")
                    continue
                if "fieldref" in m:
                    refs.append((cond.field, rng.choice(cond.expected)))
                    continue
                chosen = cond.expected if "all" in m else [rng.choice(cond.expected)]
                f = fields.setdefault(cond.field, _Field())
                f.before, f.after = rng.choice(("", "", "/srv/x")), rng.choice(("", "", " x"))
                for v in chosen:
                    if v is not None:
                        f.add(m if cond.field or "re" in m else [*m, "contains"], v, rng)
        for name, f in fields.items():
            if name is not None:
                native[name] = f.text()
        for a, b in refs:
            native[a] = native[b] = native.get(a) or native.get(b) or "same-value"
        for s in rule.selections.values():               # exceptions such as "when the image is unknown"
            for cond in (c for alt in s.alternatives for c in alt):
                if cond.field and cond.field not in native and any(x is None or x == "" for x in cond.expected):
                    native[cond.field] = "something-else"
        native = {k: v for k, v in native.items() if v != "" or fields[k].has_whole}
        ev: dict[str, Any] = {"ala": {"tenant": rng.choice(sorted(rule.tenants)) if rule.tenants else "default",
                                      "native": native, **ls},
                              "event": {"original": ""}, "@timestamp": "2026-12-01T10:00:00.000Z"}
        if None in fields:
            ev["event"]["original"] = str(fields[None].text())
        if rule.matches(ev):
            return ev
    return None
