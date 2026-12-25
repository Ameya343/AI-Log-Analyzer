"""Sigma rule loading, value modifiers, condition grammar and compilation to Python closures."""
from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

from ...mitre.attack import AttackDB
from ...util.net import parse_ip
from ...util.saferegex import UnsafeRegex, compile_search
from ...util.timeutil import parse_duration
from .fields import keyword_text, readable, resolve
from .prefilter import EVENT_ID_FIELDS, ID
from .prefilter import best as best_clause
from .prefilter import union as union_clause

MAX_FIELD_LEN = 65536
MAX_REGEX_LEN = 4096
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "base64",
                       "base64offset", "utf16le", "utf16be", "utf16", "wide", "windash", "exists", "gt", "gte",
                       "lt", "lte", "fieldref", "cased"}
_DASHES = ("-", "/", "–", "—", "―")


class SigmaError(ValueError):
    pass


# ------------------------------------------------------------------- value matchers
def _wildcard_tokens(pattern: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    buf: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            buf.append(pattern[i + 1])
            i += 2
            continue
        if ch in "*?":
            if buf:
                tokens.append(("lit", "".join(buf)))
                buf = []
            tokens.append(("star" if ch == "*" else "q", ch))
        else:
            buf.append(ch)
        i += 1
    if buf:
        tokens.append(("lit", "".join(buf)))
    return tokens


def string_matcher(pattern: str, cased: bool = False) -> Callable[[str], bool]:
    tokens = _wildcard_tokens(pattern)
    kinds = [t[0] for t in tokens]
    norm = (lambda s: s) if cased else (lambda s: s.lower())
    if "q" not in kinds:
        lits = [t[1] for t in tokens if t[0] == "lit"]
        if kinds == ["lit"]:
            v = norm(lits[0])
            return lambda s: norm(s) == v
        if kinds == ["star", "lit", "star"]:
            v = norm(lits[0])
            return lambda s: v in norm(s)
        if kinds == ["lit", "star"]:
            v = norm(lits[0])
            return lambda s: norm(s).startswith(v)
        if kinds == ["star", "lit"]:
            v = norm(lits[0])
            return lambda s: norm(s).endswith(v)
        if kinds == ["star"]:
            return lambda s: True
        if not tokens:
            return lambda s: s == ""
    return _glob(tokens, cased)


def _glob(tokens: list[tuple[str, str]], cased: bool) -> Callable[[str], bool]:
    """Wildcards without backtracking. The parts between two stars have a fixed length, so taking the first place
    where each one fits is always right, and a crafted text cannot make it slow."""
    parts: list[str] = [""]
    for kind, v in tokens:
        if kind == "star":
            parts.append("")
        else:
            parts[-1] += "." if kind == "q" else re.escape(v if cased else v.lower())
    if len(parts) == 1:
        whole = re.compile(parts[0], re.DOTALL)
        return lambda s: whole.fullmatch(s if cased else s.lower()) is not None
    head, *middle, tail = (re.compile(x, re.DOTALL) for x in parts)
    tail_len = sum(1 if k == "q" else len(v if cased else v.lower())
                   for k, v in tokens[max(i for i, t in enumerate(tokens) if t[0] == "star") + 1:])

    def match(text: str) -> bool:
        s = text if cased else text.lower()
        m = head.match(s)
        if m is None:
            return False
        end = len(s) - tail_len
        pos = m.end()
        for part in middle:
            if part.pattern:
                m = part.search(s, pos, end) if end >= pos else None
                if m is None:
                    return False
                pos = m.end()
        return end >= pos and tail.match(s, end) is not None
    return match


class _AnyOf:
    """Many patterns, one question: does any of them match? Sorted by kind, so a list of hundreds of values costs
    one lookup, one ``startswith``/``endswith`` and one pass. Says exactly what ``string_matcher`` would say."""

    __slots__ = ("cased", "exact", "prefix", "suffix", "inside", "rest", "anything")

    def __init__(self, patterns: list[str], cased: bool) -> None:
        self.cased, self.anything = cased, False
        exact: set[str] = set()
        prefix: list[str] = []
        suffix: list[str] = []
        inside: list[str] = []
        self.rest: list[Callable[[str], bool]] = []
        for p in patterns:
            tokens = _wildcard_tokens(p)
            kinds = [k for k, _ in tokens]
            lit = next((v if cased else v.lower() for k, v in tokens if k == "lit"), "")
            if not kinds or kinds == ["lit"]:
                exact.add(lit)
            elif kinds == ["star"]:
                self.anything = True
            elif kinds == ["star", "lit", "star"]:
                inside.append(lit)
            elif kinds == ["lit", "star"]:
                prefix.append(lit)
            elif kinds == ["star", "lit"]:
                suffix.append(lit)
            else:
                self.rest.append(string_matcher(p, cased))
        self.exact, self.prefix, self.suffix, self.inside = exact, tuple(prefix), tuple(suffix), inside

    def __call__(self, texts: list[str]) -> bool:
        if self.anything and texts:
            return True
        for t in texts:
            s = t if self.cased else t.lower()
            if s in self.exact or s.startswith(self.prefix) or s.endswith(self.suffix):
                return True
            for x in self.inside:
                if x in s:
                    return True
            for fn in self.rest:
                if fn(t):
                    return True
        return False


def _trailing_backslashes(value: str) -> int:
    return len(value) - len(value.rstrip("\\"))


def _ends_with_wildcard(value: str) -> bool:
    """True if the value ends in an *unescaped* ``*`` (``a\\*`` ends in a literal star)."""
    return value.endswith("*") and _trailing_backslashes(value[:-1]) % 2 == 0


def _append_star(value: str) -> str:
    """Append a wildcard without turning a literal trailing backslash into an escape.

    In Sigma a backslash is literal unless it precedes ``*``, ``?`` or ``\\``, so ``'\\Temp\\'`` ends in a
    literal backslash. Naively appending ``*`` would make it ``\\*`` (a literal star) and the rule
    would never match; an odd run of trailing backslashes gets one more so it stays literal.
    """
    if _trailing_backslashes(value) % 2 == 1:
        value += "\\"
    return value + "*"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _b64offset(data: bytes) -> list[str]:
    start = (0, 2, 3)
    end = (None, -3, -2)
    out = []
    for i in range(3):
        enc = _b64(b" " * i + data)
        out.append(enc[start[i]: end[(len(data) + i) % 3]])
    return out


def _windash(value: str) -> list[str]:
    parts = re.split(r"(?:(?<=^)|(?<=\s))([-/–—―])", value)
    if len(parts) == 1:
        return [value]
    variants = [""]
    for i, part in enumerate(parts):
        if i % 2 == 1:
            variants = [v + d for v in variants for d in _DASHES]
        else:
            variants = [v + part for v in variants]
        if len(variants) > 256:
            break
    return variants


def _as_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        out: list[str] = []
        for v in value:
            out.extend(_as_strings(v))
        return out
    if isinstance(value, dict):
        return [readable(value)[:MAX_FIELD_LEN]] if value else []
    if isinstance(value, bool):
        return [str(value).lower()]
    s = str(value)
    return [s[:MAX_FIELD_LEN]]


def _as_numbers(value: Any) -> list[float]:
    out = []
    for s in _as_strings(value):
        try:
            out.append(float(int(s, 16)) if s.lower().startswith("0x") else float(s))
        except ValueError:
            continue
    return out


def text_variants(fname: str | None, mods: list[str], v: Any) -> list[str]:
    """The wildcard patterns one value stands for, after its modifiers. Any one of them is enough."""
    variants = [str(v)]
    if "windash" in mods:
        variants = [w for x in variants for w in _windash(x)]
    enc_bytes: list[bytes] | None = None
    if any(m in mods for m in ("utf16le", "wide")):
        enc_bytes = [x.encode("utf-16-le") for x in variants]
    elif "utf16be" in mods:
        enc_bytes = [x.encode("utf-16-be") for x in variants]
    elif "utf16" in mods:
        enc_bytes = [x.encode("utf-16") for x in variants]
    if "base64" in mods:
        variants = [_b64(b) for b in (enc_bytes or [x.encode() for x in variants])]
    elif "base64offset" in mods:
        variants = [o for b in (enc_bytes or [x.encode() for x in variants]) for o in _b64offset(b)]
    if "contains" in mods or (fname is None and not ({"startswith", "endswith"} & set(mods))):
        # keyword selections are full-text searches: implicit contains
        return [x if x.startswith("*") and _ends_with_wildcard(x) else "*" + _append_star(x) for x in variants]
    if "startswith" in mods:
        return [x if _ends_with_wildcard(x) else _append_star(x) for x in variants]
    if "endswith" in mods:
        return [x if x.startswith("*") else f"*{x}" for x in variants]
    return variants


@dataclass
class FieldCondition:
    field: str | None                  # None: keyword search
    modifiers: list[str]
    expected: list[Any]
    test: Callable[[dict], tuple[bool, Any]]
    needles: frozenset[str] | None = None   # one of these texts must be in the event (see prefilter.py)
    single: list[FieldCondition] | None = field(default=None, repr=False, compare=False)   # one per value, made when needed

    def found(self, ev: dict) -> list[Any]:
        """The listed values that are in the event. Of a list of forty texts, those are what a reader needs."""
        if len(self.expected) < 2 or "all" in self.modifiers:
            return []
        if self.single is None:
            spec = "|".join([self.field or "", *self.modifiers])
            self.single = [compile_field(spec, v) for v in self.expected]
        return [v for v, one in zip(self.expected, self.single) if one.test(ev)[0]][:5]

    def describe(self) -> str:
        op = "|".join(self.modifiers) or "equals"
        return f"{self.field or 'keywords'} {op} {self.expected}"


def compile_field(spec: str, raw_value: Any) -> FieldCondition:
    parts = spec.split("|")
    fname = parts[0] or None
    mods = [m.lower() for m in parts[1:] if m]
    for m in mods:
        if m not in SUPPORTED_MODIFIERS:
            raise SigmaError(f"unsupported modifier |{m}")
    values = raw_value if isinstance(raw_value, list) else [raw_value]
    all_mode = "all" in mods
    cased = "cased" in mods

    if "exists" in mods:
        want = bool(values[0]) if values else True
        return FieldCondition(fname, mods, [want], lambda ev: _exists(ev, fname, want))
    if "fieldref" in mods:
        refs = [str(v) for v in values]
        return FieldCondition(fname, mods, refs, lambda ev: _fieldref(ev, fname, refs, cased))
    for numop in ("gt", "gte", "lt", "lte"):
        if numop in mods:
            limits = [float(v) for v in values]
            return FieldCondition(fname, mods, limits, lambda ev, o=numop: _numeric(ev, fname, o, limits, all_mode))
    if "cidr" in mods:
        nets = [ipaddress.ip_network(str(v), strict=False) for v in values]
        return FieldCondition(fname, mods, [str(n) for n in nets], lambda ev: _cidr(ev, fname, nets, all_mode))
    if "re" in mods:
        flags = (re.IGNORECASE if "i" in mods else 0) | (re.MULTILINE if "m" in mods else 0) | \
                (re.DOTALL if "s" in mods else 0)
        regs = []
        for v in values:
            pat = str(v)
            if len(pat) > MAX_REGEX_LEN:
                raise SigmaError(f"regex rejected (too long): {pat[:60]}")
            try:
                regs.append(compile_search(pat, flags))
            except UnsafeRegex as exc:
                raise SigmaError(f"regex rejected ({exc}): {pat[:60]}") from None
        return FieldCondition(fname, mods, [str(v) for v in values], lambda ev: _regex(ev, fname, regs, all_mode))

    # string-ish values: apply transformations then wildcard placement
    expected: list[list[str]] = []                  # outer: per original value (AND if all), inner: variants (OR)
    shown: list[Any] = []
    null_wanted = False
    numeric_exact: list[float] = []
    keys: list[frozenset[str] | None] = []          # per value: texts of which one must be in the event
    by_id = fname in EVENT_ID_FIELDS
    for v in values:
        if v is None:
            null_wanted = True
            shown.append(None)
            keys.append(None)
            continue
        if isinstance(v, (int, float)) and not isinstance(v, bool) and not mods:
            numeric_exact.append(float(v))
            shown.append(v)
            keys.append(frozenset({ID + _fmt_num(float(v))}) if by_id else None)
            continue
        variants = text_variants(fname, mods, v)
        expected.append(variants)
        shown.append(v)
        keys.append(_needles(variants, by_id))

    groups = [_AnyOf(g, cased) for g in expected] if all_mode else \
        [_AnyOf([x for g in expected for x in g], cased)] if expected else []

    def test(ev: dict) -> tuple[bool, Any]:
        if fname is None:
            texts = keyword_text(ev)
            if not texts or not groups:
                return False, None
            texts = [t[:MAX_FIELD_LEN] for t in texts]
            return all(g(texts) for g in groups), None
        actual = resolve(ev, fname)
        if null_wanted and actual in (None, "", []):
            return True, actual
        if actual is None:
            return False, None
        actual_list = _as_strings(actual)
        results = [g(actual_list) for g in groups]
        if numeric_exact:
            nums = _as_numbers(actual)
            results.extend(any(abs(n - x) < 1e-9 for n in nums) or any(a == _fmt_num(x) for a in actual_list)
                           for x in numeric_exact)
        if not results:
            return False, actual
        ok = all(results) if all_mode else any(results)
        return ok, actual

    return FieldCondition(fname, mods, shown, test, best_clause(keys) if all_mode else union_clause(keys))


_JSON_MARKS = re.compile(r'["{}\[\]]+[,:]?|^:')


def _needles(variants: list[str], by_id: bool) -> frozenset[str] | None:
    out = set()
    for x in variants:
        tokens = _wildcard_tokens(x)
        if by_id:
            if len(tokens) != 1 or tokens[0][0] != "lit":
                return None
            out.add(ID + tokens[0][1].lower())
            continue
        lits = [t.lower() for k, t in tokens if k == "lit" and t.isascii()]
        if not lits:
            return None
        piece = max(lits, key=len)
        if _JSON_MARKS.search(piece):          # may span the key and value of a nested object: use its longest part
            piece = max(_JSON_MARKS.split(piece), key=len)
            if not piece:
                return None
        out.add(piece)
    return frozenset(out) or None


def _fmt_num(x: float) -> str:
    return str(int(x)) if x == int(x) else str(x)


def _exists(ev: dict, fname: str | None, want: bool) -> tuple[bool, Any]:
    v = resolve(ev, fname) if fname else None
    present = v not in (None, "", [])
    return present == want, v


def _fieldref(ev: dict, fname: str | None, refs: list[str], cased: bool) -> tuple[bool, Any]:
    a = resolve(ev, fname) if fname else None
    if a is None:
        return False, None
    for r in refs:
        b = resolve(ev, r)
        if b is not None and (str(a) == str(b) if cased else str(a).lower() == str(b).lower()):
            return True, a
    return False, a


def _numeric(ev: dict, fname: str | None, op: str, limits: list[float], all_mode: bool) -> tuple[bool, Any]:
    actual = resolve(ev, fname) if fname else None
    nums = _as_numbers(actual)
    if not nums:
        return False, actual
    cmp = {"gt": lambda a, b: a > b, "gte": lambda a, b: a >= b, "lt": lambda a, b: a < b,
           "lte": lambda a, b: a <= b}[op]
    res = [any(cmp(n, lim) for n in nums) for lim in limits]
    return (all(res) if all_mode else any(res)), actual


def _cidr(ev: dict, fname: str | None, nets: list, all_mode: bool) -> tuple[bool, Any]:
    actual = resolve(ev, fname) if fname else None
    ips = [parse_ip(a) for a in _as_strings(actual)]
    ips = [ip for ip in ips if ip is not None]
    if not ips:
        return False, actual
    res = [any(ip.version == n.version and ip in n for ip in ips) for n in nets]
    return (all(res) if all_mode else any(res)), actual


def _regex(ev: dict, fname: str | None, regs: list, all_mode: bool) -> tuple[bool, Any]:
    texts = keyword_text(ev) if fname is None else _as_strings(resolve(ev, fname))
    if not texts:
        return False, None
    res = [any(r(t) for t in texts) for r in regs]
    return (all(res) if all_mode else any(res)), (texts[0] if texts else None)


# --------------------------------------------------------------------- selections
@dataclass
class Selection:
    name: str
    alternatives: list[list[FieldCondition]]   # OR over alternatives, AND inside

    def evaluate(self, ev: dict, explain: bool = False) -> tuple[bool, list[dict]]:
        for alt in self.alternatives:
            matched: list[dict] = []
            for cond in alt:
                ok, actual = cond.test(ev)
                if not ok:
                    break
                if explain:
                    found = cond.found(ev)
                    matched.append({"selection": self.name, "field": cond.field or "keywords",
                                    "op": "|".join(cond.modifiers) or "equals",
                                    "expected": cond.expected if len(cond.expected) > 1 else cond.expected[0]
                                    if cond.expected else None,
                                    "actual": _clip(actual), **({"found": found} if found else {})})
            else:
                return True, matched
        return False, []


def _clip(v: Any) -> Any:
    if isinstance(v, str) and len(v) > 300:
        return v[:300] + "…"
    if isinstance(v, list):
        return [_clip(x) for x in v[:10]]
    return v


def compile_selection(name: str, body: Any) -> Selection:
    if isinstance(body, dict):
        if set(body.keys()) == {"|all"}:
            return Selection(name, [[compile_field("|all", body["|all"])]])
        return Selection(name, [[compile_field(k, v) for k, v in body.items()]])
    if isinstance(body, list):
        if all(isinstance(x, dict) for x in body):
            return Selection(name, [[compile_field(k, v) for k, v in m.items()] for m in body])
        if all(not isinstance(x, (dict, list)) for x in body):
            return Selection(name, [[compile_field("", body)]])
        raise SigmaError(f"selection {name!r} mixes maps and keywords")
    if isinstance(body, (str, int, float)):
        return Selection(name, [[compile_field("", [body])]])
    raise SigmaError(f"selection {name!r} has unsupported type {type(body).__name__}")


# ------------------------------------------------------------------- condition AST
_TOKEN = re.compile(r"\s*(\(|\)|\bnot\b|\band\b|\bor\b|\bof\b|\bthem\b|\ball\b|\bany\b|\d+|[A-Za-z0-9_*.\-]+|\|)",
                    re.IGNORECASE)


def tokenize(cond: str) -> list[str]:
    tokens, pos = [], 0
    cond = cond.strip()
    while pos < len(cond):
        m = _TOKEN.match(cond, pos)
        if not m or m.end() == pos:
            raise SigmaError(f"cannot parse condition near {cond[pos:pos + 20]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]) -> None:
        self.t = tokens
        self.i = 0
        self.names = names

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self) -> tuple:
        node = self.or_expr()
        if self.peek() is not None:
            raise SigmaError(f"unexpected token {self.peek()!r} in condition")
        return node

    def or_expr(self) -> tuple:
        nodes = [self.and_expr()]
        while (self.peek() or "").lower() == "or":
            self.take()
            nodes.append(self.and_expr())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def and_expr(self) -> tuple:
        nodes = [self.not_expr()]
        while (self.peek() or "").lower() == "and":
            self.take()
            nodes.append(self.not_expr())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def not_expr(self) -> tuple:
        if (self.peek() or "").lower() == "not":
            self.take()
            return ("not", self.not_expr())
        return self.atom()

    def atom(self) -> tuple:
        tok = self.peek()
        if tok is None:
            raise SigmaError("condition ended unexpectedly")
        if tok == "(":
            self.take()
            node = self.or_expr()
            if self.peek() != ")":
                raise SigmaError("missing ')' in condition")
            self.take()
            return node
        low = tok.lower()
        if (low in ("all", "any") or tok.isdigit()) and self.i + 1 < len(self.t) and self.t[self.i + 1].lower() == "of":
            self.take()
            self.take()
            target = self.take()
            if target.lower() == "them":
                pool = [n for n in self.names if not n.startswith("_")]
            else:
                rx = re.compile("^" + re.escape(target).replace("\\*", ".*") + "$")
                pool = [n for n in self.names if rx.match(n)]
            if not pool:
                raise SigmaError(f"'{tok} of {target}' matches no selection")
            if low == "all":
                return ("and", [("sel", n) for n in pool])
            need = 1 if low == "any" else int(tok)
            if need <= 1:
                return ("or", [("sel", n) for n in pool])
            return ("atleast", need, [("sel", n) for n in pool])
        self.take()
        if tok not in self.names:
            raise SigmaError(f"condition references unknown selection {tok!r}")
        return ("sel", tok)


def positive_selections(node: tuple, negated: bool = False) -> set[str]:
    kind = node[0]
    if kind == "sel":
        return set() if negated else {node[1]}
    if kind == "not":
        return positive_selections(node[1], not negated)
    children = node[2] if kind == "atleast" else node[1]
    out: set[str] = set()
    for c in children:
        out |= positive_selections(c, negated)
    return out


def evaluate(node: tuple, results: Callable[[str], bool]) -> bool:
    kind = node[0]
    if kind == "sel":
        return results(node[1])
    if kind == "not":
        return not evaluate(node[1], results)
    if kind == "and":
        return all(evaluate(c, results) for c in node[1])
    if kind == "or":
        return any(evaluate(c, results) for c in node[1])
    if kind == "atleast":
        return sum(1 for c in node[2] if evaluate(c, results)) >= node[1]
    raise SigmaError(f"bad node {kind}")


_AGG = re.compile(r"^(?P<search>.+?)\|\s*count\((?P<field>[^)]*)\)\s*(?:by\s+(?P<group>[\w.,\s]+?))?\s*"
                  r"(?P<op><=|>=|<|>|==|=)\s*(?P<n>\d+)\s*$", re.IGNORECASE)


# ------------------------------------------------------------------------- rules
@dataclass
class SigmaRule:
    id: str
    title: str
    level: str
    logsource: dict
    selections: dict[str, Selection]
    conditions: list[tuple]
    tags: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    name: str | None = None
    status: str = "experimental"
    description: str = ""
    falsepositives: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    author: str = ""
    date: str = ""
    ala: dict = field(default_factory=dict)
    path: str = ""
    raw: dict = field(default_factory=dict)
    generate: bool = True
    aggregation: dict | None = None    # legacy "| count() by" syntax
    tenants: frozenset | None = None   # organisation-specific attack pattern: only these tenants' events
    local_id: str | None = None        # the ID the tenant wrote (``id`` is namespaced as ``tenant/local_id``)
    pack: str | None = None            # community pack it came from (``sigmahq``); its author must stay named

    @property
    def family(self) -> str | None:
        return self.ala.get("family")

    def matches(self, ev: dict) -> bool:
        cache: dict[str, bool] = {}

        def res(name: str) -> bool:
            if name not in cache:
                cache[name] = self.selections[name].evaluate(ev)[0]
            return cache[name]

        return any(evaluate(c, res) for c in self.conditions)

    def explain(self, ev: dict) -> list[dict]:
        out: list[dict] = []
        positives = set().union(*(positive_selections(c) for c in self.conditions))
        for name in sorted(positives):
            ok, matched = self.selections[name].evaluate(ev, explain=True)
            if ok:
                out.extend(matched)
        if not out:                         # a rule made only of exceptions, such as "a program with an odd ending"
            names = sorted({n for c in self.conditions for n in positive_selections(c, True)})
            out.append({"selection": ", ".join(names)[:300], "field": "exceptions", "op": "none of them applies",
                        "expected": None, "actual": None})
        return out


@dataclass
class SigmaCorrelation:
    id: str
    title: str
    level: str
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: timedelta
    condition: dict
    tags: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    name: str | None = None
    description: str = ""
    generate: bool = False
    ala: dict = field(default_factory=dict)
    path: str = ""
    raw: dict = field(default_factory=dict)
    tenants: frozenset | None = None
    local_id: str | None = None
    pack: str | None = None
    author: str = ""

    @property
    def family(self) -> str | None:
        return self.ala.get("family")

    def threshold_met(self, value: float) -> bool:
        ops = {"gt": lambda a, b: a > b, "gte": lambda a, b: a >= b, "lt": lambda a, b: a < b,
               "lte": lambda a, b: a <= b, "eq": lambda a, b: a == b, "neq": lambda a, b: a != b}
        checks = [(k, v) for k, v in self.condition.items() if k in ops]
        return bool(checks) and all(ops[k](value, float(v)) for k, v in checks)


def _normalize_attack(attack: AttackDB | None, tags: list[str]) -> tuple[list[str], list[str]]:
    if attack is None:
        return [], []
    return attack.normalize_tags(tags)


def build_rule(doc: dict, attack: AttackDB | None = None, path: str = "") -> SigmaRule:
    for key in ("title", "detection"):
        if key not in doc:
            raise SigmaError(f"rule missing '{key}'")
    det = dict(doc["detection"])
    cond = det.pop("condition", None)
    det.pop("timeframe", None)
    if cond is None:
        raise SigmaError("detection has no condition")
    selections = {name: compile_selection(name, body) for name, body in det.items()}
    names = list(selections)
    conds = cond if isinstance(cond, list) else [cond]
    parsed, aggregation = [], None
    for c in conds:
        c = str(c)
        m = _AGG.match(c)
        if m:
            aggregation = {"field": m["field"].strip() or None,
                           "group_by": [g.strip() for g in (m["group"] or "").split(",") if g.strip()],
                           "op": m["op"], "n": int(m["n"]),
                           "timespan": str(doc["detection"].get("timeframe", "5m"))}
            c = m["search"]
        parsed.append(_Parser(tokenize(c), names).parse())
    tags = [str(t) for t in doc.get("tags", [])]
    techs, tacs = _normalize_attack(attack, tags)
    ext = doc.get("ala") or {}
    return SigmaRule(
        id=str(doc.get("id") or doc["title"]), title=str(doc["title"]), level=str(doc.get("level", "medium")).lower(),
        logsource=dict(doc.get("logsource") or {}), selections=selections, conditions=parsed, tags=tags,
        techniques=techs, tactics=tacs, name=doc.get("name"), status=str(doc.get("status", "experimental")),
        description=str(doc.get("description", "")), falsepositives=list(doc.get("falsepositives") or []),
        references=list(doc.get("references") or []), author=str(doc.get("author", "")),
        date=str(doc.get("date", "")), ala=dict(ext), path=path, raw=doc,
        generate=bool(ext.get("generate", True)), aggregation=aggregation)


def build_correlation(doc: dict, attack: AttackDB | None = None, path: str = "") -> SigmaCorrelation:
    c = doc.get("correlation") or {}
    ctype = str(c.get("type", "")).lower()
    if ctype not in ("event_count", "value_count", "temporal", "temporal_ordered"):
        raise SigmaError(f"unsupported correlation type {ctype!r}")
    rules = c.get("rules") or []
    if isinstance(rules, str):
        rules = [rules]
    group_by = c.get("group-by") or c.get("group_by") or []
    if isinstance(group_by, str):
        group_by = [group_by]
    cond = c.get("condition") or {}
    if ctype in ("temporal", "temporal_ordered") and not cond:
        cond = {"gte": len(rules)}
    if ctype == "value_count" and "field" not in cond:
        raise SigmaError("value_count correlation needs condition.field")
    tags = [str(t) for t in doc.get("tags", [])]
    techs, tacs = _normalize_attack(attack, tags)
    return SigmaCorrelation(
        id=str(doc.get("id") or doc.get("title")), title=str(doc.get("title", "correlation")),
        level=str(doc.get("level", "medium")).lower(), type=ctype, rules=[str(r) for r in rules],
        group_by=[str(g) for g in group_by], timespan=parse_duration(c.get("timespan", "5m")), condition=dict(cond),
        tags=tags, techniques=techs, tactics=tacs, name=doc.get("name"), description=str(doc.get("description", "")),
        generate=bool(c.get("generate", False)), ala=dict(doc.get("ala") or {}), path=path, raw=doc,
        author=str(doc.get("author", "")))


def load_rules(paths: Iterable[str | Path], attack: AttackDB | None = None,
               disabled: Iterable[str] = ()) -> tuple[list[SigmaRule], list[SigmaCorrelation], list[str]]:
    """Load rules from files/directories. Returns (rules, correlations, errors)."""
    disabled = set(disabled)
    rules: list[SigmaRule] = []
    correlations: list[SigmaCorrelation] = []
    errors: list[str] = []
    files: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files.extend(sorted(list(p.rglob("*.yml")) + list(p.rglob("*.yaml"))))
        elif p.exists():
            files.append(p)
    for f in files:
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        except yaml.YAMLError as exc:
            errors.append(f"{f}: YAML error: {exc}")
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            try:
                if "correlation" in doc:
                    corr = build_correlation(doc, attack, str(f))
                    if corr.id not in disabled:
                        correlations.append(corr)
                elif "detection" in doc:
                    rule = build_rule(doc, attack, str(f))
                    if rule.id not in disabled:
                        rules.append(rule)
            except (SigmaError, ValueError, re.error, TypeError) as exc:
                errors.append(f"{f}: {doc.get('title', '?')}: {exc}")
    # rules referenced by correlations feed them silently unless they opt in to alerting
    referenced = {r for c in correlations for r in c.rules}
    for r in rules:
        if (r.id in referenced or (r.name and r.name in referenced)) and not r.ala.get("generate", False):
            r.generate = False
    seen: set[str] = set()
    for r in rules:
        if r.id in seen:
            errors.append(f"duplicate rule id {r.id}")
        seen.add(r.id)
    return rules, correlations, errors
