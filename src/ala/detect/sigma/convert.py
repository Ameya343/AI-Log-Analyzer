"""Convert ALA's Sigma rules for Splunk (SPL), Elastic (EQL and ES|QL), OpenSearch (query DSL) and Wazuh (rule XML).

One rule set for every SIEM (SRS section 11). A converted rule must find what ALA's own engine finds, so a rule is
first turned into a small tree of tests, with the same value handling the engine uses, and each SIEM renders that
tree. Where a SIEM cannot say the same thing, :class:`NotConvertible` tells why instead of producing a rule that
quietly detects something else.

The usual trap is the *missing* field. In Sigma, "not Image = x" is true for an event without an ``Image``. EQL, ES|QL
and ``where`` in SPL work with three truth values and drop such events, and a Wazuh rule never matches when a field it
names is absent, even a negated one. Negated tests are therefore written so that a missing field counts as "no".
"""
from __future__ import annotations

import ipaddress
import itertools
import math
import re
from dataclasses import dataclass
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from .rule import (SigmaCorrelation, SigmaRule, _fmt_num, _wildcard_tokens, positive_selections, text_variants)
from .sources import (BOOLS, FULL_TEXT, IPS, NUMERIC, NotConvertible, Source, ecs_source, product_of, splunk_source,
                      wazuh_source)

WAZUH_LEVEL = {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 14}
MAX_VALUES = 1200


# ============================================================================================ the tree of tests
@dataclass(frozen=True)
class Atom:
    """One test on one field; any of ``values`` is enough. ``field`` None searches the whole record."""
    op: str                          # glob (values are token lists) | regex | cidr | exists | gt | gte | lt | lte
    field: str | None
    values: tuple = ()
    cased: bool = False
    flags: str = ""


Node = tuple    # ("atom", Atom) | ("and", [Node]) | ("or", [Node]) | ("not", Node)


def _any(nodes: list[Node]) -> Node:
    return nodes[0] if len(nodes) == 1 else ("or", nodes)


def _all(nodes: list[Node]) -> Node:
    return nodes[0] if len(nodes) == 1 else ("and", nodes)


def _condition(c: Any) -> Node:
    mods, every = c.modifiers, "all" in c.modifiers
    join = _all if every else _any
    if "exists" in mods:
        node: Node = ("atom", Atom("exists", c.field))
        return node if c.expected[0] else ("not", node)
    if "fieldref" in mods:
        raise NotConvertible("it compares two fields of the same event")
    for op in ("gt", "gte", "lt", "lte"):
        if op in mods:
            return join([("atom", Atom(op, c.field, (float(v),))) for v in c.expected])
    if "cidr" in mods:
        return ("atom", Atom("cidr", c.field, tuple(c.expected)))
    if "re" in mods:
        flags = "".join(x for x in "ims" if x in mods)
        if every:
            return _all([("atom", Atom("regex", c.field, (v,), flags=flags)) for v in c.expected])
        return ("atom", Atom("regex", c.field, tuple(c.expected), flags=flags))
    groups: list[tuple] = []
    out: list[Node] = []
    for v in c.expected:
        if v is None:
            out.append(("not", ("atom", Atom("exists", c.field))))
        elif isinstance(v, (int, float)) and not isinstance(v, bool) and not mods:
            groups.append((tuple([("lit", _fmt_num(float(v)))]),))
        else:
            groups.append(tuple(tuple(_wildcard_tokens(x)) for x in text_variants(c.field, mods, v)))
    cased = "cased" in mods
    if every:
        out += [("atom", Atom("glob", c.field, g, cased)) for g in groups]
    elif groups:
        out.append(("atom", Atom("glob", c.field, tuple(itertools.chain(*groups)), cased)))
    return join(out)


def tree(rule: SigmaRule) -> Node:
    def walk(n: tuple) -> Node:
        kind = n[0]
        if kind == "sel":
            return _any([_all([_condition(c) for c in alt]) for alt in rule.selections[n[1]].alternatives])
        if kind == "not":
            return ("not", walk(n[1]))
        if kind == "atleast":
            need, parts = n[1], [walk(c) for c in n[2]]
            if math.comb(len(parts), need) > 60:
                raise NotConvertible("its condition counts matches over too many alternatives")
            return _any([_all(list(x)) for x in itertools.combinations(parts, need)])
        return (_all if kind == "and" else _any)([walk(c) for c in n[1]])
    node = _any([walk(c) for c in rule.conditions])
    if sum(len(a.values) for a in atoms(node)) > MAX_VALUES:
        raise NotConvertible(f"it lists more than {MAX_VALUES} values, more than a SIEM query should hold")
    return node


def atoms(node: Node) -> Any:
    if node[0] == "atom":
        yield node[1]
    elif node[0] == "not":
        yield from atoms(node[1])
    else:
        for c in node[1]:
            yield from atoms(c)


def _plain(tokens: tuple) -> str | None:
    """The exact text, for a value without wildcards."""
    return "".join(v for _, v in tokens) if all(k == "lit" for k, _ in tokens) else None


def _slashes(pattern: str, one: str, two: str) -> str:
    """Rewrites the backslashes of an escaped text for a log that stores them more than once: ``one`` for a single
    one, ``two`` for a pair, as in ``\\\\server``."""
    return re.sub(r"(?:\\\\)+", lambda m: one if len(m[0]) == 2 else two * (len(m[0]) // 4) + one * (len(m[0]) // 2 % 2),
                  pattern)


def _glob_regex(tokens: tuple, *, stored: tuple[str, str] | None = None) -> str:
    """A regular expression without the anchors a leading or trailing ``*`` makes pointless."""
    toks = list(tokens)
    if toks and all(k == "star" for k, _ in toks):
        return ""
    head = toks and toks[0][0] == "star"
    tail = toks and toks[-1][0] == "star"
    body = "".join(".*" if k == "star" else "." if k == "q" else
                   _slashes(re.escape(v), *stored) if stored else re.escape(v) for k, v in toks[1 if head else 0:len(toks) - (1 if tail else 0)])
    return ("" if head else "^") + body + ("" if tail else "$")


def _alternation(patterns: list[str]) -> str:
    return patterns[0] if len(patterns) == 1 else "(?:" + "|".join(patterns) + ")"


def _ip_prefix(tokens: tuple) -> str | None:
    """"10.*" as a network, for fields that hold addresses rather than text."""
    if len(tokens) != 2 or tokens[1][0] != "star" or tokens[0][0] != "lit":
        return None
    m = re.fullmatch(r"((?:\d{1,3}\.){1,3})", tokens[0][1])
    if m:
        octets = m[1].strip(".").split(".")
        net = ".".join(octets + ["0"] * (4 - len(octets))) + f"/{8 * len(octets)}"
    elif re.fullmatch(r"[0-9a-fA-F]{4}:", tokens[0][1]):
        net = tokens[0][1] + ":/16"
    else:
        return None
    try:
        return str(ipaddress.ip_network(net))
    except ValueError:
        return None


class _Base:
    target = ""
    siem = ""

    def source(self, rule: SigmaRule) -> Source:
        raise NotImplementedError

    def name(self, src: Source, field: str | None) -> str:
        if field is None:
            raise NotConvertible(f"it searches the whole log text, which {self.siem} rules of this kind cannot do")
        return src.fields(field)


# ======================================================================================================= Splunk
class SplunkConverter(_Base):
    """A plain ``search`` where possible (fast, uses the index); regular expressions, single-character wildcards and
    literal stars need ``where``, whose tests are guarded against missing fields."""
    target, siem = "splunk", "Splunk"

    def __init__(self, sources: dict[str, str] | None = None) -> None:
        self.sources = sources or {}

    def source(self, rule: SigmaRule) -> Source:
        return _override(rule, self.sources, splunk_source, "terms")

    @staticmethod
    def _q(v: str) -> str:
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'

    @staticmethod
    def _needs_where(a: Atom) -> bool:
        return a.op == "regex" or a.op == "glob" and any(
            k == "q" or k == "lit" and "*" in v for toks in a.values for k, v in toks)

    # ---- search
    def _s_atom(self, src: Source, a: Atom) -> str:
        if a.field is None:
            return self._or([self._q("".join("*" if k != "lit" else v for k, v in t)) for t in a.values])
        f = self.name(src, a.field)
        if a.op == "exists":
            return f'{f}="*"'
        if a.op == "cidr":
            return self._or([f'{f}="{v}"' for v in a.values])
        if a.op != "glob":
            return f"{f}{ {'gt': '>', 'gte': '>=', 'lt': '<', 'lte': '<='}[a.op] }{a.values[0]:g}"
        return self._or([f'{f}={self._q("".join("*" if k != "lit" else v for k, v in t))}' for t in a.values])

    # ---- where
    def _w_atom(self, src: Source, a: Atom, negated: bool) -> str:
        f = "_raw" if a.field is None else "'" + self.name(src, a.field) + "'"
        if a.op == "exists":
            return f"isnotnull({f})"
        if a.op == "cidr":
            test = self._or([f'cidrmatch("{v}", {f})' for v in a.values])
        elif a.op == "regex":
            flags = f"(?{a.flags})" if a.flags else ""
            test = self._or([f"match({f}, {self._q(flags + str(v))})" for v in a.values])
        elif a.op == "glob":
            rx = _alternation([_glob_regex(t) for t in a.values])
            test = f"match({f}, {self._q(('(?s)' if a.cased else '(?is)') + rx)})"
        else:
            test = f"tonumber({f}){ {'gt': '>', 'gte': '>=', 'lt': '<', 'lte': '<='}[a.op] }{a.values[0]:g}"
        return f"(isnotnull({f}) AND {test})" if negated and a.field is not None else test

    @staticmethod
    def _or(parts: list[str]) -> str:
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"

    def _node(self, src: Source, n: Node, where: bool, negated: bool = False) -> str:
        if n[0] == "atom":
            return self._w_atom(src, n[1], negated) if where else self._s_atom(src, n[1])
        if n[0] == "not":
            inner = self._node(src, n[1], where, True)
            return f"NOT {inner}" if inner.startswith("(") else f"NOT ({inner})"
        glue = " AND " if n[0] == "and" else " OR "
        return "(" + glue.join(self._node(src, c, where, negated) for c in n[1]) + ")"

    def expression(self, rule: SigmaRule) -> tuple[str, str, bool]:
        """(log source terms, tests, whether the tests need ``where``)"""
        src, node = self.source(rule), tree(rule)
        where = any(self._needs_where(a) for a in atoms(node))
        return src.terms, self._node(src, node, where), where

    def convert(self, rule: SigmaRule, index: str = "*") -> str:
        terms, tests, where = self.expression(rule)
        base = f"search index={index} {terms}"
        return f"{base} | where {tests}" if where else f"{base} {tests}"

    def convert_correlation(self, corr: SigmaCorrelation, rules: dict[str, SigmaRule], index: str = "*") -> str:
        base = [rules[r] for r in corr.rules if r in rules]
        parts = []
        for b in base:
            terms, tests, where = self.expression(b)
            if where:
                raise NotConvertible("one of its rules needs a regular expression, which cannot be counted this way")
            parts.append(f"({terms} {tests})")
        if not parts:
            raise NotConvertible("the rules it counts are not there")
        names = self.source(base[0]).fields
        groups = [names(g) for g in corr.group_by]
        op, val, sym = _threshold(corr)
        stat = f"dc({names(str(corr.condition['field']))}) as value_count" if corr.type == "value_count" else \
            "count as event_count"
        return (f"search index={index} {self._or(parts)} | bin _time span={int(corr.timespan.total_seconds())}s "
                f"| stats {stat} by _time{''.join(' ' + g for g in groups)} "
                f"| where {stat.split()[-1]}{sym}{val}")


def _threshold(corr: SigmaCorrelation) -> tuple[str, Any, str]:
    if corr.type not in ("event_count", "value_count"):
        raise NotConvertible("it follows an order of events, which only ALA evaluates")
    op, val = next(((k, v) for k, v in corr.condition.items() if k != "field"), ("gte", 1))
    return op, val, {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "==", "neq": "!="}[op]


def _source_keys(rule: SigmaRule) -> tuple[str, str, str]:
    p, g = product_of(rule), rule.logsource.get
    return f"{p}/{g('service') or ''}".lower(), f"{p}/{g('category') or ''}".lower(), p


def _override(rule: SigmaRule, sources: dict[str, str], default: Any, what: str) -> Source:
    """The administrator's own place for a log source, as "product/service", "product/category" or "product"."""
    from dataclasses import replace
    src = default(rule)
    own = next((sources[k] for k in _source_keys(rule) if k in sources), None)
    return replace(src, **{what: own}) if own else src


# ====================================================================================================== Elastic
class _ECSConverter(_Base):
    siem = "Elastic"

    def __init__(self, sources: dict[str, str] | None = None) -> None:
        self.sources = sources or {}

    def source(self, rule: SigmaRule) -> Source:
        return _override(rule, self.sources, lambda r: ecs_source(r, self.siem), "index")

    def _checked(self, src: Source, a: Atom) -> str:
        f = self.name(src, a.field)
        if f in FULL_TEXT:
            raise NotConvertible(f"{self.siem} stores this text word by word, where exact patterns cannot be searched")
        if a.op == "regex":
            raise NotConvertible(f"{self.siem} regular expressions follow other rules than Sigma's")
        if a.op == "cidr" and f not in IPS:
            raise NotConvertible(f"{self.siem} does not store {f} as an address")
        return f

    @staticmethod
    def _typed(f: str, a: Atom) -> list[tuple[str, Any]] | None:
        """(kind, value) for fields that hold numbers, addresses or yes/no; None for text."""
        if a.op != "glob" or f not in NUMERIC | IPS | BOOLS:
            return None
        out: list[tuple[str, Any]] = []
        for t in a.values:
            text = _plain(t)
            if f in BOOLS and text and text.lower() in ("true", "false"):
                out.append(("value", text.lower() == "true"))
            elif f in NUMERIC and text and re.fullmatch(r"\d+|0x[0-9a-fA-F]+", text):
                out.append(("value", int(text, 0)))
            elif f in IPS and (net := _ip_prefix(t)):
                out.append(("cidr", net))
            elif f in IPS and text and re.fullmatch(r"[0-9a-fA-F.:]+", text):
                out.append(("value", text))
            elif f in IPS and text in ("", "-"):           # how Windows writes "no address"; here the field is absent
                out.append(("missing", None))
            else:
                raise NotConvertible(f"it searches for text in {f}, which holds no text")
        return out


class EQLConverter(_ECSConverter):
    """EQL for Elastic Security rules: ``:`` ignores case and knows wildcards, ``?field`` may be missing."""
    target = "eql"

    @staticmethod
    def _q(v: str) -> str:
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace(
            "\t", "\\t") + '"'

    @staticmethod
    def _f(name: str) -> str:
        return "?" + (f"`{name}`" if re.search(r"[^A-Za-z0-9_.@]", name) else name)

    def _values(self, f: str, tokens: list[tuple]) -> list[str]:
        """Literal ``*`` and ``?`` would act as wildcards after ``:``, so those values use functions instead."""
        easy, out = [], []
        for t in tokens:
            if not any(k == "lit" and ("*" in v or "?" in v) for k, v in t):
                easy.append(self._q("".join(v for _, v in t)))
                continue
            kinds = [k for k, _ in t]
            fn = {("lit",): "", ("star", "lit"): "endsWith~", ("lit", "star"): "startsWith~",
                  ("star", "lit", "star"): "stringContains~"}.get(tuple(kinds))
            if fn is None:
                raise NotConvertible("it mixes wildcards with a literal * or ?")
            lit = self._q(next(v for k, v in t if k == "lit"))
            out.append(f"{fn}({f}, {lit})" if fn else f"{f} in~ ({lit})")
        if easy:
            out.insert(0, f"{f} : {easy[0]}" if len(easy) == 1 else f"{f} : ({', '.join(easy)})")
        return out

    def _atom(self, src: Source, a: Atom, negated: bool) -> str:
        name = self._checked(src, a)
        f = self._f(name)
        if a.op == "exists":
            return f"{f} != null"
        typed = self._typed(name, a)
        if typed is not None:
            parts = [f'cidrMatch({f}, "{v}")' if k == "cidr" else
                     f"{f} == {str(v).lower() if isinstance(v, bool) else v if isinstance(v, int) else self._q(v)}"
                     for k, v in typed if k != "missing"]
            if any(k == "missing" for k, _ in typed):
                return f"({f} == null" + (f" or ({f} != null and ({' or '.join(parts)}))" if parts else "") + ")"
        elif a.op == "cidr":
            parts = [f"cidrMatch({f}, {', '.join(self._q(str(v)) for v in a.values)})"]
        elif a.op == "glob":
            parts = self._values(f, list(a.values))
        elif name in NUMERIC:
            parts = [f"{f} { {'gt': '>', 'gte': '>=', 'lt': '<', 'lte': '<='}[a.op] } {a.values[0]:g}"]
        else:
            raise NotConvertible(f"Elastic does not store {name} as a number")
        test = parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"
        return f"({f} != null and {test})" if negated else test

    def _node(self, src: Source, n: Node, negated: bool = False) -> str:
        if n[0] == "atom":
            return self._atom(src, n[1], negated)
        if n[0] == "not":
            inner = self._node(src, n[1], True)
            return f"not {inner}" if inner.startswith("(") else f"not ({inner})"
        return "(" + f" {n[0]} ".join(self._node(src, c, negated) for c in n[1]) + ")"

    def scope(self, src: Source) -> str:
        alts = [" and ".join(f"{self._f(f)} : " + (self._q(v[0]) if len(v) == 1 else
                                                   "(" + ", ".join(self._q(x) for x in v) + ")") for f, v in alt)
                for alt in src.any_of]
        return alts[0] if len(alts) == 1 else "(" + " or ".join(f"({x})" for x in alts) + ")" if alts else ""

    def query(self, rule: SigmaRule) -> tuple[str, list[str]]:
        """(EQL, index patterns)"""
        src = self.source(rule)
        scope, tests = self.scope(src), self._node(src, tree(rule))
        return "any where " + (f"{scope} and {tests}" if scope else tests), src.index.split(",")

    def convert(self, rule: SigmaRule) -> str:
        q, index = self.query(rule)
        return f"// index: {', '.join(index)}\n{q}"


class ESQLConverter(_ECSConverter):
    target = "esql"

    @staticmethod
    def _q(v: str) -> str:
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'

    @staticmethod
    def _f(name: str) -> str:
        return ".".join(f"`{p}`" if re.search(r"[^A-Za-z0-9_@]", p) else p for p in name.split("."))

    def _like(self, tokens: tuple) -> str:
        """LIKE patterns: ``*`` and ``?`` are wildcards, a backslash makes the next character literal."""
        return self._q("".join(re.sub(r"([\\*?])", r"\\\1", v.lower()) if k == "lit" else v for k, v in tokens))

    def _atom(self, src: Source, a: Atom, negated: bool) -> str:
        name = self._checked(src, a)
        f = self._f(name)
        if a.op == "exists":
            return f"{f} IS NOT NULL"
        typed = self._typed(name, a)
        if typed is not None:
            parts = [f'CIDR_MATCH({f}, "{v}")' if k == "cidr" or isinstance(v, str) else f"{f} == {str(v).lower()}"
                     for k, v in typed if k != "missing"]
            if any(k == "missing" for k, _ in typed):
                return f"({f} IS NULL" + (f" OR ({f} IS NOT NULL AND ({' OR '.join(parts)}))" if parts else "") + ")"
        elif a.op == "cidr":
            parts = [f"CIDR_MATCH({f}, {', '.join(self._q(str(v)) for v in a.values)})"]
        elif a.op == "glob":
            parts = [f"TO_LOWER({f}) == {self._q(text.lower())}" if (text := _plain(t)) is not None else
                     f"TO_LOWER({f}) LIKE {self._like(t)}" for t in a.values]
        elif name in NUMERIC:
            parts = [f"{f} { {'gt': '>', 'gte': '>=', 'lt': '<', 'lte': '<='}[a.op] } {a.values[0]:g}"]
        else:
            raise NotConvertible(f"Elastic does not store {name} as a number")
        test = parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"
        return f"({f} IS NOT NULL AND {test})" if negated else test

    def _node(self, src: Source, n: Node, negated: bool = False) -> str:
        if n[0] == "atom":
            return self._atom(src, n[1], negated)
        if n[0] == "not":
            inner = self._node(src, n[1], True)
            return f"NOT {inner}" if inner.startswith("(") else f"NOT ({inner})"
        return "(" + f" {n[0].upper()} ".join(self._node(src, c, negated) for c in n[1]) + ")"

    def where(self, rule: SigmaRule) -> tuple[Source, str]:
        src = self.source(rule)
        alts = [" AND ".join(f"{self._f(f)} IN ({', '.join(self._q(x) for x in v)})" for f, v in alt) for alt in src.any_of]
        scope = alts[0] if len(alts) == 1 else "(" + " OR ".join(f"({x})" for x in alts) + ")" if alts else ""
        tests = self._node(src, tree(rule))
        return src, f"{scope} AND {tests}" if scope else tests

    def convert(self, rule: SigmaRule) -> str:
        src, where = self.where(rule)
        return f"FROM {src.index} | WHERE {where}"

    def convert_correlation(self, corr: SigmaCorrelation, rules: dict[str, SigmaRule]) -> str:
        base = [self.where(rules[r]) for r in corr.rules if r in rules]
        if not base:
            raise NotConvertible("the rules it counts are not there")
        src = base[0][0]
        _, val, sym = _threshold(corr)
        groups = ", ".join(self._f(src.fields(g)) for g in corr.group_by)
        stat = f"COUNT_DISTINCT({self._f(src.fields(str(corr.condition['field'])))})" if corr.type == "value_count" \
            else "COUNT(*)"
        mins = max(1, int(corr.timespan.total_seconds() // 60))
        index = ",".join(dict.fromkeys(x for s, _ in base for x in s.index.split(",")))
        return (f"FROM {index} | WHERE {' OR '.join(f'({w})' for _, w in base)} "
                f"| EVAL window = DATE_TRUNC({mins} minutes, @timestamp) "
                f"| STATS metric = {stat} BY window{', ' + groups if groups else ''} | WHERE metric {sym} {val}")


# =================================================================================================== OpenSearch
class OpenSearchConverter(_ECSConverter):
    """Query DSL for OpenSearch monitors. ``must_not`` treats a missing field the way Sigma does."""
    target, siem = "opensearch", "OpenSearch"

    def _glob(self, f: str, tokens: tuple) -> dict[str, Any]:
        text = _plain(tokens)
        if text is not None:
            return {"term": {f: {"value": text, "case_insensitive": True}}}
        pattern = "".join(re.sub(r"([\\*?])", r"\\\1", v) if k == "lit" else v for k, v in tokens)
        return {"wildcard": {f: {"value": pattern, "case_insensitive": True}}}

    def _atom(self, src: Source, a: Atom) -> dict[str, Any]:
        f = self._checked(src, a)
        if a.op == "exists":
            return {"exists": {"field": f}}
        typed = self._typed(f, a)
        if typed is not None:
            parts: list[dict[str, Any]] = [{"bool": {"must_not": [{"exists": {"field": f}}]}} if k == "missing" else
                                           {"term": {f: v}} for k, v in typed]
        elif a.op == "cidr":
            parts = [{"term": {f: str(v)}} for v in a.values]
        elif a.op == "glob":
            parts = [self._glob(f, t) for t in a.values]
        elif f in NUMERIC:
            return {"range": {f: {a.op: a.values[0]}}}
        else:
            raise NotConvertible(f"OpenSearch does not store {f} as a number")
        return parts[0] if len(parts) == 1 else {"bool": {"should": parts, "minimum_should_match": 1}}

    def _node(self, src: Source, n: Node) -> dict[str, Any]:
        if n[0] == "atom":
            return self._atom(src, n[1])
        if n[0] == "not":
            return {"bool": {"must_not": [self._node(src, n[1])]}}
        parts = [self._node(src, c) for c in n[1]]
        return {"bool": {"filter": parts}} if n[0] == "and" else {"bool": {"should": parts, "minimum_should_match": 1}}

    def query(self, rule: SigmaRule) -> tuple[dict[str, Any], list[str]]:
        src = self.source(rule)
        node = self._node(src, tree(rule))
        alts = [{"bool": {"filter": [{"terms": {f: list(v)}} for f, v in alt]}} for alt in src.any_of]
        scope = alts[0]["bool"]["filter"] if len(alts) == 1 else \
            [{"bool": {"should": alts, "minimum_should_match": 1}}] if alts else []
        return {"bool": {"filter": [*scope, node]}}, src.index.split(",")

    def convert(self, rule: SigmaRule) -> str:
        import json
        q, index = self.query(rule)
        return json.dumps({"indices": index, "query": q}, indent=2)


# ======================================================================================================== Wazuh
class WazuhConverter(_Base):
    """One Wazuh rule per alternative. Three things about Wazuh shape the result:

    * a rule does not match when a field it names is missing, not even with ``negate``. Exceptions are therefore looked
      for in the whole record, which Wazuh keeps as JSON text, with one negated ``<match>``;
    * the usual level 0 "exception" child rule is avoided: when it matches, Wazuh stops there, and every other rule for
      that event, its own included, stays silent;
    * Windows values are kept escaped, so one backslash is stored as two (four in the JSON text).
    """
    target, siem = "wazuh", "Wazuh"
    MAX_ENTRIES = 40

    def __init__(self, sources: dict[str, str] | None = None) -> None:
        self.sources = sources or {}

    def source(self, rule: SigmaRule) -> Source:
        from dataclasses import replace
        src = wazuh_source(rule)
        own = next((self.sources[k] for k in _source_keys(rule) if k in self.sources), None)
        return replace(src, parents=tuple(int(x) for x in re.findall(r"\d+", own))) if own else src

    @staticmethod
    def _quote(p: str) -> str:
        return p.replace('"', '\\\\{0,3}"')

    def _regex(self, a: Atom, windows: bool) -> str:
        if a.op == "regex":
            if windows and any(re.search(r'\\\\|"', str(v)) for v in a.values):
                raise NotConvertible("its regular expression looks for backslashes or quotes, which Wazuh stores differently")
            return (f"(?{a.flags})" if a.flags else "") + _alternation([str(v) for v in a.values])
        if a.op == "cidr":
            return "(?i)" + _alternation([f"^{_cidr_regex(str(v))}" for v in a.values])
        if a.op == "glob":
            rx = [_glob_regex(t, stored=(r"\\{1,2}+", r"\\{3,4}+") if windows else None) for t in a.values]
            if "" in rx:
                return ".*"
            return ("(?s)" if a.cased else "(?is)") + _alternation([self._quote(x) if windows else x for x in rx])
        raise NotConvertible("Wazuh rules cannot compare numbers")

    def _test(self, src: Source, a: Atom) -> str:
        name = self.name(src, a.field)
        rx = ".+" if a.op == "exists" else self._regex(a, name.startswith("win."))
        if len(rx) > 6000:
            raise NotConvertible("it lists more values than one Wazuh rule can hold")
        return f'<field name="{xml_escape(name)}" type="pcre2">{xml_escape(rx)}</field>'

    # ---- tests on the JSON text of the whole record
    _CHAR = r'(?:[^"\\]|\\.)'

    def _json_text(self, tokens: tuple) -> str:
        return "".join(self._CHAR + "*" if k == "star" else self._CHAR if k == "q" else
                       self._quote(_slashes(re.escape(v), r"\\{1,4}+", r"\\{3,8}+")) for k, v in tokens)

    def _in_record(self, src: Source, a: Atom) -> str:
        if a.field is None:
            if a.op != "glob":
                raise NotConvertible("its exceptions search the whole log text with a regular expression")
            return _alternation([self._json_text(t).removeprefix(self._CHAR + "*").removesuffix(self._CHAR + "*")
                                 for t in a.values])
        path = self.name(src, a.field).split(".")
        key = f'"{re.escape(path[-1])}":\\s*'
        if len(path) > 2 and path[0] != "win":                   # a common word such as "type": inside its parent only
            key = f'"{re.escape(path[-2])}":\\s*\\{{(?:[^{{}}]|\\{{[^{{}}]*\\}})*?' + key
        if a.op == "exists":
            return key + r'(?!""|null)'
        if a.op == "cidr":
            values = [_cidr_regex(str(v)).removesuffix("$") + ('"' if _cidr_regex(str(v)).endswith("$") else "")
                      for v in a.values]
            return key + '"' + _alternation(values)
        if a.op == "glob":
            return key + _alternation([
                (r'"?' if not t or t[0][0] != "star" else r'"') + self._json_text(t).removesuffix(self._CHAR + "*")
                + ("" if t and t[-1][0] == "star" else r'"?\s*[,}\]]') for t in a.values])
        raise NotConvertible("its exceptions use a regular expression or a number, which Wazuh cannot negate safely")

    def _all_in_record(self, src: Source, tests: list[Atom]) -> str:
        return "".join(f"(?=.*?{'(?-i:' if a.cased else '(?:'}{self._in_record(src, a)}))" for a in tests)

    def _terms(self, n: Node) -> list[tuple[list[Atom], list[Node]]]:
        """Alternatives, each with the tests that must hold and the exceptions that must not."""
        if n[0] == "atom":
            return [([n[1]], [])]
        if n[0] == "not":
            inner = self._terms(n[1])
            if not any(nested for _, nested in inner):
                return [([], [n[1]])]
            # an exception to an exception: not (A and not B) is the same as (not A) or B
            return self._terms(_all([_any(([("not", _all([("atom", a) for a in must]))] if must else []) + nested)
                                     for must, nested in inner]))
        parts = [self._terms(c) for c in n[1]]
        if n[0] == "or":
            out = [t for p in parts for t in p]
        else:
            if math.prod(len(p) for p in parts) > self.MAX_ENTRIES:
                raise NotConvertible(f"it would need more than {self.MAX_ENTRIES} Wazuh rules")
            out = [(sum((t[0] for t in combo), []), sum((t[1] for t in combo), [])) for combo in itertools.product(*parts)]
        if len(out) > self.MAX_ENTRIES:
            raise NotConvertible(f"it would need more than {self.MAX_ENTRIES} Wazuh rules")
        return out

    def entries(self, rule: SigmaRule) -> tuple[Source, list[list[str]]]:
        """The base rules to build on and, for each Wazuh rule needed, its tests as XML."""
        src = self.source(rule)
        scopes = [[f'<field name="{f}" type="pcre2">^(?:{"|".join(xml_escape(re.escape(x)) for x in v)})$</field>'
                   for f, v in alt] for alt in src.any_of] or [[]]
        out: list[list[str]] = []
        for must, exceptions in self._terms(tree(rule)):
            tests = [self._test(src, a) for a in must if a.field is not None]
            words = [a for a in must if a.field is None]
            if words:                                            # Wazuh joins several <regex> lines into one text
                tests.append(f'<regex type="pcre2">{xml_escape("(?is)^" + self._all_in_record(src, words))}</regex>')
            unless = [self._all_in_record(src, t) for ex in exceptions for t, _ in self._terms(ex)]
            if unless:
                rx = "(?is)^" + _alternation(unless)
                if len(rx) > 12000:
                    raise NotConvertible("its list of exceptions is longer than one Wazuh rule can hold")
                tests.append(f'<match type="pcre2" negate="yes">{xml_escape(rx)}</match>')
            out += [scope + tests for scope in scopes]
        if len(out) > self.MAX_ENTRIES:
            raise NotConvertible(f"it would need more than {self.MAX_ENTRIES} Wazuh rules")
        return src, out

    def xml(self, rule: SigmaRule, ids: list[int], src: Source, entries: list[list[str]]) -> str:
        lines = [f"  <!-- {_comment(rule.title)} | Sigma {_comment(rule.id)}"
                 + (f" | by {_comment(rule.author)}" if rule.author else "") + " -->"]
        for rid, tests in zip(ids, entries):
            lines.append(f'  <rule id="{rid}" level="{WAZUH_LEVEL.get(rule.level, 8)}">')
            lines.append(f"    <if_sid>{', '.join(map(str, src.parents))}</if_sid>")
            lines += [f"    {t}" for t in tests]
            lines.append(f'    <info type="text">Sigma rule {xml_escape(rule.id)}</info>')
            lines.append(f"    <description>{xml_escape(rule.title)}</description>")
            if rule.techniques:
                lines.append("    <mitre>" + "".join(f"<id>{t}</id>" for t in rule.techniques) + "</mitre>")
            lines.append("  </rule>")
        return "\n".join(lines)

    def convert(self, rule: SigmaRule, base_id: int = 100500) -> str:
        src, entries = self.entries(rule)
        return ('<group name="ala,sigma,">\n' + self.xml(rule, list(range(base_id, base_id + len(entries))), src, entries)
                + "\n</group>")

    def convert_correlation(self, corr: SigmaCorrelation, base_rule_ids: list[int], rule_id: int) -> str:
        op, val, _ = _threshold(corr)
        if corr.type == "value_count" or op not in ("gt", "gte"):
            raise NotConvertible("Wazuh can only count events, not different values")
        same = "".join(f"<same_field>{xml_escape(g if '.' in g else 'win.eventdata.' + g[:1].lower() + g[1:])}</same_field>"
                       for g in corr.group_by)
        return (f'<rule id="{rule_id}" level="{WAZUH_LEVEL.get(corr.level, 10)}" frequency="{int(val) + (op == "gt")}" '
                f'timeframe="{int(corr.timespan.total_seconds())}">\n'
                f"  <if_matched_sid>{','.join(str(i) for i in base_rule_ids)}</if_matched_sid>\n  {same}\n"
                f"  <description>{xml_escape(corr.title)} (ALA correlation {xml_escape(corr.id)})</description>\n"
                f"</rule>")


def _comment(s: str) -> str:
    return re.sub(r"-{2,}", "-", " ".join(xml_escape(s).split())).strip("-")


def _cidr_regex(cidr: str) -> str:
    """Wazuh has no network test for these fields, so a network becomes a pattern for its addresses."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version == 4:
        parts = []
        for i, first in enumerate(net.network_address.packed):
            bits = min(8, max(0, net.prefixlen - 8 * i))
            if bits == 0:
                parts.append(r"\d{1,3}")
            else:
                parts.append(_alternation([str(x) for x in range(first, first + 2 ** (8 - bits))]))
        return r"\.".join(parts) + "$"
    if net.prefixlen == 128:
        return re.escape(str(net.network_address)) + "$"
    if net.prefixlen <= 16:
        first = int.from_bytes(net.network_address.packed[:2], "big")
        if first >= 0x1000:
            digits = [sorted({f"{x:04x}"[i] for x in range(first, first + 2 ** (16 - net.prefixlen))}) for i in range(4)]
            return "".join(d[0] if len(d) == 1 else "[" + "".join(d) + "]" for d in digits) + ":"
    raise NotConvertible(f"the network {cidr} cannot be written as a Wazuh pattern")


CONVERTERS = {"splunk": SplunkConverter, "spl": SplunkConverter, "elastic": EQLConverter, "eql": EQLConverter,
              "esql": ESQLConverter, "es|ql": ESQLConverter, "opensearch": OpenSearchConverter, "wazuh": WazuhConverter}


def convert(rule: SigmaRule, target: str) -> str:
    """Raises :class:`NotConvertible` when that SIEM cannot express the rule."""
    cls = CONVERTERS.get(target.lower())
    if cls is None:
        raise ValueError(f"unknown target {target}")
    return cls().convert(rule)


__all__ = ["Atom", "CONVERTERS", "EQLConverter", "ESQLConverter", "NotConvertible", "OpenSearchConverter", "SplunkConverter",
           "WazuhConverter", "atoms", "convert", "positive_selections", "tree"]
