"""Small stand-ins for the query engines of Splunk, Elastic, OpenSearch and Wazuh.

They read the generated query or rule text itself, not ALA's tree behind it, and follow each vendor's documented rules:
which operator binds tighter, what ignores case, and above all what happens when a field is missing. A record is a flat
dict of field name to text or number; an absent field is simply not in it.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from xml.etree import ElementTree as ET


def wild(pattern: str, text: str, single: bool = True) -> bool:
    rx = "".join(".*" if c == "*" else "." if c == "?" and single else re.escape(c) for c in pattern)
    return re.fullmatch(rx, text, re.I | re.S) is not None


def in_net(net: str, ip: Any) -> bool:
    try:
        return ipaddress.ip_address(str(ip)) in ipaddress.ip_network(net, strict=False)
    except ValueError:
        return False


class Tokens:
    def __init__(self, text: str, rx: str) -> None:
        self.toks: list[str] = []
        pos, pat = 0, re.compile(r"\s*(?:" + rx + ")", re.S)
        text = text.strip()
        while pos < len(text):
            m = pat.match(text, pos)
            assert m, f"cannot read {text[pos:pos + 60]!r}"
            self.toks.append(m.group().strip())
            pos = m.end()
            while pos < len(text) and text[pos].isspace():
                pos += 1
        self.i = 0

    def peek(self, k: int = 0) -> str:
        return self.toks[self.i + k] if self.i + k < len(self.toks) else ""

    def take(self, want: str | None = None) -> str:
        t = self.peek()
        assert t and (want is None or t == want), f"expected {want}, got {t!r} at {self.toks[max(0, self.i - 4):self.i + 3]}"
        self.i += 1
        return t


def _unquote(t: str, escapes: dict[str, str]) -> str:
    out, i, body = [], 0, t[1:-1]
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            out.append(escapes.get(body[i + 1], "\\" + body[i + 1]))
            i += 2
        else:
            out.append(body[i])
            i += 1
    return "".join(out)


# three truth values: True, False and None ("unknown")
def _and(a: Any, b: Any) -> Any:
    return False if a is False or b is False else None if a is None or b is None else True


def _or(a: Any, b: Any) -> Any:
    return True if a is True or b is True else None if a is None or b is None else False


def _not(a: Any) -> Any:
    return None if a is None else not a


# ------------------------------------------------------------------------------------------------------------- EQL
class EQL:
    RX = (r'"(?:[^"\\]|\\.)*"|\?`[^`]+`|\?[A-Za-z0-9_.@]+|[A-Za-z_]+~?(?=\()|in~|and\b|or\b|not\b|null\b|true\b|false\b|'
          r"==|!=|>=|<=|[><:(),]|-?\d+(?:\.\d+)?(?:e[+-]?\d+)?")
    ESC = {"\\": "\\", '"': '"', "n": "\n", "r": "\r", "t": "\t"}

    def __init__(self, query: str) -> None:
        assert query.startswith("any where ")
        self.text = query[len("any where "):]

    def matches(self, doc: dict[str, Any]) -> bool:
        self.t, self.doc = Tokens(self.text, self.RX), doc
        v = self.either()
        assert self.t.peek() == "", self.t.toks[self.t.i:self.t.i + 5]
        return v is True

    def either(self) -> Any:
        v = self.both()
        while self.t.peek() == "or":
            self.t.take()
            v = _or(v, self.both())
        return v

    def both(self) -> Any:
        v = self.negation()
        while self.t.peek() == "and":
            self.t.take()
            v = _and(v, self.negation())
        return v

    def negation(self) -> Any:
        if self.t.peek() == "not":
            self.t.take()
            return _not(self.negation())
        if self.t.peek() == "(":
            self.t.take()
            v = self.either()
            self.t.take(")")
            return v
        return self.test()

    def value(self) -> Any:
        t = self.t.take()
        if t[0] == '"':
            return _unquote(t, self.ESC)
        return {"null": None, "true": True, "false": False}.get(t, t) if t[0].isalpha() else float(t)

    def values(self) -> list[Any]:
        if self.t.peek() != "(":
            return [self.value()]
        self.t.take()
        out = [self.value()]
        while self.t.peek() == ",":
            self.t.take()
            out.append(self.value())
        self.t.take(")")
        return out

    def field(self) -> Any:
        t = self.t.take()
        assert t[0] == "?", t
        return self.doc.get(t[1:].strip("`"))

    def test(self) -> Any:
        t = self.t.peek()
        if t[0] != "?":
            fn = self.t.take()
            self.t.take("(")
            v = self.field()
            args = []
            while self.t.peek() == ",":
                self.t.take()
                args.append(self.value())
            self.t.take(")")
            if v is None:
                return None
            if fn == "cidrMatch":
                return any(in_net(a, v) for a in args)
            a, s = str(args[0]).lower(), str(v).lower()
            return {"endsWith~": s.endswith(a), "startsWith~": s.startswith(a), "stringContains~": a in s}[fn]
        v, op = self.field(), self.t.take()
        if op in ("==", "!="):
            w = self.value()
            if w is None:                                    # comparing with null is a test for absence
                return (v is None) == (op == "==")
            if v is None:
                return None
            same = v is w if isinstance(w, bool) else float(v) == w if isinstance(w, float) else str(v) == w
            return same == (op == "==")
        if op in (":", "in~"):
            args = self.values()
            if v is None:
                return None
            assert isinstance(v, str), f"':' needs text, {v!r} is not"
            return any(wild(a, v) if op == ":" else a.lower() == v.lower() for a in args)
        w = self.value()
        return None if v is None else {">": v > w, ">=": v >= w, "<": v < w, "<=": v <= w}[op]


# --------------------------------------------------------------------------------------------------- OpenSearch DSL
def dsl(q: dict[str, Any], doc: dict[str, Any]) -> bool:
    (kind, body), = q.items()
    if kind == "bool":
        assert set(body) <= {"filter", "should", "must_not", "minimum_should_match"}, body
        need = body.get("minimum_should_match", 0)
        return all(dsl(x, doc) for x in body.get("filter", [])) and not any(dsl(x, doc) for x in body.get("must_not", [])) \
            and ("should" not in body or sum(dsl(x, doc) for x in body["should"]) >= need)
    if kind == "exists":
        return doc.get(body["field"]) is not None
    (f, arg), = body.items()
    v = doc.get(f)
    if v is None:
        return False
    if isinstance(v, list):                                  # a field with several values matches when one of them does
        return any(dsl(q, {**doc, f: x}) for x in v)
    if kind == "terms":
        return any(str(v) == str(a) for a in arg)
    if kind == "range":
        return all({"gte": v >= n, "gt": v > n, "lte": v <= n, "lt": v < n}[op] for op, n in arg.items())
    if kind == "term":
        if not isinstance(arg, dict):
            return in_net(arg, v) if isinstance(arg, str) and f.endswith(".ip") else v == arg or str(v) == str(arg)
        a, s = str(arg["value"]), str(v)
        return a.lower() == s.lower() if arg.get("case_insensitive") else a == s
    assert kind == "wildcard", kind
    rx, pat, i = "", arg["value"], 0
    while i < len(pat):
        if pat[i] == "\\":
            rx += re.escape(pat[i + 1])
            i += 1
        else:
            rx += {"*": ".*", "?": "."}.get(pat[i], re.escape(pat[i]))
        i += 1
    return re.fullmatch(rx, str(v), (re.I if arg.get("case_insensitive") else 0) | re.S) is not None


# ---------------------------------------------------------------------------------------------------------- Splunk
class SPL:
    """``search`` binds NOT, then OR, then AND; ``where`` binds NOT, then AND, then OR."""
    S_RX = (r'"(?:[^"\\]|\\.)*"|[A-Za-z0-9_.{}@-]+(?:>=|<=|!=|[=><])"(?:[^"\\]|\\.)*"|'
            r"[A-Za-z0-9_.{}@-]+(?:>=|<=|!=|[=><])[^\s()\"]+|NOT\b|OR\b|AND\b|[()]")
    W_RX = (r"""'[^']+'|"(?:[^"\\]|\\.)*"|_raw\b|NOT\b|OR\b|AND\b|[a-z]+(?=\()|>=|<=|[><=(),]|-?\d+(?:\.\d+)?(?:e[+-]?\d+)?""")
    ESC = {"\\": "\\", '"': '"'}

    def __init__(self, query: str) -> None:
        assert query.startswith("search ")
        # a pipe inside quotes is text
        parts = re.split(r'\|(?=(?:[^"\\]|\\.|"(?:[^"\\]|\\.)*")*$)', query[len("search "):]) if "| where" in query \
            else [query[len("search "):]]
        self.search = parts[0]
        self.where = parts[1].strip().removeprefix("where ") if len(parts) > 1 else None
        assert len(parts) <= 2

    def matches(self, doc: dict[str, Any], raw: str = "") -> bool:
        self.doc, self.raw = doc, raw
        self.t = Tokens(self.search, self.S_RX)
        ok = self.s_and()
        assert self.t.peek() == "", self.t.toks[self.t.i:]
        if not ok or self.where is None:
            return ok
        self.t = Tokens(self.where, self.W_RX)
        v = self.w_or()
        assert self.t.peek() == "", self.t.toks[self.t.i:]
        return v is True

    def s_and(self) -> bool:
        v = self.s_or()
        while self.t.peek() not in ("", ")"):
            if self.t.peek() == "AND":
                self.t.take()
            v = self.s_or() and v
        return v

    def s_or(self) -> bool:
        v = self.s_not()
        while self.t.peek() == "OR":
            self.t.take()
            v = self.s_not() or v
        return v

    def s_not(self) -> bool:
        if self.t.peek() == "NOT":
            self.t.take()
            return not self.s_not()
        t = self.t.take()
        if t == "(":
            v = self.s_and()
            self.t.take(")")
            return v
        if t[0] == '"':
            return wild("*" + _unquote(t, self.ESC) + "*", self.raw, single=False)
        f, op, val = re.fullmatch(r"([A-Za-z0-9_.{}@-]+?)(>=|<=|!=|[=><])(.*)", t, re.S).groups()
        val = _unquote(val, self.ESC) if val[:1] == '"' else val
        if f == "index":
            return True
        v = self.doc.get(f)
        if v is None:
            return False
        if op != "=":
            return {">=": float(v) >= float(val), "<=": float(v) <= float(val), ">": float(v) > float(val),
                    "<": float(v) < float(val)}[op]
        if isinstance(v, list):
            return any(wild(val, str(x), single=False) for x in v)
        if re.fullmatch(r"[0-9a-fA-F.:]+/\d+", val):
            return in_net(val, v)
        return wild(val, str(v), single=False)

    def w_or(self) -> Any:
        v = self.w_and()
        while self.t.peek() == "OR":
            self.t.take()
            v = _or(v, self.w_and())
        return v

    def w_and(self) -> Any:
        v = self.w_not()
        while self.t.peek() == "AND":
            self.t.take()
            v = _and(v, self.w_not())
        return v

    def w_not(self) -> Any:
        if self.t.peek() == "NOT":
            self.t.take()
            return _not(self.w_not())
        if self.t.peek() == "(":
            self.t.take()
            v = self.w_or()
            self.t.take(")")
            return v
        fn = self.t.take()
        self.t.take("(")
        args = [self.arg()]
        while self.t.peek() == ",":
            self.t.take()
            args.append(self.arg())
        self.t.take(")")
        if fn in ("isnotnull", "isnull"):
            return (args[0] is None) == (fn == "isnull")
        if fn == "tonumber":
            op, n = self.t.take(), float(self.t.take())
            return None if args[0] is None else {">=": float(args[0]) >= n, "<=": float(args[0]) <= n,
                                                 ">": float(args[0]) > n, "<": float(args[0]) < n}[op]
        if any(a is None for a in args):
            return None
        return in_net(args[0], args[1]) if fn == "cidrmatch" else re.search(args[1], str(args[0])) is not None

    def arg(self) -> Any:
        t = self.t.take()
        if t == "_raw":
            return self.raw
        return self.doc.get(t[1:-1]) if t[0] == "'" else _unquote(t, self.ESC)


# ----------------------------------------------------------------------------------------------------------- Wazuh
def wazuh(xml: str, doc: dict[str, Any], log: str, parents: set[int] | None = None) -> int | None:
    """The ID of the rule that raises an alert, or None. ``parents``: base rules that matched (default: all).

    From Wazuh 4.14's source: every ``<field>`` must be present, ``<match>`` and ``<regex>`` read the whole record,
    several of either in one rule are glued together, and of all rules the first match by level is the answer."""
    rules = sorted(((int(r.get("id")), int(r.get("level")), r) for r in ET.fromstring(xml).iter("rule")),
                   key=lambda x: -x[1])
    own = {i for i, _, _ in rules}

    def fits(r: Any) -> bool:
        for f in r.findall("field"):
            v = doc.get(f.get("name"))
            if v is None or (re.search(f.text, str(v)) is not None) == (f.get("negate") == "yes"):
                return False
        for tag in ("match", "regex"):
            found = r.findall(tag)
            if found:
                hit = re.search("".join(x.text for x in found), log) is not None
                if hit == (found[-1].get("negate") == "yes"):
                    return False
        return True

    for rid, _, r in rules:
        sids = {int(x) for x in r.findtext("if_sid").split(",")}
        assert not sids & own, "a rule that builds on another converted rule can silence others"
        if (parents is None or sids & parents) and fits(r):
            return rid
    return None


def wazuh_windows(v: Any) -> Any:
    """How Wazuh keeps a Windows value: as escaped JSON text."""
    return v.replace("\\", "\\\\").replace('"', '\\"') if isinstance(v, str) else v


def wazuh_log(doc: dict[str, Any], raw: str = "") -> str:
    """The record as the JSON text that ``<match>`` sees."""
    out: dict[str, Any] = {}
    for k, v in doc.items():
        cur = out
        *path, last = k.split(".")
        for p in path:
            cur = cur.setdefault(p, {}) if isinstance(cur.get(p, {}), dict) else {}
        cur[last] = v
    if raw:
        out["message"] = raw
    return json.dumps(out, separators=(",", ":"), ensure_ascii=False)
