"""Generated: differential testing of the Sigma value matchers against an independent reference.

The reference below implements the Sigma specification directly (wildcards ``*``/``?``, escapes
``\\*`` ``\\?`` ``\\\\``, any other backslash literal; case-insensitive unless ``|cased``; ``re`` is an
unanchored search). Each case draws a random command line and a random pattern (half of them derived
from the command line so positives are common) and checks the engine agrees with the reference.
Windows-path values ending in a backslash (``'\\Temp\\'``) are deliberately frequent: real rules use them.
"""
from __future__ import annotations

import random
import re

import pytest

from ala.detect.sigma.rule import build_rule
from ala.mitre.attack import default_db
from ala.parsers import Normalizer, RawRecord

DB = default_db()
N = 180
KINDS = ["exact", "contains", "startswith", "endswith", "contains_all", "any_of", "cased_contains",
         "wildcard", "regex"]
_ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:/-_=',\"()[]{}$%&#~éü"
_WORDS = ["powershell", "cmd.exe", "-enc", "/c", "C:", "Windows", "System32", "Temp", "AppData", "Users",
          "Public", "rundll32", "mshta", "http://198.51.100.7/a", "whoami", "net", "user", "/add", "IEX", "$env"]


# ------------------------------------------------------------------ reference implementation
def _ref_tokens(pattern: str) -> list[tuple[str, str]]:
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(("lit", pattern[i + 1]))
            i += 2
            continue
        out.append(("star", "") if ch == "*" else ("q", "") if ch == "?" else ("lit", ch))
        i += 1
    return out


def _ref_regex(tokens, *, lead_star=False, trail_star=False) -> str:
    body = "".join(".*" if k == "star" else "." if k == "q" else re.escape(v) for k, v in tokens)
    return ("(?:.*)" if lead_star else "") + body + ("(?:.*)" if trail_star else "")


def ref_match(kind_mods: set[str], value: str, target: str) -> bool:
    flags = re.DOTALL | (0 if "cased" in kind_mods else re.IGNORECASE)
    if "re" in kind_mods:
        return re.search(value, target, flags=re.DOTALL) is not None
    toks = _ref_tokens(value)
    rx = _ref_regex(toks, lead_star=bool({"contains", "endswith"} & kind_mods),
                    trail_star=bool({"contains", "startswith"} & kind_mods))
    return re.fullmatch(rx, target, flags) is not None


# ------------------------------------------------------------------ generators
def _rand_text(rng: random.Random, lo=0, hi=60) -> str:
    parts = []
    while len("".join(parts)) < rng.randint(lo, hi):
        r = rng.random()
        if r < 0.45:
            parts.append(rng.choice(_WORDS))
        elif r < 0.65:
            parts.append("\\")                                   # Windows paths
        else:
            parts.append(rng.choice(_ALPHA))
    return "".join(parts).strip() or "x"


def _no_specials(s: str) -> str:
    return s.replace("*", "").replace("?", "")


def _recase(rng, s):
    return "".join(c.upper() if rng.random() < .3 else c.lower() if rng.random() < .3 else c for c in s)


def _piece(rng, target: str, where: str) -> str:
    n = len(target)
    a = rng.randrange(n)
    b = rng.randint(a + 1, n)
    if where == "start":
        a = 0
    if where == "end":
        b = n
    if where == "all":
        a, b = 0, n
    return target[a:b]


def make_case(kind: str, seed: int):
    rng = random.Random(f"{kind}:{seed}")
    target = _no_specials(_rand_text(rng, 1, 70))
    derive = rng.random() < 0.6
    if kind in ("exact", "contains", "startswith", "endswith", "cased_contains"):
        where = {"exact": "all", "startswith": "start", "endswith": "end"}.get(kind, "mid")
        v = _piece(rng, target, where) if derive else _no_specials(_rand_text(rng, 1, 8))
        if kind != "cased_contains" and rng.random() < .5:
            v = _recase(rng, v)
        if rng.random() < 0.35:
            v = v.rstrip("\\") + "\\"                           # realistic '\Temp\' style values
        mods = {"exact": set(), "contains": {"contains"}, "startswith": {"startswith"}, "endswith": {"endswith"},
                "cased_contains": {"contains", "cased"}}[kind]
        return mods, [v], target, "single"
    if kind in ("contains_all", "any_of"):
        vals = [(_piece(rng, target, "mid") if rng.random() < .6 else _no_specials(_rand_text(rng, 1, 6)))
                for _ in range(rng.randint(2, 4))]
        return ({"contains", "all"} if kind == "contains_all" else {"contains"}), vals, target, kind
    if kind == "wildcard":
        base = _piece(rng, target, "all") if derive else _no_specials(_rand_text(rng, 1, 20))
        chars = []
        for c in base:
            r = rng.random()
            chars.append("*" if r < .08 else "?" if r < .14 else c)
        v = "".join(chars)
        if rng.random() < .2:
            v = "\\*" + v                                        # escaped literal star never matches ours
        return set(), [v], target, "single"
    # regex built from a piece of the target with some characters generalised
    piece = _piece(rng, target, "mid") if derive else _no_specials(_rand_text(rng, 1, 10))
    rx = "".join(("." if rng.random() < .15 else "[A-Za-z0-9]" if c.isalnum() and rng.random() < .15
                  else re.escape(c)) for c in piece)
    return {"re"}, [rx], target, "single"


CASES = [(k, s) for k in KINDS for s in range(N)]


def _event(cmd: str) -> dict:
    doc = {"@timestamp": "2026-11-26T10:00:00Z",
           "winlog": {"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational", "computer_name": "WS-1",
                      "record_id": 1, "event_data": {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": cmd}}}
    return Normalizer().normalize([RawRecord("t1", "s1", "windows", doc)]).events[0]


@pytest.mark.parametrize("kind,seed", CASES, ids=[f"{k}-{s}" for k, s in CASES])
def test_engine_agrees_with_sigma_reference(kind, seed):
    mods, values, target, mode = make_case(kind, seed)
    ev = _event(target)
    seen = ev["process"]["command_line"]
    assert seen == target, "normaliser changed the command line; the comparison would be meaningless"
    field = "CommandLine" + "".join(f"|{m}" for m in ("contains", "startswith", "endswith", "all", "re", "cased")
                                    if m in mods)
    r = build_rule({"title": "diff", "id": "diff", "logsource": {"product": "windows", "category": "process_creation"},
                    "detection": {"sel": {field: values if len(values) > 1 else values[0]}, "condition": "sel"}}, DB)
    per_value = [ref_match(mods - {"all"}, v, target) for v in values]
    expected = all(per_value) if mode == "contains_all" else any(per_value)
    assert r.matches(ev) is expected, f"mods={sorted(mods)} values={values!r} target={target!r}"
