"""Regular expressions that cannot be stalled by hostile text.

Python's ``re`` can need hours for a crafted line of a few thousand characters, and log text is written by attackers.
Rule expressions therefore run on RE2, whose time grows only with the length of the text. The few things RE2 cannot do
(look-around, back-references) still work through ``re``, but only for expressions that are simple enough, and on a
limited length of text.
"""
from __future__ import annotations

import re
import re._constants as _sc
import re._parser as _sre
from typing import Any, Callable

import re2

MAX_FALLBACK_TEXT = 8192
_WORD, _SPACE, _DIGIT = r"\p{L}\p{N}_", r"\s\x0b\x1c-\x1f\x{85}\p{Z}", r"\p{Nd}"
_OUTSIDE = {"w": f"[{_WORD}]", "W": f"[^{_WORD}]", "s": f"[{_SPACE}]", "S": f"[^{_SPACE}]", "d": _DIGIT, "D": r"\P{Nd}",
            "Z": r"\z"}
_INSIDE = {"w": _WORD, "s": _SPACE, "d": _DIGIT}


class UnsafeRegex(ValueError):
    pass


def _translate(pattern: str, multiline: bool) -> str:
    r"""The same expression in RE2's dialect: \w, \s and \d stay Unicode-aware and ``$`` may stand before a final
    line break, as in Python."""
    out: list[str] = []
    i, inside, n = 0, False, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            out.append((_INSIDE if inside else _OUTSIDE).get(nxt, ch + nxt))
            i += 2
            continue
        if inside:
            inside = ch != "]"
        elif ch == "[":
            inside = True
            out.append(ch)
            i += 1
            for c in "^]":                             # a ] in first place is an ordinary character
                if i < n and pattern[i] == c:
                    out.append(c if c == "^" else r"\]")
                    i += 1
            continue
        elif ch == "$" and not multiline:
            out.append(r"(?:\n?\z)")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def compile_search(pattern: str, flags: int = 0) -> Callable[[str], bool]:
    """A function that says whether the pattern occurs in a text. Raises ``re.error`` for a broken expression and
    ``UnsafeRegex`` for one that hostile text could stall."""
    checked = re.compile(pattern, flags)               # syntax errors are reported in Python's words
    opts = re2.Options()
    opts.log_errors = False
    letters = "".join(f for f, bit in (("i", re.IGNORECASE), ("m", re.MULTILINE), ("s", re.DOTALL))
                      if checked.flags & bit)
    if not checked.flags & re.VERBOSE:
        body = re.sub(r"^\(\?[aimsuL]+\)", "", pattern)
        text = _translate(body, bool(checked.flags & re.MULTILINE))
        try:
            search = re2.compile(((f"(?{letters})" if letters else "") + text).encode("utf-8"), opts).search
            return lambda s: search(s.encode("utf-8", "surrogatepass")) is not None
        except (re2.error, UnicodeError):
            pass
    if slow(pattern):
        raise UnsafeRegex("this expression could be stalled by hostile text")
    return lambda s: checked.search(s[:MAX_FALLBACK_TEXT]) is not None


def compile_groups(pattern: str) -> Any:
    """The expression on RE2, for reading named groups. ``re.error`` if it is broken or needs look-around."""
    re.compile(pattern)
    opts = re2.Options()
    opts.log_errors = False
    try:
        return re2.compile(pattern, opts)
    except re2.error as exc:
        raise re.error(f"not allowed here: {exc}") from None


def slow(pattern: str, open_ended_allowed: int = 1) -> bool:
    """For expressions only Python's engine can run: is there a repetition inside a repetition, or are there several
    open-ended ones?"""
    try:
        tree = _sre.parse(pattern)
    except (re.error, RecursionError, OverflowError):
        return True
    open_ended = 0

    def varies(seq: Any) -> bool:
        lo, hi = seq.getwidth()
        return bool(lo != hi)

    def walk(seq: Any) -> bool:
        nonlocal open_ended
        for op, av in seq:
            if op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT):
                if av[1] > 1 and varies(av[2]) and not av[0] == av[1] <= 4:
                    return True
                open_ended += av[1] > 64
            if any(walk(child) for child in _children(op, av)):
                return True
        return False

    return walk(tree) or open_ended > open_ended_allowed


def _children(op: Any, av: Any) -> list[Any]:
    if op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT, getattr(_sc, "POSSESSIVE_REPEAT", None)):
        return [av[2]]
    if op is _sc.SUBPATTERN:
        return [av[3]]
    if op is _sc.BRANCH:
        return list(av[1])
    if op in (_sc.ASSERT, _sc.ASSERT_NOT):
        return [av[1]]
    if op is getattr(_sc, "ATOMIC_GROUP", None):
        return [av]
    if op is _sc.GROUPREF_EXISTS:
        return [x for x in av[1:] if x is not None]
    return []
