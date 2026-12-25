"""The community rule pack: every rule can fire, the index hides nothing, hostile text cannot stall it, and the
authors stay visible."""
from __future__ import annotations

import gzip
import io
import json
import random
import re
import time
import zipfile

import pytest

from ala.detect.sigma.engine import SigmaEngine
from ala.detect.sigma.pack import CORRECTIONS, convert_zip, load_packs, pack_files, read_pack, write_pack
from ala.detect.sigma.rule import build_rule, string_matcher
from ala.mitre.attack import default_db
from ala.util.saferegex import UnsafeRegex, compile_search, slow
from rule_events import event_for, regex_text

RULES, CORRELATIONS, ERRORS = load_packs(["sigmahq"], default_db())
ENGINE = SigmaEngine(RULES)
EVENTS = {r.id: event_for(r) for r in RULES}


def _regexes() -> list[tuple[str, int]]:
    out: dict[tuple[str, int], None] = {}
    for r in RULES:
        for s in r.selections.values():
            for c in (c for alt in s.alternatives for c in alt):
                if "re" in c.modifiers:
                    flags = (re.I if "i" in c.modifiers else 0) | (re.M if "m" in c.modifiers else 0) | \
                            (re.S if "s" in c.modifiers else 0)
                    out.update(dict.fromkeys((p, flags) for p in c.expected))
    return list(out)


REGEXES = _regexes()


# --------------------------------------------------------------------------------- every rule
def test_the_whole_collection_is_loaded():
    assert not ERRORS and len(RULES) > 3000
    assert len({r.id for r in RULES}) == len(RULES)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_every_rule_fires_and_names_its_author(rule):
    ev = EVENTS[rule.id]
    assert ev is not None, f"no event can trigger {rule.path}"
    assert rule in ENGINE.match(ev)                                  # found through the index, too
    hit = ENGINE.hit_for(rule, ev)
    assert hit.rule_id == rule.id and hit.conditions
    assert rule.author and rule.path.startswith("https://github.com/SigmaHQ/sigma/blob/r")


@pytest.mark.parametrize("part", range(40))
def test_the_index_never_hides_a_match(part):
    """The indexed engine against testing every rule, on events of two rules mixed together."""
    rng = random.Random(part)
    for _ in range(12):
        a, b = rng.sample(RULES, 2)
        ev = json.loads(json.dumps(EVENTS[a.id]))
        other = EVENTS[b.id]
        ev["ala"]["native"] = {**other["ala"]["native"], **ev["ala"]["native"]}
        ev["event"]["original"] = (ev["event"]["original"] + " " + other["event"]["original"]).swapcase()
        want = [r.id for r in ENGINE.candidates(ev) if r.matches(ev)]
        assert [r.id for r in ENGINE.match(ev)] == want


# --------------------------------------------------------------------------------- hostile text
@pytest.mark.parametrize("pattern, flags", REGEXES, ids=[f"re{i}" for i in range(len(REGEXES))])
def test_no_expression_can_be_stalled(pattern, flags):
    find = compile_search(pattern, flags)
    rng = random.Random(pattern)
    base = regex_text(pattern, rng, flags) or "x"
    texts = ["a", " ", "1", '"', "{0}", "a ", "\\", base, base[:-1] or "x", base[: len(base) // 2] or "x"]
    start = time.perf_counter()
    for t in texts:
        find((t * (65536 // len(t) + 1))[:65536])
    assert time.perf_counter() - start < 2.0


@pytest.mark.parametrize("pattern, flags", REGEXES, ids=[f"re{i}" for i in range(len(REGEXES))])
def test_both_engines_give_the_same_answer(pattern, flags):
    find, reference = compile_search(pattern, flags), re.compile(pattern, flags)
    rng = random.Random(pattern)
    hits = 0
    for _ in range(60):
        text = regex_text(pattern, rng, flags)
        if rng.random() < 0.6 and text:                              # damage it a little
            i = rng.randrange(len(text))
            text = text[:i] + rng.choice(["", " ", "\u00a0", "é", "\n", "Z", "0"]) + text[i + rng.randrange(2):]
        text = rng.choice(["", "x ", "\n"]) + text[:300] + rng.choice(["", " y", "\n"])
        want = reference.search(text) is not None
        hits += want
        assert find(text) == want, (pattern, text)
    assert hits


@pytest.mark.parametrize("pattern, text, want", [
    (r"a$", "a\n", True), (r"a$", "a\n\n", False), (r"a\Z", "a\n", False), (r"\w+@x", "é@x", True),
    (r"a\sb", "a\u00a0b", True), (r"[\s,]b", "\u2003b", True), (r"[^\s]b", "\u2003b", False), (r"\d", "\u0663", True),
    (r"[]x]y", "]y", True), (r"[^]x]y", "zy", True), (r"[^]x]y", "]y", False), (r"[$]", "$", True), (r"\$", "$", True),
    (r"(?i)MiMi", "mimi", True), (r"(?s)a.b", "a\nb", True), (r"a.b", "a\nb", False), (r"(?!ab)a", "ac", True),
    (r"(\w)\1", "abb", True), (r"(\w)\1", "abc", False)])
def test_the_dialect_is_pythons(pattern, text, want):
    assert (re.search(pattern, text) is not None) == want
    assert compile_search(pattern)(text) == want


@pytest.mark.parametrize("pattern", [r"(?!x)(a+)+$", r"(?=y)(\w+\s*){5,}", r"(\w+)\1.*.*z", r"(?<=x)(.*,){9}"])
def test_what_only_the_slow_engine_can_run_is_refused(pattern):
    assert slow(pattern)
    with pytest.raises(UnsafeRegex):
        compile_search(pattern)


@pytest.mark.parametrize("pattern", ["*a*b*c*d*e*f*!", "*a?a*a?a*a?a*b", "a*a*a*a*a*a*a*a*b", "*%*%*%*%*%*%!"])
def test_wildcards_cannot_be_stalled(pattern):
    match = string_matcher(pattern)
    start = time.perf_counter()
    assert not match("abcdef%" * 9000) and not match("a" * 65536) and not match("%" * 65536)
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize("part", range(20))
def test_wildcards_agree_with_a_plain_regex(part):
    rng = random.Random(part)
    for _ in range(400):
        pattern = "".join(rng.choice("ab*?B.") for _ in range(rng.randrange(1, 9)))
        text = "".join(rng.choice("abB.\n") for _ in range(rng.randrange(0, 10)))
        cased = rng.random() < 0.5
        rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
        want = re.fullmatch(rx, text, re.S | (0 if cased else re.I)) is not None
        assert string_matcher(pattern, cased)(text) == want, (pattern, text, cased)


# --------------------------------------------------------------------------------- the pack file
def _zip(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


RULE = """title: Test
id: 11111111-1111-4111-8111-111111111111
author: Somebody
level: high
logsource: {product: windows, category: process_creation}
detection: {sel: {CommandLine|contains: evil}, condition: sel}
tags: [attack.t1059]
"""


def test_a_newer_release_replaces_the_bundled_one(tmp_path):
    pack = convert_zip(_zip({"rules/a.yml": RULE, "version.txt": "r2099-01-01"}))
    assert pack["release"] == "r2099-01-01" and pack["rules"][0]["path"] == "rules/a.yml"
    path = write_pack(pack, tmp_path)
    assert pack_files(tmp_path) == [path]
    rules, _, errors = load_packs(["sigmahq"], default_db(), extra_dir=tmp_path)
    assert [r.title for r in rules] == ["Test"] and not errors and rules[0].author == "Somebody"
    older = write_pack({**pack, "release": "r2001-01-01"}, tmp_path / "old")
    assert older not in pack_files(tmp_path / "old")                 # the bundled one is newer


def test_the_same_input_gives_the_same_file(tmp_path):
    data = _zip({"rules/a.yml": RULE})
    a, b = (write_pack(convert_zip(data, "r1"), tmp_path / x).read_bytes() for x in "ab")
    assert a == b and json.loads(gzip.decompress(a))["license"] == "Detection Rule License 1.1"


@pytest.mark.parametrize("name, text", [
    ("rules/x.yml", RULE.replace("evil", "&a [*a]").replace("sel}", "sel")), ("rules/x.yml", "!!python/object/apply:os.system [dir]"),
    ("rules/x.yml", "title: only a title"), ("rules/x.txt", RULE), ("rules/x.yml", b"\xff\xfe\x00broken")])
def test_anything_that_is_not_a_rule_is_left_out(name, text):
    with pytest.raises(ValueError):
        convert_zip(_zip({name: text}))
    assert len(convert_zip(_zip({name: text, "rules/good.yml": RULE}))["rules"]) == 1


def test_archives_are_bounded_and_never_unpacked(tmp_path, monkeypatch):
    bomb = _zip({"rules/good.yml": RULE, "rules/bomb.yml": "a: " + "x" * 3_000_000})
    assert len(convert_zip(bomb)["rules"]) == 1                      # a file over the limit is skipped
    monkeypatch.setattr("ala.detect.sigma.pack.MAX_FILES", 1)
    with pytest.raises(ValueError, match="too large"):
        convert_zip(bomb)
    monkeypatch.undo()
    monkeypatch.chdir(tmp_path)
    assert convert_zip(_zip({"../../evil.yml": RULE}))["rules"][0]["path"] and not list(tmp_path.rglob("*"))


def test_corrections_are_marked():
    doc = {d["id"]: d for d in read_pack(pack_files()[0])["rules"]}
    for rule_id, (_, new, note) in CORRECTIONS.items():
        assert doc[rule_id]["ala"]["note"] == note and new in json.dumps(doc[rule_id])


def test_a_rule_cannot_smuggle_in_ala_settings():
    """Scores, labels and families are ALA's own; a downloaded rule must not be able to set them."""
    pack = convert_zip(_zip({"rules/a.yml": RULE + "ala: {score: 100, labels: [x], generate: false}\ntenants: [other]\n"}))
    assert "ala" not in pack["rules"][0] and "tenants" not in pack["rules"][0]


def test_silent_when_the_event_is_something_else():
    rule = build_rule({"title": "t", "id": "x", "logsource": {"product": "windows"}, "level": "low",
                       "detection": {"s": {"EventID": 4624}, "condition": "s"}})
    assert not SigmaEngine([rule] * 1 + RULES).match({"ala": {"product": "linux", "native": {"EventID": 4624}}})
