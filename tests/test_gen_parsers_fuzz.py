"""Generated: every parser fuzzed with mutated real records (type swaps, deleted keys, byte flips,
truncation, injected junk).

Log sources are attacker-influenced and collectors break. For any input a parser must either reject
it cleanly (``ParseError`` / ``SkipRecord``, counted in source health) or produce events that are
well formed for the rest of ALA: core fields of the right type, valid IPs and ports, a parseable
timestamp. The whole engine (normalise, store, detect, correlate) must then process it without error.
"""
from __future__ import annotations

import random

import pytest
from _genlib import mutate, parser_classes, seeds_for, well_formed

from ala.parsers import Normalizer, ParseError, RawRecord, SkipRecord, create_parser

PER_PARSER = 120
CLASSES = parser_classes()
CASES = [(name, s) for cls, name in CLASSES.items() for s in range(PER_PARSER)]

@pytest.fixture(scope="module")
def engine_ctx(tmp_path_factory):
    from conftest import build_ctx
    c = build_ctx(tmp_path_factory.mktemp("fuzz"))
    yield c
    c.store.close()


@pytest.mark.parametrize("name,seed", CASES, ids=[f"{n}-{s}" for n, s in CASES])
def test_parser_rejects_cleanly_or_emits_well_formed_events(name, seed, engine_ctx):
    cls = next(c for c, n in CLASSES.items() if n == name)
    rng = random.Random(f"{name}:{seed}")
    payload = mutate(rng.choice(seeds_for(cls)), rng)
    rec = RawRecord("t", "fuzz", name, payload)
    try:
        create_parser(name).parse(rec)
    except (ParseError, SkipRecord):
        pass                                                   # clean rejection
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"{name} crashed with {type(exc).__name__}: {exc!s:.200} on {payload!r:.300}")
    res = Normalizer().normalize([rec])
    for ev in res.events:
        problems = well_formed(ev)
        assert not problems, f"{name}: {problems} from {payload!r:.300}"
    engine_ctx.engine.process([RawRecord("t", "fuzz", name, payload)])   # must not raise
