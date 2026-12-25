"""Generated property tests for scoring: severity bands, noisy-or, the detection blend, merged-detection
re-scoring, the incident formula and kill-chain stage counting (checked against brute force).

The key invariants an auditor relies on:
* every score is an integer in [0, 100] whatever the inputs (NaN, out-of-range, missing);
* more evidence never lowers a score;
* ML-only evidence stays below the paging threshold unless it is strong on its own;
* a detection's score can be recomputed exactly from the components stored in its explanation.
"""
from __future__ import annotations

import itertools
import math
import random
from types import SimpleNamespace

import pytest

from ala.correlate.killchain import incident_score, ordered_stages
from ala.detect.scoring import ANOMALY_ALONE, CLASSIFIER_POSITIVE, ML_ONLY_CAP, blend, combine_components
from ala.mitre.attack import default_db
from ala.schema.models import LEVEL_FLOOR, RuleHit, noisy_or, severity_for

LEVELS = list(LEVEL_FLOOR) + ["unknown-level"]
SOURCES = ["sigma", "correlation", "analytic", "ids", "external"]


def _odd(rng: random.Random):
    return rng.choice([None, float("nan"), float("inf"), -float("inf"), -0.5, 1.5, 0.0, 1.0])


def _prob(rng: random.Random, odd: float = 0.1):
    return _odd(rng) if rng.random() < odd else rng.random()


def _hit(rng: random.Random, i: int) -> RuleHit:
    return RuleHit(rule_id=f"r{i}", title=f"rule {i}", level=rng.choice(LEVELS), source=rng.choice(SOURCES),
                   score=rng.choice([None, None, rng.randint(0, 100), rng.randint(-50, 300)]),
                   generate=rng.random() < 0.8)


def _clean(p):
    return 0.0 if p is None or not math.isfinite(p) else min(max(p, 0.0), 1.0)


# ------------------------------------------------------------------ severity
@pytest.mark.parametrize("score", range(0, 101))
def test_severity_bands_for_every_integer_score(score):
    expected = "critical" if score >= 90 else "high" if score >= 70 else "medium" if score >= 40 else "low"
    assert severity_for(score) == expected


@pytest.mark.parametrize("seed", range(100))
def test_severity_is_monotonic_for_real_scores(seed):
    rng = random.Random(f"sev:{seed}")
    a, b = sorted(rng.uniform(-20, 120) for _ in range(2))
    order = ["low", "medium", "high", "critical"]
    assert order.index(severity_for(a)) <= order.index(severity_for(b))


# ------------------------------------------------------------------ noisy-or
@pytest.mark.parametrize("seed", range(150))
def test_noisy_or_is_bounded_monotonic_and_order_free(seed):
    rng = random.Random(f"nor:{seed}")
    ps = [_prob(rng, 0.2) if rng.random() < 0.9 else rng.uniform(-3, 3) for _ in range(rng.randint(0, 8))]
    ps = [p for p in ps if p is not None]
    v = noisy_or(ps)
    assert 0.0 <= v <= 1.0 and math.isfinite(v)
    shuffled = ps[:]
    rng.shuffle(shuffled)
    assert noisy_or(shuffled) == pytest.approx(v, abs=1e-12)
    assert noisy_or(ps + [rng.random()]) >= v - 1e-12
    assert noisy_or(ps + [0.0]) == pytest.approx(v, abs=1e-12)
    if any(_clean(p) == 1.0 for p in ps):
        assert v == 1.0
    assert v >= max([_clean(p) for p in ps], default=0.0) - 1e-12


# ------------------------------------------------------------------ blend
@pytest.mark.parametrize("seed", range(300))
def test_blend_bounds_floor_and_ml_cap(seed):
    rng = random.Random(f"blend:{seed}")
    hits = [_hit(rng, i) for i in range(rng.choice([0, 0, 1, 2, 4]))]
    anomaly, classifier = _prob(rng) if rng.random() < 0.8 else None, _prob(rng) if rng.random() < 0.7 else None
    score, floor, comps = blend(hits, anomaly, classifier)
    assert isinstance(score, int) and 0 <= score <= 100
    assert isinstance(floor, int) and 0 <= floor <= score
    assert all(isinstance(v, int) and 0 <= v <= 100 for v in comps.values()), comps
    alerting = [h for h in hits if h.generate]
    assert floor == max((min(100, max(0, h.effective_score())) for h in alerting), default=0)
    if not any(h.effective_score() > 0 for h in alerting) and _clean(classifier) < CLASSIFIER_POSITIVE - 0.005 \
            and _clean(anomaly) < ANOMALY_ALONE - 0.005:
        assert score <= ML_ONLY_CAP, "weak ML-only evidence must stay in the context band"
    # non-alerting hits (correlation feeders) never change the score
    assert blend([h for h in hits if h.generate], anomaly, classifier)[0] == score


@pytest.mark.parametrize("seed", range(250))
def test_blend_never_drops_when_evidence_grows(seed):
    rng = random.Random(f"mono:{seed}")
    hits = [_hit(rng, i) for i in range(rng.choice([0, 1, 2]))]
    a, c = rng.random(), rng.random()
    base = blend(hits, a, c)[0]
    assert blend(hits, min(1.0, a + rng.random() * (1 - a)), c)[0] >= base
    assert blend(hits, a, min(1.0, c + rng.random() * (1 - c)))[0] >= base
    extra = RuleHit(rule_id="extra", title="extra", level=rng.choice(LEVELS[:-1]), generate=True)
    assert blend(hits + [extra], a, c)[0] >= base
    assert blend(hits, a, c)[0] >= blend(hits, None, None)[0]


@pytest.mark.parametrize("seed", range(200))
def test_detection_score_can_be_recomputed_from_its_components(seed):
    """Explainability: the components stored with a detection reproduce its score exactly."""
    rng = random.Random(f"recompute:{seed}")
    hits = [_hit(rng, i) for i in range(rng.choice([0, 1, 3]))]
    anomaly, classifier = _prob(rng), _prob(rng) if rng.random() < 0.6 else None
    score, floor, comps = blend(hits, anomaly, classifier)
    assert combine_components(comps, floor) == score


@pytest.mark.parametrize("seed", range(150))
def test_combine_components_is_bounded_and_monotonic(seed):
    rng = random.Random(f"comb:{seed}")
    keys = rng.sample(["rule", "ids", "external", "correlation", "analytic", "anomaly", "classifier"], rng.randint(0, 7))
    comps = {k: rng.randint(0, 100) for k in keys}
    floor = rng.randint(0, 100)
    s = combine_components(comps, floor)
    assert floor <= s <= 100
    for k in keys:
        bigger = dict(comps, **{k: min(100, comps[k] + rng.randint(0, 30))})
        assert combine_components(bigger, floor) >= s


# ------------------------------------------------------------------ incident score
@pytest.mark.parametrize("seed", range(200))
def test_incident_score_formula_bounds_and_monotonicity(seed):
    rng = random.Random(f"inc:{seed}")
    scores = [rng.randint(0, 100) for _ in range(rng.randint(0, 6))]
    n_ordered = rng.randint(0, 8)
    n_distinct = n_ordered + rng.randint(0, 4)
    crit = rng.choice([rng.random(), 0.0, 1.0, 2.0, -1.0, float("nan")])
    total, why = incident_score(scores, n_ordered, n_distinct, crit)
    assert isinstance(total, int) and 0 <= total <= 100
    c = _clean(crit)
    expected = min(100, round(max(scores, default=0) + 5.0 * max(0, n_ordered - 1)
                              + 2.0 * max(0, n_distinct - n_ordered) + 10.0 * c))
    assert total == expected
    assert why["asset_criticality"] == round(c, 2)
    assert incident_score(scores + [rng.randint(0, 100)], n_ordered, n_distinct, crit)[0] >= total
    assert incident_score(scores, n_ordered + 1, n_distinct + 1, crit)[0] >= total
    assert incident_score(scores, n_ordered, n_distinct + 1, crit)[0] >= total
    assert incident_score(scores, n_ordered, n_distinct, min(1.0, c + 0.1))[0] >= total


# ------------------------------------------------------------------ kill-chain stages vs brute force
ATTACK = default_db()
TACTICS = [t["shortname"] for t in ATTACK.tactics]


def _brute(dets):
    order = sorted(dets, key=lambda d: (d.first_seen, d.id))
    options = [sorted({ATTACK.stage_index(t) for t in d.tactics if ATTACK.stage_index(t) >= 0}) for d in order]
    best_chain, best_distinct = 0, 0
    for pick in itertools.product(*[[None] + o for o in options]):
        chosen = [p for p in pick if p is not None]
        best_distinct = max(best_distinct, len(set(chosen)))
        if all(a < b for a, b in zip(chosen, chosen[1:])):
            best_chain = max(best_chain, len(chosen))
    return best_chain, max(best_distinct, best_chain)


@pytest.mark.parametrize("seed", range(200))
def test_ordered_stages_matches_brute_force(seed):
    rng = random.Random(f"chain:{seed}")
    dets = [SimpleNamespace(id=f"d{i}", first_seen=f"2026-01-01T00:{rng.randint(0, 59):02d}:00.000Z",
                            tactics=rng.sample(TACTICS, rng.randint(0, 3)) + (["not-a-tactic"] if rng.random() < .1
                                                                               else []))
            for i in range(rng.randint(0, 7))]
    n_ordered, n_distinct, stages = ordered_stages(dets, ATTACK)
    assert (n_ordered, n_distinct) == _brute(dets)
    assert n_ordered <= n_distinct <= len(dets)
    assert sum(1 for s in stages if s["in_order"]) == n_ordered
    seen_tactics = {t for d in dets for t in d.tactics}
    assert {s["tactic"] for s in stages} == seen_tactics
