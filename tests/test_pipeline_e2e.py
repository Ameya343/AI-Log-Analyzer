"""End-to-end pipeline (acceptance gate 3): every seeded attack is detected, grouped into the right
incident, explained and mapped to ATT&CK v20.1; no benign activity alerts; scaling out partitions does not
change results; replays are idempotent."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field

import pytest

from _genlib import is_context_of_the_attacked

from ala.correlate.killchain import incident_score, ordered_stages
from ala.detect.scoring import ML_ONLY_CAP, blend, combine_components
from ala.mitre.attack import default_db
from ala.pipeline.engine import Engine
from ala.schema.event import get
from ala.schema.models import RuleHit
from ala.sim import Simulator


def _open_incidents(ctx):
    return [i for i in ctx.store.list_incidents("default", status=None, limit=1000) if i.status != "merged"]


def _scenarios_of(ctx, det):
    rows = ctx.store.get_events("default", det.event_ids[:50])
    docs = [r["doc"] if isinstance(r["doc"], dict) else json.loads(r["doc"]) for r in rows]
    return {get(d, "ala.label.scenario") for d in docs} - {None}


@pytest.fixture(scope="module")
def outcome(sim_ctx):
    incs = _open_incidents(sim_ctx)
    per_inc = []
    for inc in incs:
        dets = sim_ctx.store.get_detections("default", inc.detection_ids)
        scen = Counter()
        unlabelled = 0
        for d in dets:
            s = _scenarios_of(sim_ctx, d)
            scen.update(s)
            unlabelled += not s and not is_context_of_the_attacked(d, [x for x in dets if _scenarios_of(sim_ctx, x)])
        per_inc.append((inc, dets, scen, unlabelled))
    return per_inc


def test_every_seeded_scenario_is_detected(outcome):
    expected = {r.label["scenario"] for r in Simulator(seed=7).records() if r.label}
    found = set().union(*(set(s) for _, _, s, _ in outcome))
    assert expected - found == set(), f"missed scenarios: {sorted(expected - found)}"


def test_no_benign_activity_raises_an_incident(outcome):
    """An alert always comes from an attack. Ordinary work may stand beside it only as context, and only the work of a
    person or machine that the attack touched."""
    for inc, dets, scen, unlabelled in outcome:
        assert scen, f"incident without any attack evidence: {inc.title}"
        assert unlabelled == 0, f"{inc.title}: {unlabelled} detections on benign events"


def test_unrelated_attacks_are_not_merged(outcome):
    # scenarios that share no actor must stay in separate incidents
    must_differ = [("windows-spray", "impossible-travel"), ("windows-spray", "cross-host-chain"),
                   ("ssh-bruteforce", "cloud-root-login"), ("dga", "port-scan"), ("priv-group-add", "windows-spray")]
    where = {}
    for inc, _, scen, _ in outcome:
        for s in scen:
            where.setdefault(s, set()).add(inc.id)
    for a, b in must_differ:
        assert not (where.get(a, set()) & where.get(b, set())), f"{a} and {b} were merged"


def test_related_activity_is_grouped(outcome):
    def incident_with(s):
        return [inc for inc, _, scen, _ in outcome if s in scen]
    chain = incident_with("cross-host-chain")
    assert len(chain) == 1, "the cross-host intrusion must be one incident"
    inc = chain[0]
    tactics = [s["tactic"] for s in inc.stage_order]
    for t in ("execution", "credential-access", "lateral-movement", "persistence", "defense-impairment"):
        assert t in tactics
    # the brute-forced account then tampering with auditd on the same server is one story
    ssh = incident_with("ssh-bruteforce")
    assert len(ssh) == 1 and "audit-tamper" in {s for i, _, sc, _ in outcome if i.id == ssh[0].id for s in sc}


def test_incidents_are_explained_and_mapped(outcome, sim_ctx):
    attack = sim_ctx.attack
    for inc, dets, _, _ in outcome:
        assert inc.summary and inc.score_breakdown.get("formula")
        for d in dets:
            assert d.explanation.get("rule_reasons") or d.explanation.get("shap"), d.title
            for t in d.techniques:
                assert attack.resolve(t) == t, f"{t} is not an active ATT&CK v20.1 technique"


def test_scores_and_severity_are_consistent(outcome):
    for inc, dets, _, _ in outcome:
        assert 0 <= inc.score <= 100
        assert inc.score >= max(d.score for d in dets)
        band = "critical" if inc.score >= 90 else "high" if inc.score >= 70 else "medium" if inc.score >= 40 else "low"
        assert inc.severity == band


def test_replay_is_idempotent(sim_ctx):
    before = (len(_open_incidents(sim_ctx)), sim_ctx.store.count_events("default"))
    recs = Simulator(seed=7).raw_records()[:500]
    sim_ctx.engine.process(recs)
    sim_ctx.engine.flush()
    after = (len(_open_incidents(sim_ctx)), sim_ctx.store.count_events("default"))
    assert after == before


@pytest.mark.slow
def test_partition_count_does_not_change_results(tmp_path):
    """Stage-B state is partitioned by routing key, so 1 and 6 partitions must give the same detections."""
    from conftest import build_ctx
    sim = Simulator(seed=7)
    env = sim.environment_files(tmp_path / "env")
    recs = sim.raw_records()
    outcomes = []
    for n in (1, 6):
        ctx = build_ctx(tmp_path / f"p{n}", enrich=env)
        ctx._engine = Engine(ctx, partitions=n)
        for i in range(0, len(recs), 700):
            ctx.engine.process(recs[i:i + 700])
        ctx.engine.flush()
        dets = ctx.store.list_detections("default", status=None, limit=10_000)
        outcomes.append((
            sorted((d.family, d.entity_value, tuple(sorted(d.rule_ids)), d.score) for d in dets),
            sorted(sorted(i.title for i in [inc]) [0] for inc in _open_incidents(ctx)),
        ))
        ctx.store.close()
    assert outcomes[0][0] == outcomes[1][0]
    assert outcomes[0][1] == outcomes[1][1]


# ------------------------------------------------------------------- unit level
@dataclass
class _D:
    id: str
    first_seen: str
    tactics: list = field(default_factory=list)


def test_kill_chain_ordering_and_multi_tactic_matching():
    attack = default_db()
    dets = [_D("a", "2026-01-01T00:00:00Z", ["initial-access"]),
            _D("b", "2026-01-01T00:05:00Z", ["execution"]),
            _D("c", "2026-01-01T00:10:00Z", ["credential-access"]),
            _D("d", "2026-01-01T00:20:00Z", ["persistence"])]  # out of order: before credential-access
    n_ord, n_dist, stages = ordered_stages(dets, attack)
    assert n_ord == 3 and n_dist == 4
    assert [s["tactic"] for s in stages][:2] == ["initial-access", "execution"]
    # one Valid Accounts detection carries four tactics but is one stage of evidence
    va = [_D("v", "2026-01-01T00:00:00Z", ["initial-access", "persistence", "privilege-escalation", "stealth"])]
    n_ord, n_dist, _ = ordered_stages(va, attack)
    assert (n_ord, n_dist) == (1, 1)


def test_incident_score_formula():
    score, br = incident_score([70, 45], n_ordered=3, n_distinct=4, asset_criticality=1.0)
    assert score == min(100, 70 + 5 * 2 + 2 * 1 + 10)
    assert br["stage_bonus"] == 12 and br["asset_bonus"] == 10
    assert incident_score([99], 10, 12, 1.0)[0] == 100


def _hit(level="high", source="sigma", generate=True):
    return RuleHit(rule_id="r1", title="t", level=level, source=source, generate=generate, techniques=["T1110"],
                   tactics=["credential-access"])


def test_blend_rule_floor_and_ml_only_cap():
    s, floor, comps = blend([_hit("high")], None, None)
    assert floor == 70 and s >= 70 and comps["rule"] >= 70
    # strong but anomaly-only evidence stays in the context band
    s, _, _ = blend([], 0.85, None)
    assert s <= ML_ONLY_CAP
    # far outside anything in the baseline: may alert on its own
    s, _, _ = blend([], 0.97, None)
    assert s > ML_ONLY_CAP
    # a classifier that believes it is malicious can alert
    s, _, _ = blend([], 0.5, 0.9)
    assert s >= 80
    # a weak classifier plus a moderate anomaly is not enough
    s, _, _ = blend([], 0.45, 0.33)
    assert s <= ML_ONLY_CAP
    assert combine_components({"anomaly": 85}, 0) <= ML_ONLY_CAP
    assert combine_components({"anomaly": 85, "rule": 45}, 45) >= 45
    # non-generating (context) rules never raise the floor
    s, floor, _ = blend([_hit("critical", generate=False)], None, None)
    assert floor == 0 and s == 0
