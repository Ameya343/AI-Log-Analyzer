"""Generated end-to-end runs: the acceptance checks of test_pipeline_e2e repeated on six more simulated
organisations (different users, hosts, IPs, timings and benign noise per seed).

For each seed: every seeded attack scenario is detected; no incident is built from benign activity; unrelated
attacks stay in separate incidents; every detection is explained and mapped to an active ATT&CK v20.1
technique; incident severity matches its score.
"""
from __future__ import annotations

import atexit
import json
from collections import Counter
from functools import lru_cache

import pytest

from _genlib import is_context_of_the_attacked

from ala.schema.event import get
from ala.schema.models import severity_for
from ala.sim import Simulator

SEEDS = [11, 23, 42, 101, 2024, 31337]
SCENARIOS = sorted({r.label["scenario"] for r in Simulator(seed=SEEDS[0]).records() if r.label})


@lru_cache(maxsize=None)
def run(seed: int):
    from conftest import build_ctx, throwaway_dir
    d = throwaway_dir(f"ala-seed{seed}-")
    sim = Simulator(seed=seed)
    ctx = build_ctx(d, enrich=sim.environment_files(d / "env"))
    atexit.register(ctx.close)                      # before its folder is removed
    recs = sim.raw_records()
    for i in range(0, len(recs), 1000):
        ctx.engine.process(recs[i:i + 1000])
    ctx.engine.flush()
    incidents = [i for i in ctx.store.list_incidents("default", status=None, limit=1000) if i.status != "merged"]
    out = []
    for inc in incidents:
        dets = ctx.store.get_detections("default", inc.detection_ids)
        scen, ordinary, attacked = Counter(), [], []
        for det in dets:
            rows = ctx.store.get_events("default", det.event_ids[:50])
            docs = [r["doc"] if isinstance(r["doc"], dict) else json.loads(r["doc"]) for r in rows]
            s = {get(doc, "ala.label.scenario") for doc in docs} - {None}
            scen.update(s)
            (attacked if s else ordinary).append(det)
        unlabelled = sum(not is_context_of_the_attacked(det, attacked) for det in ordinary)
        out.append((inc, dets, scen, unlabelled))
    expected = {r.label["scenario"] for r in sim.records() if r.label}
    return ctx, out, expected


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("seed", SEEDS)
def test_seeded_scenario_is_detected(seed, scenario):
    _, outcome, expected = run(seed)
    assert scenario in expected
    found = set().union(*(set(s) for _, _, s, _ in outcome))
    assert scenario in found, f"seed {seed}: {scenario} not detected"


@pytest.mark.parametrize("seed", SEEDS)
def test_no_incident_from_benign_activity(seed):
    """An alert always comes from an attack. Ordinary work may stand beside it only as context, and only the work of a
    person or machine that the attack touched."""
    _, outcome, _ = run(seed)
    for inc, _, scen, unlabelled in outcome:
        assert scen, f"seed {seed}: incident without attack evidence: {inc.title}"
        assert unlabelled == 0, f"seed {seed}: {inc.title}: {unlabelled} detections on benign events"


@pytest.mark.parametrize("seed", SEEDS)
def test_unrelated_attacks_stay_separate(seed):
    _, outcome, _ = run(seed)
    where: dict[str, set] = {}
    for inc, _, scen, _ in outcome:
        for s in scen:
            where.setdefault(s, set()).add(inc.id)
    for a, b in [("windows-spray", "impossible-travel"), ("windows-spray", "cross-host-chain"),
                 ("ssh-bruteforce", "cloud-root-login"), ("dga", "port-scan"), ("priv-group-add", "windows-spray")]:
        assert not (where.get(a, set()) & where.get(b, set())), f"seed {seed}: {a} and {b} were merged"
    chain = [inc for inc, _, scen, _ in outcome if "cross-host-chain" in scen]
    assert len(chain) == 1, f"seed {seed}: the cross-host intrusion must be one incident"


@pytest.mark.parametrize("seed", SEEDS)
def test_detections_are_explained_and_mapped_to_attack_v20(seed):
    ctx, outcome, _ = run(seed)
    for inc, dets, _, _ in outcome:
        assert inc.summary and inc.score_breakdown.get("formula")
        for det in dets:
            assert det.explanation.get("rule_reasons") or det.explanation.get("shap"), det.title
            for t in det.techniques:
                assert ctx.attack.resolve(t) == t, f"seed {seed}: {t} is not an active ATT&CK v20.1 technique"


@pytest.mark.parametrize("seed", SEEDS)
def test_incident_scores_and_severity_are_consistent(seed):
    _, outcome, _ = run(seed)
    for inc, dets, _, _ in outcome:
        assert 0 <= inc.score <= 100 and inc.score >= max(d.score for d in dets)
        assert inc.severity == severity_for(inc.score)
        for det in dets:
            assert det.severity == severity_for(det.score)
