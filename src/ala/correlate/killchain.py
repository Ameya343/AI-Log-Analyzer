"""Kill-chain ordering and incident scoring.

    S_incident = min(100, max_i s_i + w_stage * (n_ordered - 1) + w_unordered * (n_distinct - n_ordered)
                         + w_asset * c_asset)

``n_ordered`` is the longest chain of *distinct* ATT&CK tactics that appear in valid kill-chain
order over time (each detection may contribute any one of its tactics), so a story that
progresses from execution to credential access to lateral movement scores higher than the
same number of stages seen out of order (FR-COR-4).
"""
from __future__ import annotations

import math
from typing import Any, Iterable

from ..mitre.attack import AttackDB


def ordered_stages(detections: Iterable[Any], attack: AttackDB) -> tuple[int, int, list[dict]]:
    dets = sorted(detections, key=lambda d: (d.first_seen, d.id))
    seq: list[tuple[Any, list[int]]] = []
    first_by_tactic: dict[str, dict] = {}
    for d in dets:
        idxs = sorted({attack.stage_index(t) for t in d.tactics if attack.stage_index(t) >= 0})
        if idxs:
            seq.append((d, idxs))
        for t in d.tactics:
            entry = first_by_tactic.setdefault(t, {"tactic": t, "tactic_id": attack.tactic_id(t),
                                                   "name": attack.tactic_name(t), "first_seen": d.first_seen,
                                                   "order": attack.stage_index(t), "detection_ids": []})
            entry["detection_ids"].append(d.id)
            entry["first_seen"] = min(entry["first_seen"], d.first_seen)
    # longest strictly increasing chain of stage indices, one tactic per detection, in time order
    best: dict[int, tuple[int, list[int]]] = {}  # stage index -> (length, chain) ending at that stage
    for _, idxs in seq:
        updates = {}
        for s in idxs:
            prev = max((v for k, v in best.items() if k < s), key=lambda v: v[0], default=(0, []))
            cand = (prev[0] + 1, prev[1] + [s])
            if cand[0] > best.get(s, (0, []))[0] and cand[0] > updates.get(s, (0, []))[0]:
                updates[s] = cand
        best.update(updates)
    longest = max(best.values(), key=lambda v: v[0], default=(0, []))
    chain = set(longest[1])
    stages = sorted(first_by_tactic.values(), key=lambda e: (e["first_seen"], e["order"]))
    for s in stages:
        s["in_order"] = s["order"] in chain
    # Distinct stages = maximum matching of detections to tactics (one tactic per detection), so a single
    # multi-tactic technique such as T1078 Valid Accounts does not count as four stages.
    distinct = _max_matching([idxs for _, idxs in seq])
    return longest[0], max(distinct, longest[0]), stages


def _max_matching(options: list[list[int]]) -> int:
    match: dict[int, int] = {}  # stage -> detection

    def try_assign(d: int, seen: set[int]) -> bool:
        for s in options[d]:
            if s in seen:
                continue
            seen.add(s)
            if s not in match or try_assign(match[s], seen):
                match[s] = d
                return True
        return False

    for d in range(len(options)):
        try_assign(d, set())
    return len(match)


def incident_score(detection_scores: list[int], n_ordered: int, n_distinct: int, asset_criticality: float, *,
                   w_stage: float = 5.0, w_unordered: float = 2.0, w_asset: float = 10.0) -> tuple[int, dict]:
    if not isinstance(asset_criticality, (int, float)) or not math.isfinite(asset_criticality):
        asset_criticality = 0.0          # unknown asset value adds nothing (NaN used to add the full bonus)
    asset_criticality = max(0.0, min(1.0, float(asset_criticality)))
    base = max(detection_scores, default=0)
    stage_bonus = w_stage * max(0, n_ordered - 1) + w_unordered * max(0, n_distinct - n_ordered)
    asset_bonus = w_asset * max(0.0, min(1.0, asset_criticality))
    total = min(100, int(round(base + stage_bonus + asset_bonus)))
    return total, {"max_detection_score": base, "ordered_stages": n_ordered, "distinct_stages": n_distinct,
                   "stage_bonus": round(stage_bonus, 1), "asset_criticality": round(asset_criticality, 2),
                   "asset_bonus": round(asset_bonus, 1), "formula": "min(100, max s_i + w_stage*(n_ordered-1) + "
                   "w_unordered*(n_distinct-n_ordered) + w_asset*c_asset)",
                   "weights": {"w_stage": w_stage, "w_unordered": w_unordered, "w_asset": w_asset}}
