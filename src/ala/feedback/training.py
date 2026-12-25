"""Training and evaluation (SRS section 15, NFR-4, NFR-5).

* Feature vectors are captured by replaying labelled logs through the real pipeline (same code
  as production, so training/serving skew is impossible).
* Anomaly models learn from benign vectors only; classifiers need labelled positives.
* Evaluation uses a held-out replay (a different simulated organisation or a later time window),
  never a random split, and reports recall, false-positive rate, precision and explanation agreement:
  the share of seeded attacks whose top-3 SHAP features include a feature the attack is known to
  move (NFR-5).

Synthetic data proves the pipeline works; real deployments retrain on their own logs plus analyst
verdicts, and public datasets (OTRF, EVTX-ATTACK-SAMPLES, LANL, CICIDS2017) can be replayed the same way.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any, Iterable

import numpy as np

from ..detect.ml import AnomalyModel, ClassifierModel
from ..features.families import ML_FAMILIES, build_families
from ..parsers import RawRecord
from ..pipeline.stages import DetectStage, NormalizeStage


def capture(ctx: Any, records: Iterable[RawRecord], batch: int = 500) -> dict[str, list[tuple[list[float], int, list[str]]]]:
    """Replay records with no models loaded; return per-family (vector, label, expected_features)."""
    norm = NormalizeStage(ctx.enricher, ctx.rules, ctx.correlations, ctx.attack)
    det = DetectStage(ctx.rules, ctx.correlations, ctx.attack, models=None,
                      threshold=ctx.settings.pipeline.alert_threshold, warmup=ctx.settings.pipeline.baseline_warmup)
    det.recorder = []
    recs = list(records)
    for i in range(0, len(recs), batch):
        det.process(norm.process(recs[i:i + batch]).items)
    det.process(norm.flush().items)
    out: dict[str, list[tuple[list[float], int, list[str]]]] = defaultdict(list)
    for family, vec, label, _ts in det.recorder:
        positive, expect = 0, []
        if label and label.get("attack"):
            fam_expect = (label.get("expect") or {})
            if not fam_expect or family in fam_expect:
                positive = 1
                expect = list(fam_expect.get(family, []))
        out[family].append((vec, positive, expect))
    return out


def _dataset_hash(rows: dict[str, list]) -> str:
    h = hashlib.sha256()
    for fam in sorted(rows):
        for vec, y, _ in rows[fam]:
            h.update(np.asarray(vec, dtype=float).tobytes())
            h.update(bytes([y]))
    return h.hexdigest()


def evaluate(model: ClassifierModel | AnomalyModel, rows: list[tuple[list[float], int, list[str]]],
             threshold: float = 0.5) -> dict[str, Any]:
    if not rows:
        return {}
    X = np.array([r[0] for r in rows], dtype=float)
    y = np.array([r[1] for r in rows], dtype=int)
    scores = model.predict_proba(X) if isinstance(model, ClassifierModel) else model.score(X)
    pred = (scores >= threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    agree = total = 0
    stable = True
    names = model.feature_names
    for vec, label, expect in rows:
        if label == 1 and expect:
            e1 = model.explain(np.array(vec, dtype=float))
            e2 = model.explain(np.array(vec, dtype=float))
            stable &= e1["values"] == e2["values"]
            top = [n for n, v in sorted(zip(names, e1["values"]), key=lambda p: -p[1])[:3] if v > 0]
            total += 1
            agree += bool(set(top) & set(expect))
    extra: dict[str, Any] = {}
    if isinstance(model, AnomalyModel):
        # Anomaly models corroborate rules/classifiers; also report how many attacks they at least flag
        # as unusual (above the benign 95th percentile, where the calibrated score leaves 0).
        # The anomaly model's operating point is the benign 95th percentile (calibrated score > 0),
        # not the generic 0.5 cutoff. Report recall/FPR/precision at q95 (where it flags "unusual")
        # and at q99 (calibrated >= 0.4, a stricter point that trades recall for precision), so the
        # precision-recall tradeoff for rare-event detection is explicit instead of a single 0.5 number.
        def at(mask: Any) -> dict[str, float | None]:
            tp_ = int((mask & (y == 1)).sum())
            fp_ = int((mask & (y == 0)).sum())
            return {"recall": tp_ / max(1, int(y.sum())) if y.sum() else None,
                    "fpr": fp_ / max(1, int((y == 0).sum())) if (y == 0).sum() else None,
                    "precision": tp_ / (tp_ + fp_) if (tp_ + fp_) else None, "flagged": tp_ + fp_}
        q95, q99 = at(scores > 0), at(scores >= 0.4)
        extra = {"recall_above_q95": q95["recall"], "fpr_above_q95": q95["fpr"],
                 "precision_above_q95": q95["precision"], "recall_above_q99": q99["recall"],
                 "fpr_above_q99": q99["fpr"], "precision_above_q99": q99["precision"]}
    return {**extra, "tp": tp, "fp": fp, "fn": fn, "tn": tn, "recall": tp / (tp + fn) if tp + fn else None,
            "fpr": fp / (fp + tn) if fp + tn else None, "precision": tp / (tp + fp) if tp + fp else None,
            "explanation_agreement": agree / total if total else None, "explanation_cases": total,
            "explanations_stable": stable, "positives": int(y.sum()), "samples": int(len(y)),
            "threshold": threshold}


def train(ctx: Any, train_rows: dict[str, list], test_rows: dict[str, list] | None = None, *,
          backend: str = "sklearn", families: Iterable[str] = ML_FAMILIES, created_by: str = "system",
          tenant: str | None = None, dataset_note: str = "") -> list[dict[str, Any]]:
    fams = build_families()
    registered = []
    ds = {"sha256": _dataset_hash(train_rows), "note": dataset_note,
          "test_sha256": _dataset_hash(test_rows) if test_rows else None}
    for fam in families:
        rows = train_rows.get(fam) or []
        names = fams[fam].feature_names
        benign = [r[0] for r in rows if r[1] == 0]
        if len(benign) >= 10:
            am = AnomalyModel.train(fam, names, np.array(benign, dtype=float))
            metrics = evaluate(am, (test_rows or {}).get(fam, []), threshold=0.5) if test_rows else {}
            registered.append(ctx.registry.register(am, tenant=tenant, metrics=metrics, dataset=ds,
                                                    created_by=created_by))
        pos = sum(r[1] for r in rows)
        if pos >= 5 and len(rows) - pos >= 10:
            X = np.array([r[0] for r in rows], dtype=float)
            y = np.array([r[1] for r in rows], dtype=int)
            cm = ClassifierModel.train(fam, names, X, y, backend=backend)
            metrics = evaluate(cm, (test_rows or {}).get(fam, [])) if test_rows else {}
            registered.append(ctx.registry.register(cm, tenant=tenant, metrics=metrics, dataset=ds,
                                                    created_by=created_by))
    return registered


def bootstrap(ctx: Any, *, seeds: tuple[int, ...] = (11, 12, 13), test_seed: int = 21, approve: bool = False,
              actor: str = "bootstrap") -> list[dict[str, Any]]:
    """Train starter models on simulated organisations and evaluate on an unseen one."""
    from ..sim import Simulator

    train_rows: dict[str, list] = defaultdict(list)
    for s in seeds:
        sim = Simulator(seed=s, tenant=ctx.settings.default_tenant)
        for fam, rows in capture(ctx, sim.raw_records()).items():
            train_rows[fam].extend(rows)
    test = capture(ctx, Simulator(seed=test_seed, tenant=ctx.settings.default_tenant).raw_records())
    regs = train(ctx, train_rows, test, created_by=actor,
                 dataset_note=f"simulator seeds {seeds}, held-out seed {test_seed}")
    if approve:
        for r in regs:
            problems = ctx.registry.gate_check(r)
            ctx.registry.approve(r["id"], actor, override_reason="bootstrap on synthetic data: " + "; ".join(problems)
                                 if problems else None)
    return regs
