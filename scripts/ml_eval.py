"""Reproducible ML evaluation for ALA's detection models.

Trains the per-family models on several simulated organisations and evaluates them
on a held-out, *different* simulated organisation (not a random split), then prints
recall / FPR / precision for:

  * the supervised Gradient Boosting classifier  -> KNOWN (labelled) attack patterns
  * the unsupervised Isolation Forest            -> UNKNOWN (novel) anomalies,
    reported at its real operating points (q95 = "flag unusual", q99 = stricter).

IMPORTANT: these numbers are on SYNTHETIC data from ALA's attack simulator. They
demonstrate that the training/eval pipeline works and show the precision/recall
tradeoff; they are NOT a claim about real-world performance.

Run from the repository root:

    .venv/Scripts/python scripts/ml_eval.py          # Windows
    .venv/bin/python     scripts/ml_eval.py          # Linux/macOS
"""
from __future__ import annotations

import os
import pathlib
import tempfile

# Fixed dev master key (synthetic eval only; never a real key).
os.environ.setdefault("ALA_TEST_MASTER_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY")

from ala.config import Settings
from ala.context import AppContext
from ala.feedback.training import bootstrap

TRAIN_SEEDS = (11, 12, 13)
TEST_SEED = 21


def pct(x: object) -> str:
    return f"{100*x:.1f}%" if isinstance(x, (int, float)) else "n/a"


def evaluate(d: pathlib.Path) -> None:
    cfg = {"data_dir": str(d), "environment": "prod",
           "security": {"master_key": "env:ALA_TEST_MASTER_KEY", "cookie_secure": False}}
    ctx = AppContext(Settings.model_validate(cfg), start_writers=False)

    print(f"training on simulated orgs seeds={TRAIN_SEEDS}; held-out test org seed={TEST_SEED} ...")
    regs = bootstrap(ctx, seeds=TRAIN_SEEDS, test_seed=TEST_SEED, approve=False)
    anomaly = [r for r in regs if r["kind"] == "anomaly"]
    classifier = [r for r in regs if r["kind"] != "anomaly"]

    print("\n===== SUPERVISED CLASSIFIER (known / labelled attacks) =====")
    print(f"{'model id':<34}{'recall':>8}{'FPR':>7}{'prec':>8}{'TP/FP/FN/TN':>16}{'pos/smpl':>11}")
    for r in sorted(classifier, key=lambda x: x["id"]):
        m = r["metrics"]
        if not m:
            print(f"{r['id']:<34}  (no held-out positives)")
            continue
        tpfp = f"{m.get('tp')}/{m.get('fp')}/{m.get('fn')}/{m.get('tn')}"
        possmpl = f"{m.get('positives')}/{m.get('samples')}"
        print(f"{r['id']:<34}{pct(m.get('recall')):>8}{pct(m.get('fpr')):>7}{pct(m.get('precision')):>8}"
              f"{tpfp:>16}{possmpl:>11}")

    print("\n===== ANOMALY / ISOLATION FOREST (unknown / novel) =====")
    print("  q95 = operating point (flag 'unusual'); q99 = stricter (more precision, less recall)")
    print(f"{'model id':<28}{'rec@q95':>9}{'prec@q95':>10}{'rec@q99':>9}{'prec@q99':>10}{'pos/smpl':>11}")
    for r in sorted(anomaly, key=lambda x: x["id"]):
        m = r["metrics"]
        if not m or not m.get("positives"):
            print(f"{r['id']:<28}  (benign-only family in held-out set)")
            continue
        print(f"{r['id']:<28}{pct(m.get('recall_above_q95')):>9}{pct(m.get('precision_above_q95')):>10}"
              f"{pct(m.get('recall_above_q99')):>9}{pct(m.get('precision_above_q99')):>10}"
              f"{str(m.get('positives'))+'/'+str(m.get('samples')):>11}")

    def agg(models: list, key: str) -> float | None:
        vals = [r["metrics"].get(key) for r in models if r["metrics"].get(key) is not None]
        return sum(vals) / len(vals) if vals else None

    clf = [r for r in classifier if r["metrics"].get("positives")]
    ano = [r for r in anomaly if r["metrics"].get("positives")]
    print("\n===== HEADLINE (macro-average over families with positives) =====")
    print(f"Supervised (known):      recall={pct(agg(clf,'recall'))}  FPR={pct(agg(clf,'fpr'))}  "
          f"precision={pct(agg(clf,'precision'))}")
    print(f"Anomaly @q95 (unknown):  recall={pct(agg(ano,'recall_above_q95'))}  "
          f"FPR={pct(agg(ano,'fpr_above_q95'))}  precision={pct(agg(ano,'precision_above_q95'))}")
    print(f"Anomaly @q99 (stricter): recall={pct(agg(ano,'recall_above_q99'))}  "
          f"FPR={pct(agg(ano,'fpr_above_q99'))}  precision={pct(agg(ano,'precision_above_q99'))}")
    print("\nNote: synthetic data; thresholds set per operating point. Not a real-world claim.")
    ctx.store.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ala_mleval_", ignore_cleanup_errors=True) as folder:
        evaluate(pathlib.Path(folder))
