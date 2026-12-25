"""Anomaly models (Isolation Forest) and supervised classifiers (gradient-boosted trees).

Both are tree ensembles so every score can be explained exactly with TreeSHAP (FR-XAI-1).
Scores are calibrated to [0, 1]:

* anomaly: 0 up to the 99th percentile of the training (baseline) scores, then rising to 1
  at the most anomalous baseline sample; so "unusual" means "rarer than 99% of normal"
* classifier: predicted probability of the malicious class
"""
from __future__ import annotations

import math
from typing import Any

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest

from ..explain.treeshap import TreeArrays, ensemble_shap
from ..util.timeutil import to_iso, utcnow

EULER = 0.5772156649015329


def average_path_length(n: float) -> float:
    """c(n): average path length of an unsuccessful BST search (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    if n <= 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + EULER) - 2.0 * (n - 1.0) / n


class AnomalyModel:
    kind = "anomaly"

    def __init__(self, family: str, feature_names: list[str], forest: IsolationForest, calib: dict[str, float],
                 meta: dict[str, Any] | None = None) -> None:
        self.family = family
        self.feature_names = list(feature_names)
        self.forest = forest
        self.calib = calib
        self.meta = meta or {}
        self._trees: list[TreeArrays] | None = None

    @classmethod
    def train(cls, family: str, feature_names: list[str], X: np.ndarray, *, n_estimators: int = 100,
              max_samples: int = 256, random_state: int = 7) -> "AnomalyModel":
        X = np.asarray(X, dtype=float)
        if len(X) < 10:
            raise ValueError("need at least 10 baseline samples to train an anomaly model")
        forest = IsolationForest(n_estimators=n_estimators, max_samples=min(max_samples, len(X)), max_features=1.0,
                                 random_state=random_state).fit(X)
        raw = -forest.score_samples(X)
        calib = {"q50": float(np.quantile(raw, 0.5)), "q95": float(np.quantile(raw, 0.95)),
                 "q99": float(np.quantile(raw, 0.99)), "qmax": float(raw.max())}
        meta = {"trained_at": to_iso(utcnow()), "n_samples": int(len(X)), "n_estimators": n_estimators}
        return cls(family, feature_names, forest, calib, meta)

    def raw_scores(self, X: np.ndarray) -> np.ndarray:
        return -self.forest.score_samples(np.asarray(X, dtype=float))

    def calibrate(self, raw: np.ndarray) -> np.ndarray:
        """Piecewise-linear: 0 below the baseline's 95th percentile, 0.4 at p99, 0.8 at the most
        anomalous baseline sample, 1.0 well beyond anything seen in the baseline."""
        q95 = self.calib.get("q95", self.calib["q99"])
        q99, qmax = self.calib["q99"], self.calib["qmax"]
        raw = np.asarray(raw, dtype=float)
        s1 = max(q99 - q95, 1e-6)
        s2 = max(qmax - q99, 1e-6)
        out = np.where(raw <= q95, 0.0,
                       np.where(raw <= q99, 0.4 * (raw - q95) / s1,
                                np.where(raw <= qmax, 0.4 + 0.4 * (raw - q99) / s2,
                                         0.8 + 0.2 * np.minimum(1.0, (raw - qmax) / s2))))
        return np.clip(out, 0.0, 1.0)

    def score(self, X: np.ndarray) -> np.ndarray:
        return self.calibrate(self.raw_scores(X))

    def _tree_arrays(self) -> list[TreeArrays]:
        if self._trees is None:
            trees = []
            for est in self.forest.estimators_:
                t = est.tree_
                depth = np.zeros(t.node_count)
                stack = [(0, 0)]
                while stack:
                    node, d = stack.pop()
                    depth[node] = d
                    if t.children_left[node] >= 0:
                        stack.append((t.children_left[node], d + 1))
                        stack.append((t.children_right[node], d + 1))
                values = [depth[i] + average_path_length(t.n_node_samples[i]) for i in range(t.node_count)]
                trees.append(TreeArrays.from_sklearn(est, values))
            self._trees = trees
        return self._trees

    def explain(self, x: np.ndarray) -> dict[str, Any]:
        """SHAP in normalised path-length units, sign flipped so positive = raises the anomaly."""
        trees = self._tree_arrays()
        n = len(trees)
        base, phi = ensemble_shap(trees, list(x), len(self.feature_names), [1.0 / n] * n)
        c = average_path_length(self.forest.max_samples_)
        return {"method": "shap", "model_kind": "anomaly", "space": "anomaly",
                "base_value": float(-base / c), "values": [float(-v / c) for v in phi],
                "output": float(-(base + phi.sum()) / c), "feature_names": self.feature_names}


class ClassifierModel:
    kind = "classifier"

    def __init__(self, family: str, feature_names: list[str], model: Any, backend: str,
                 meta: dict[str, Any] | None = None) -> None:
        self.family = family
        self.feature_names = list(feature_names)
        self.model = model
        self.backend = backend
        self.meta = meta or {}
        self._trees: list[TreeArrays] | None = None

    @classmethod
    def train(cls, family: str, feature_names: list[str], X: np.ndarray, y: np.ndarray, *, backend: str = "sklearn",
              random_state: int = 7) -> "ClassifierModel":
        X = np.asarray(X, dtype=float)
        y = np.asarray(y, dtype=int)
        if len(set(y.tolist())) < 2:
            raise ValueError("classifier needs both benign and malicious samples")
        if backend == "lightgbm":
            import lightgbm as lgb  # optional dependency
            model = lgb.LGBMClassifier(n_estimators=200, learning_rate=0.05, num_leaves=15, min_child_samples=5,
                                       subsample=0.9, subsample_freq=1, colsample_bytree=0.9,
                                       random_state=random_state, deterministic=True, force_row_wise=True,
                                       verbose=-1)
            model.fit(X, y)
        else:
            backend = "sklearn"
            model = GradientBoostingClassifier(n_estimators=120, max_depth=3, learning_rate=0.1, subsample=1.0,
                                               random_state=random_state).fit(X, y)
        meta = {"trained_at": to_iso(utcnow()), "n_samples": int(len(X)), "positives": int(y.sum())}
        return cls(family, feature_names, model, backend, meta)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(np.asarray(X, dtype=float))[:, 1]

    def explain(self, x: np.ndarray) -> dict[str, Any]:
        x = np.asarray(x, dtype=float)
        if self.backend == "lightgbm":
            contrib = self.model.booster_.predict(x.reshape(1, -1), pred_contrib=True)[0]
            values, base = contrib[:-1], contrib[-1]
            output = float(base + values.sum())
        else:
            if self._trees is None:
                self._trees = [TreeArrays.from_sklearn(est[0]) for est in self.model.estimators_]
            lr = self.model.learning_rate
            base_trees, phi = ensemble_shap(self._trees, list(x), len(self.feature_names), [lr] * len(self._trees))
            output = float(self.model.decision_function(x.reshape(1, -1))[0])
            init = output - lr * sum(t.predict(list(x)) for t in self._trees)
            base = init + base_trees
            values = phi
        return {"method": "shap", "model_kind": "classifier", "space": "log_odds", "base_value": float(base),
                "values": [float(v) for v in values], "output": output, "feature_names": self.feature_names}


class ModelSet:
    """Active models per family for one tenant (or the global defaults)."""

    def __init__(self) -> None:
        self.anomaly: dict[str, AnomalyModel] = {}
        self.classifier: dict[str, ClassifierModel] = {}
        self.versions: dict[str, dict[str, Any]] = {}

    def set(self, model: AnomalyModel | ClassifierModel, version: dict[str, Any] | None = None) -> None:
        target = self.anomaly if model.kind == "anomaly" else self.classifier
        target[model.family] = model
        self.versions[f"{model.family}:{model.kind}"] = version or {}

    def version_of(self, family: str, kind: str) -> dict[str, Any]:
        return self.versions.get(f"{family}:{kind}", {})
