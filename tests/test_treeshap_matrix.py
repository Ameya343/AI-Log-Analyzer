"""Breadth tests for ML explainability (TreeSHAP). Every case checks the exact SHAP values against the
independent brute-force Shapley oracle and the Shapley axioms (efficiency, dummy, determinism) over a
grid of seeds, tree depths and feature counts, plus ensemble / isolation-forest / classifier additivity.
Complements test_treeshap_ml.py (shap-library agreement, calibration)."""
from __future__ import annotations

import numpy as np
import pytest
from sklearn.ensemble import GradientBoostingRegressor, IsolationForest
from sklearn.tree import DecisionTreeRegressor

from ala.detect.ml import AnomalyModel, ClassifierModel, average_path_length
from ala.explain.treeshap import TreeArrays, brute_force_shap, ensemble_shap, tree_shap


def _data(seed, n=300, m=5):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(n, m))
    if m > 1:
        X[:, 1] = (X[:, 1] > 0).astype(float)                 # a binary feature
    if m > 3:
        X[:, 3] = X[:, 0] * 0.7 + rng.normal(scale=0.3, size=n)   # a correlated feature
    coef = rng.normal(size=m)
    y = X @ coef + (X[:, 0] * X[:, min(2, m - 1)]) + rng.normal(scale=0.1, size=n)
    return X, y


GRID = [(s, d, m) for s in range(7) for d in (3, 4, 5) for m in (4, 5, 6)]
GRID_IDS = [f"s{s}-d{d}-m{m}" for s, d, m in GRID]


@pytest.mark.parametrize("seed,depth,m", GRID, ids=GRID_IDS)
def test_tree_shap_matches_brute_force(seed, depth, m):
    X, y = _data(seed, m=m)
    tree = DecisionTreeRegressor(max_depth=depth, random_state=seed).fit(X, y)
    t = TreeArrays.from_sklearn(tree)
    for x in X[:6]:
        phi = tree_shap(t, list(x), m)
        assert np.allclose(phi, brute_force_shap([t], list(x), m), atol=1e-9)


@pytest.mark.parametrize("seed,depth,m", GRID, ids=GRID_IDS)
def test_tree_shap_efficiency_axiom(seed, depth, m):
    """Sum of attributions + base equals the model output (SHAP efficiency)."""
    X, y = _data(seed, m=m)
    tree = DecisionTreeRegressor(max_depth=depth, random_state=seed).fit(X, y)
    t = TreeArrays.from_sklearn(tree)
    for x in X[:6]:
        phi = tree_shap(t, list(x), m)
        assert abs(t.expected_value() + phi.sum() - tree.predict(x.reshape(1, -1))[0]) < 1e-9


@pytest.mark.parametrize("seed", range(8))
def test_dummy_feature_gets_zero_attribution(seed):
    """A feature the tree never splits on must get exactly zero SHAP value (dummy axiom)."""
    X, y = _data(seed, m=4)
    X = np.c_[X, np.full(len(X), 3.14)]                       # an extra constant (unused) feature
    tree = DecisionTreeRegressor(max_depth=5, random_state=seed).fit(X, y)
    t = TreeArrays.from_sklearn(tree)
    for x in X[:8]:
        assert abs(tree_shap(t, list(x), X.shape[1])[-1]) < 1e-12


@pytest.mark.parametrize("seed", range(8))
def test_tree_shap_is_deterministic(seed):
    X, y = _data(seed, m=5)
    t = TreeArrays.from_sklearn(DecisionTreeRegressor(max_depth=5, random_state=seed).fit(X, y))
    x = list(X[0])
    a = tree_shap(t, x, 5)
    b = tree_shap(t, x, 5)
    assert np.array_equal(a, b)


@pytest.mark.parametrize("seed,n_est", [(s, n) for s in range(4) for n in (10, 25, 40)])
def test_ensemble_additivity(seed, n_est):
    X, y = _data(seed, m=5)
    gbr = GradientBoostingRegressor(n_estimators=n_est, max_depth=3, random_state=0).fit(X, y)
    trees = [TreeArrays.from_sklearn(e[0]) for e in gbr.estimators_]
    w = [gbr.learning_rate] * len(trees)
    for x in X[:6]:
        base, phi = ensemble_shap(trees, list(x), X.shape[1], w)
        init = gbr.predict(x.reshape(1, -1))[0] - sum(wi * t.predict(list(x)) for t, wi in zip(trees, w))
        assert abs(init + base + phi.sum() - gbr.predict(x.reshape(1, -1))[0]) < 1e-9


@pytest.mark.parametrize("seed", range(8))
def test_isolation_forest_additivity(seed):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(400, 4))
    model = AnomalyModel.train("t", ["a", "b", "c", "d"], X, n_estimators=50)
    for x in np.r_[X[:4], rng.normal(scale=5, size=(2, 4))]:
        e = model.explain(x)
        assert abs(e["base_value"] + sum(e["values"]) - e["output"]) < 1e-9


@pytest.mark.parametrize("seed", range(8))
def test_isolation_forest_ranks_extreme_feature(seed):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(400, 4))
    model = AnomalyModel.train("t", ["a", "b", "c", "d"], X, n_estimators=60)
    odd = np.zeros(4)
    odd[2] = 9.0                                              # feature c is the extreme one
    assert int(np.argmax(model.explain(odd)["values"])) == 2


@pytest.mark.parametrize("seed", range(8))
def test_classifier_additivity_sklearn(seed):
    X, y = _data(seed, m=5)
    yb = (y > np.median(y)).astype(int)
    clf = ClassifierModel.train("t", [f"f{i}" for i in range(5)], X, yb, backend="sklearn")
    for x in X[:6]:
        e = clf.explain(x)
        assert abs(e["base_value"] + sum(e["values"]) - e["output"]) < 1e-6


@pytest.mark.parametrize("max_samples", [16, 32, 64, 128, 256])
def test_average_path_length_matches_formula(max_samples):
    # c(n) = 2(ln(n-1) + gamma) - 2(n-1)/n : the standard isolation-forest normaliser (sklearn convention)
    import math
    n = max_samples
    expected = 2 * (math.log(n - 1) + 0.5772156649015329) - 2 * (n - 1) / n
    assert abs(average_path_length(n) - expected) < 1e-9


def test_average_path_length_is_monotonic():
    vals = [average_path_length(n) for n in (8, 16, 32, 64, 128, 256, 512)]
    assert all(b > a for a, b in zip(vals, vals[1:]))
