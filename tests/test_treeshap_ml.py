"""TreeSHAP correctness (vs brute-force Shapley and the shap library) and model calibration."""
from __future__ import annotations

import numpy as np
import pytest
from sklearn.ensemble import GradientBoostingRegressor
from sklearn.tree import DecisionTreeRegressor

from ala.detect.ml import AnomalyModel, ClassifierModel, average_path_length
from ala.explain.treeshap import TreeArrays, brute_force_shap, ensemble_shap, tree_shap


def _data(seed: int = 0, n: int = 400, m: int = 5):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(n, m))
    X[:, 1] = (X[:, 1] > 0).astype(float)  # binary feature like many ALA features
    X[:, 3] = X[:, 0] * 0.8 + rng.normal(scale=0.3, size=n)  # correlated feature
    y = 2 * X[:, 0] + 3 * X[:, 1] * X[:, 2] - X[:, 4] ** 2 + rng.normal(scale=0.1, size=n)
    return X, y


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_single_tree_matches_brute_force(seed):
    X, y = _data(seed)
    tree = DecisionTreeRegressor(max_depth=5, random_state=seed).fit(X, y)
    t = TreeArrays.from_sklearn(tree)
    for x in X[:15]:
        phi = tree_shap(t, list(x), X.shape[1])
        ref = brute_force_shap([t], list(x), X.shape[1])
        assert np.allclose(phi, ref, atol=1e-9)
        assert abs(t.expected_value() + phi.sum() - tree.predict(x.reshape(1, -1))[0]) < 1e-9


def test_repeated_feature_splits_handled():
    rng = np.random.default_rng(3)
    X = rng.uniform(size=(300, 3))
    y = np.sin(6 * X[:, 0]) + X[:, 1]  # forces many splits on feature 0 along one path
    tree = DecisionTreeRegressor(max_depth=7, random_state=0).fit(X, y)
    t = TreeArrays.from_sklearn(tree)
    for x in X[:10]:
        assert np.allclose(tree_shap(t, list(x), 3), brute_force_shap([t], list(x), 3), atol=1e-9)


def test_ensemble_additivity_and_shap_library_agreement():
    X, y = _data(4)
    gbr = GradientBoostingRegressor(n_estimators=30, max_depth=3, random_state=0).fit(X, y)
    trees = [TreeArrays.from_sklearn(e[0]) for e in gbr.estimators_]
    w = [gbr.learning_rate] * len(trees)
    shap = pytest.importorskip("shap")
    expl = shap.TreeExplainer(gbr, feature_perturbation="tree_path_dependent")
    ref = expl.shap_values(X[:20])
    for i, x in enumerate(X[:20]):
        base, phi = ensemble_shap(trees, list(x), X.shape[1], w)
        assert np.allclose(phi, ref[i], atol=1e-6)
        init = gbr.predict(x.reshape(1, -1))[0] - sum(wi * t.predict(list(x)) for t, wi in zip(trees, w))
        assert abs(init + base + phi.sum() - gbr.predict(x.reshape(1, -1))[0]) < 1e-9


def test_isolation_forest_explanation_is_exact_and_ranks_the_odd_feature():
    rng = np.random.default_rng(7)
    names = ["a", "b", "c", "d"]
    X = rng.normal(size=(600, 4))
    model = AnomalyModel.train("test", names, X, n_estimators=60)
    odd = np.array([0.1, -0.2, 9.0, 0.0])  # only feature c is extreme
    e = model.explain(odd)
    # additivity against sklearn: output = -E[h]/c and score_samples = -2^(-E[h]/c)
    c = average_path_length(model.forest.max_samples_)
    s = -model.forest.score_samples(odd.reshape(1, -1))[0]
    assert abs(2 ** (e["output"]) - s) < 1e-9
    assert abs(e["base_value"] + sum(e["values"]) - e["output"]) < 1e-9
    assert int(np.argmax(e["values"])) == 2
    # Isolation Forest is weak on single-dimension outliers (masked by normal dims); a point unusual
    # on several features is clearly flagged, and baseline data mostly is not.
    assert model.score(np.array([[6.0, 6.0, 6.0, 6.0]]))[0] >= 0.8
    assert model.score(X[:200]).mean() < 0.05
    shap = pytest.importorskip("shap")
    ref = shap.TreeExplainer(model.forest).shap_values(odd.reshape(1, -1))[0]
    assert np.allclose([-v * c for v in e["values"]], ref, atol=1e-6)


@pytest.mark.parametrize("backend", ["sklearn", "lightgbm"])
def test_classifier_explanation_additivity(backend):
    if backend == "lightgbm":
        pytest.importorskip("lightgbm")
    X, y = _data(5)
    yb = (y > np.median(y)).astype(int)
    clf = ClassifierModel.train("test", [f"f{i}" for i in range(5)], X, yb, backend=backend)
    for x in X[:10]:
        e = clf.explain(x)
        assert abs(e["base_value"] + sum(e["values"]) - e["output"]) < 1e-6
        p = clf.predict_proba(x.reshape(1, -1))[0]
        assert abs(1 / (1 + np.exp(-e["output"])) - p) < 1e-6


def test_explanations_are_deterministic():
    X, y = _data(6)
    yb = (y > 0).astype(int)
    a = ClassifierModel.train("t", list("abcde"), X, yb)
    b = ClassifierModel.train("t", list("abcde"), X, yb)
    assert a.explain(X[0])["values"] == b.explain(X[0])["values"]
