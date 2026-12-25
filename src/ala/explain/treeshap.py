"""Exact, path-dependent TreeSHAP (Lundberg et al., 2018) for scikit-learn trees.

Port of the polynomial-time algorithm used by XGBoost/SHAP. Contributions satisfy the SHAP
additivity property: ``expected_value + sum(phi) == tree_output(x)``. Works for any tree
whose leaf values we choose, which lets ALA explain both gradient-boosted classifiers
(leaf = regression value) and Isolation Forests (leaf = path length).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np


@dataclass
class TreeArrays:
    left: Sequence[int]
    right: Sequence[int]
    feature: Sequence[int]
    threshold: Sequence[float]
    value: Sequence[float]
    cover: Sequence[float]

    @classmethod
    def from_sklearn(cls, tree, values: Sequence[float] | None = None) -> "TreeArrays":  # noqa: ANN001
        t = tree.tree_ if hasattr(tree, "tree_") else tree
        vals = values if values is not None else t.value.reshape(t.node_count, -1)[:, 0]
        return cls(left=t.children_left.tolist(), right=t.children_right.tolist(), feature=t.feature.tolist(),
                   threshold=t.threshold.tolist(), value=[float(v) for v in vals],
                   cover=[float(c) for c in t.weighted_n_node_samples])

    def expected_value(self, node: int = 0) -> float:
        if self.left[node] < 0:
            return self.value[node]
        l, r = self.left[node], self.right[node]
        w = self.cover[node]
        return (self.cover[l] * self.expected_value(l) + self.cover[r] * self.expected_value(r)) / w

    def predict(self, x: Sequence[float]) -> float:
        node = 0
        while self.left[node] >= 0:
            node = self.left[node] if x[self.feature[node]] <= self.threshold[node] else self.right[node]
        return self.value[node]


def _unwound_sum(path: list[list], depth: int, idx: int) -> float:
    one, zero = path[idx][2], path[idx][1]
    next_one = path[depth][3]
    total = 0.0
    for i in range(depth - 1, -1, -1):
        if one != 0:
            tmp = next_one * (depth + 1) / ((i + 1) * one)
            total += tmp
            next_one = path[i][3] - tmp * zero * ((depth - i) / (depth + 1))
        else:
            total += (path[i][3] / zero) / ((depth - i) / (depth + 1))
    return total


def _unwind(path: list[list], depth: int, idx: int) -> None:
    one, zero = path[idx][2], path[idx][1]
    next_one = path[depth][3]
    for i in range(depth - 1, -1, -1):
        if one != 0:
            tmp = path[i][3]
            path[i][3] = next_one * (depth + 1) / ((i + 1) * one)
            next_one = tmp - path[i][3] * zero * (depth - i) / (depth + 1)
        else:
            path[i][3] = (path[i][3] * (depth + 1)) / (zero * (depth - i))
    for i in range(idx, depth):
        path[i][0], path[i][1], path[i][2] = path[i + 1][0], path[i + 1][1], path[i + 1][2]


def _recurse(t: TreeArrays, x: Sequence[float], phi: np.ndarray, node: int, depth: int, parent: list[list],
             pz: float, po: float, pfeat: int) -> None:
    path = [e[:] for e in parent[:depth]]
    path.append([pfeat, pz, po, 1.0 if depth == 0 else 0.0])
    for i in range(depth - 1, -1, -1):  # extend
        path[i + 1][3] += po * path[i][3] * (i + 1) / (depth + 1)
        path[i][3] = pz * path[i][3] * (depth - i) / (depth + 1)
    left = t.left[node]
    if left < 0:
        v = t.value[node]
        for i in range(1, depth + 1):
            w = _unwound_sum(path, depth, i)
            el = path[i]
            phi[el[0]] += w * (el[2] - el[1]) * v
        return
    f = t.feature[node]
    right = t.right[node]
    hot = left if x[f] <= t.threshold[node] else right
    cold = right if hot == left else left
    w = t.cover[node]
    hz, cz = t.cover[hot] / w, t.cover[cold] / w
    iz, io = 1.0, 1.0
    k = -1
    for i in range(depth + 1):
        if path[i][0] == f:
            k = i
            break
    if k >= 0:
        iz, io = path[k][1], path[k][2]
        _unwind(path, depth, k)
        depth -= 1
    _recurse(t, x, phi, hot, depth + 1, path, hz * iz, io, f)
    _recurse(t, x, phi, cold, depth + 1, path, cz * iz, 0.0, f)


def tree_shap(t: TreeArrays, x: Sequence[float], n_features: int) -> np.ndarray:
    phi = np.zeros(n_features, dtype=float)
    _recurse(t, x, phi, 0, 0, [], 1.0, 1.0, -1)
    return phi


def ensemble_shap(trees: list[TreeArrays], x: Sequence[float], n_features: int,
                  weights: Sequence[float] | None = None) -> tuple[float, np.ndarray]:
    """Weighted sum over trees. Returns (expected_value, phi)."""
    weights = weights if weights is not None else [1.0] * len(trees)
    phi = np.zeros(n_features, dtype=float)
    base = 0.0
    xs = [float(v) for v in x]
    for t, w in zip(trees, weights):
        phi += w * tree_shap(t, xs, n_features)
        base += w * t.expected_value()
    return base, phi


def brute_force_shap(trees: list[TreeArrays], x: Sequence[float], n_features: int,
                     weights: Sequence[float] | None = None) -> np.ndarray:
    """Exponential reference implementation (tests only): exact Shapley values of the
    path-dependent conditional expectation that TreeSHAP computes."""
    from itertools import combinations
    from math import factorial

    weights = weights if weights is not None else [1.0] * len(trees)

    def cond_exp(t: TreeArrays, S: frozenset, node: int = 0) -> float:
        if t.left[node] < 0:
            return t.value[node]
        f = t.feature[node]
        if f in S:
            nxt = t.left[node] if x[f] <= t.threshold[node] else t.right[node]
            return cond_exp(t, S, nxt)
        l, r = t.left[node], t.right[node]
        return (t.cover[l] * cond_exp(t, S, l) + t.cover[r] * cond_exp(t, S, r)) / t.cover[node]

    def value(S: frozenset) -> float:
        return sum(w * cond_exp(t, S) for t, w in zip(trees, weights))

    M = n_features
    phi = np.zeros(M)
    for i in range(M):
        others = [j for j in range(M) if j != i]
        for size in range(M):
            for S in combinations(others, size):
                S = frozenset(S)
                weight = factorial(size) * factorial(M - size - 1) / factorial(M)
                phi[i] += weight * (value(S | {i}) - value(S))
    return phi
