"""Blend rules, anomaly and classifier into one 0-100 score (SRS step 6) and choose techniques."""
from __future__ import annotations

import math

from ..schema.models import RuleHit, noisy_or

WEIGHTS = {"rule": 1.0, "anomaly": 0.6, "classifier": 0.9}

# Unsupervised anomaly scores corroborate; on their own they only alert when the activity lies well beyond
# anything in the baseline (calibrated 0.9 = halfway past the most anomalous baseline sample). Weaker
# anomaly-only signals are capped in the context band, where they can attach to an open incident but
# never page anyone. The same applies to a classifier that does not itself think the activity is malicious.
ANOMALY_ALONE = 0.9
CLASSIFIER_POSITIVE = 0.5
ML_ONLY_CAP = 39


def _cap_ml_only(score: int, rule_like: float, anomaly: float | None, classifier: float | None) -> int:
    if rule_like > 0 or (classifier or 0.0) >= CLASSIFIER_POSITIVE or (anomaly or 0.0) >= ANOMALY_ALONE:
        return score
    return min(score, ML_ONLY_CAP)

# Model-to-technique lookup (SRS section 10): default per family, refined by the top SHAP feature.
FAMILY_TECHNIQUE = {
    "auth_src": ["T1110"], "auth_user": ["T1078"], "process": ["T1059"], "dns_domain": ["T1071.004"],
    "dns_host": ["T1568.002"], "network": ["T1071"], "cloud": ["T1078.004"],
}
FEATURE_TECHNIQUE = {
    ("auth_src", "distinct_users_per_src_5m"): ["T1110.003"],
    ("auth_src", "failed_logins_src_5m"): ["T1110.001"],
    ("auth_src", "success_after_failures"): ["T1110", "T1078"],
    ("auth_user", "host_new_for_user"): ["T1078", "T1021"],
    ("auth_user", "impossible_travel_kmh"): ["T1078"],
    ("auth_user", "failed_logins_user_10m"): ["T1110.001"],
    ("process", "office_parent"): ["T1204.002"],
    ("process", "suspicious_chain"): ["T1204.002", "T1059"],
    ("process", "encoded_command"): ["T1059.001", "T1027.010"],
    ("process", "download_indicator"): ["T1105"],
    ("process", "lolbin"): ["T1218"],
    ("dns_domain", "answer_mismatch"): ["T1557"],
    ("dns_domain", "ttl_anomaly"): ["T1557"],
    ("dns_domain", "distinct_subdomains_per_domain_10m"): ["T1071.004", "T1048"],
    ("dns_domain", "subdomain_entropy"): ["T1071.004"],
    ("dns_host", "distinct_nx_domains_host_5m"): ["T1568.002"],
    ("network", "distinct_dst_ports_5m"): ["T1046"],
    ("network", "distinct_dst_hosts_same_port_5m"): ["T1046"],
    ("network", "bytes_out_to_dst_1h"): ["T1048"],
    ("network", "beacon_score"): ["T1071"],
    ("network", "admin_port"): ["T1021"],
    ("network", "non_standard_port"): ["T1571"],
    ("cloud", "error_ratio_1h"): ["T1580"],
    ("cloud", "sensitive_api"): ["T1098"],
    ("cloud", "dormant_days"): ["T1078.004"],
}


def _probability(x: float | None) -> float | None:
    """Model outputs as stored: clamped to [0, 1] and rounded to the 0.01 kept in the explanation."""
    if x is None:
        return None
    x = float(x)
    if not math.isfinite(x):
        return None
    return round(min(max(x, 0.0), 1.0) * 100) / 100.0


def blend(rule_hits: list[RuleHit], anomaly: float | None, classifier: float | None,
          weights: dict[str, float] | None = None) -> tuple[int, int, dict[str, int]]:
    """Returns (score 0-100, floor set by matched rules, per-layer components 0-100).

    Scores are computed from the same rounded components that are stored with the detection, so
    ``combine_components(components, floor)`` reproduces the score exactly (an auditor can recompute it).
    """
    anomaly, classifier = _probability(anomaly), _probability(classifier)
    w = dict(WEIGHTS)
    w.update(weights or {})
    alerting = [h for h in rule_hits if h.generate]
    r = max((h.effective_score() / 100.0 for h in alerting), default=0.0)
    components: dict[str, int] = {}
    for h in alerting:
        key = h.source if h.source in ("ids", "external", "correlation", "analytic") else "rule"
        components[key] = max(components.get(key, 0), h.effective_score())
    if anomaly is not None:
        components["anomaly"] = int(round(anomaly * 100))
    if classifier is not None:
        components["classifier"] = int(round(classifier * 100))
    p = noisy_or([w["rule"] * r, w["anomaly"] * (anomaly or 0.0), w["classifier"] * (classifier or 0.0)])
    floor = max((h.effective_score() for h in alerting), default=0)
    score = _cap_ml_only(int(round(100 * p)), r, anomaly, classifier)
    return max(score, floor), floor, components


def combine_components(components: dict[str, int], floor: int) -> int:
    """Score of a merged detection: independent layers combine (noisy-or), never below the rule floor."""
    rule_like = max([v for k, v in components.items() if k not in ("anomaly", "classifier")], default=0)
    a, c = components.get("anomaly", 0) / 100.0, components.get("classifier", 0) / 100.0
    p = noisy_or([rule_like / 100.0, WEIGHTS["anomaly"] * a, WEIGHTS["classifier"] * c])
    return max(_cap_ml_only(int(round(100 * p)), rule_like, a, c), floor)


def techniques_for_ml(family: str, top_feature: str | None) -> list[str]:
    if top_feature and (family, top_feature) in FEATURE_TECHNIQUE:
        return list(FEATURE_TECHNIQUE[(family, top_feature)])
    return list(FAMILY_TECHNIQUE.get(family, []))
