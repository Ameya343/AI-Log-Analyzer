"""Detection-side objects: RuleHit, Candidate, Detection, Incident (SRS section 13)."""
from __future__ import annotations

import math

from dataclasses import dataclass, field, fields
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")

# Sigma levels -> confidence used in blending, and the floor a matched rule sets (step 6).
LEVEL_CONFIDENCE = {"informational": 0.10, "low": 0.30, "medium": 0.50, "high": 0.75, "critical": 0.95}
LEVEL_FLOOR = {"informational": 10, "low": 25, "medium": 45, "high": 70, "critical": 90}


def severity_for(score: float) -> str:
    """FR-DET-5: 0-100 score to low/medium/high/critical."""
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def noisy_or(probabilities: list[float]) -> float:
    """Combine independent pieces of evidence; monotonic and bounded to [0, 1]."""
    p = 1.0
    for x in probabilities:
        x = float(x)
        if math.isnan(x):            # unknown evidence is no evidence; NaN would poison every score downstream
            continue
        p *= 1.0 - min(max(x, 0.0), 1.0)
    return 1.0 - p


def _plain_copy(v: Any) -> Any:
    """Copy JSON-shaped data (much cheaper than dataclasses.asdict, which inspects every value)."""
    t = type(v)
    if t is dict:
        return {k: _plain_copy(x) for k, x in v.items()}
    if t is list or t is tuple:
        return [_plain_copy(x) for x in v]
    if hasattr(v, "to_dict"):
        return v.to_dict()
    return v


class _Serializable:
    def to_dict(self) -> dict[str, Any]:
        return {f.name: _plain_copy(getattr(self, f.name)) for f in fields(self)}  # type: ignore[arg-type]

    @classmethod
    def from_dict(cls, data: dict[str, Any]):
        names = {f.name for f in fields(cls)}  # type: ignore[arg-type]
        return cls(**{k: v for k, v in data.items() if k in names})


@dataclass
class RuleHit(_Serializable):
    """A deterministic match: Sigma rule, Sigma correlation, built-in analytic or external IDS/SIEM alert."""
    rule_id: str
    title: str
    level: str = "medium"
    source: str = "sigma"            # sigma | correlation | analytic | ids | external
    family: str | None = None
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    conditions: list[dict] = field(default_factory=list)   # [{field, op, expected, actual}]
    event_ids: list[str] = field(default_factory=list)
    entity_type: str | None = None
    entity_value: str | None = None
    labels: list[str] = field(default_factory=list)
    summary: str | None = None
    score: int | None = None          # explicit score (analytics); else from level
    measured: dict = field(default_factory=dict)
    generate: bool = True             # False: feeds correlations only
    credit: dict | None = None        # community rule: author, licence and link, which its licence asks to show

    def effective_score(self) -> int:
        if self.score is not None:
            return max(0, min(100, int(self.score)))
        return LEVEL_FLOOR.get(self.level, 45)


@dataclass
class Candidate(_Serializable):
    """Output of the detect stage for one (event, feature family): scored but not yet thresholded."""
    tenant: str
    family: str
    entity_type: str
    entity_value: str
    event_id: str
    ts: str
    score: int
    floor: int = 0
    components: dict = field(default_factory=dict)      # layer -> 0..100
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    rule_hits: list[dict] = field(default_factory=list)
    ml: dict | None = None                               # anomaly/classifier scores + explanation
    entities: dict = field(default_factory=dict)
    event_summary: dict = field(default_factory=dict)
    labels: list[str] = field(default_factory=list)
    pivots: dict = field(default_factory=dict)
    core_entities: dict = field(default_factory=dict)   # actor-side entities used to join incidents


@dataclass
class Detection(_Serializable):
    id: str
    tenant: str
    created_at: str
    updated_at: str
    first_seen: str
    last_seen: str
    entity_type: str
    entity_value: str
    family: str
    score: int
    severity: str
    title: str = ""
    components: dict = field(default_factory=dict)
    floor: int = 0
    rule_ids: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    event_ids: list[str] = field(default_factory=list)
    count: int = 1
    incident_id: str | None = None
    status: str = "open"            # open | closed | suppressed
    explanation: dict = field(default_factory=dict)
    entities: dict = field(default_factory=dict)
    labels: list[str] = field(default_factory=list)
    pivots: dict = field(default_factory=dict)
    model: dict | None = None
    verdict: str | None = None
    evidence: list[dict] = field(default_factory=list)  # compact event summaries
    core_entities: dict = field(default_factory=dict)
    dedupe_key: str = ""             # technique (or family) the detection is deduplicated on
    signature: str | None = None


@dataclass
class Incident(_Serializable):
    id: str
    tenant: str
    created_at: str
    updated_at: str
    first_seen: str
    last_seen: str
    status: str = "open"            # open | closed | merged
    score: int = 0
    severity: str = "low"
    title: str = ""
    entities: dict = field(default_factory=dict)       # type -> [values]
    detection_ids: list[str] = field(default_factory=list)
    stage_order: list[dict] = field(default_factory=list)
    score_breakdown: dict = field(default_factory=dict)
    summary: str = ""
    explanation: dict = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    breach: dict | None = None
    assignee: str | None = None
    merged_into: str | None = None
    verdict: str | None = None
    core_entities: dict = field(default_factory=dict)
    signature: str | None = None
