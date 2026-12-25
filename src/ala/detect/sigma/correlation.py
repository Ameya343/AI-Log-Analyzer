"""Sigma correlation rules (event_count, value_count, temporal, temporal_ordered).

State is keyed by ``(tenant, correlation id, group-by values)``. In a scaled-out deployment
the detect stage routes each base-rule hit to the partition that owns that key, so counts
are exact without cross-worker coordination.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable

from ...schema.event import event_id, get
from ...schema.models import RuleHit
from ...util.timeutil import parse_time
from .fields import resolve
from .pack import credit
from .rule import SigmaCorrelation, SigmaRule

MAX_ITEMS_PER_GROUP = 5000
MAX_GROUPS = 200_000


@dataclass
class _Group:
    items: deque = field(default_factory=deque)     # (ts, event_id, rule_id, value)
    fired_until: float = 0.0
    last_ts: float = 0.0


class CorrelationEngine:
    def __init__(self, correlations: list[SigmaCorrelation], rules: list[SigmaRule], allowed=None) -> None:  # noqa: ANN001
        self.allowed = allowed
        self.correlations = {c.id: c for c in correlations}
        self.titles = {r.id: r.title for r in rules}
        name_to_id = {r.name: r.id for r in rules if r.name}
        self.refs: dict[str, list[SigmaCorrelation]] = {}
        self._rule_order: dict[str, list[str]] = {}
        for c in correlations:
            resolved = [name_to_id.get(ref, ref) for ref in c.rules]
            self._rule_order[c.id] = resolved
            for rid in resolved:
                self.refs.setdefault(rid, []).append(c)
        self.state: dict[tuple, _Group] = {}

    # ---------------------------------------------------------------- routing
    def routes(self, ev: dict, rule_ids: Iterable[str]) -> list[tuple[SigmaCorrelation, tuple]]:
        """Correlations fed by these rule hits and their group keys (used for partition routing)."""
        out = []
        seen = set()
        tenant = event_tenant(ev)
        for rid in rule_ids:
            for c in self.refs.get(rid, ()):
                if self.allowed is not None and not self.allowed(c, tenant):
                    continue
                key = self.group_key(c, ev)
                if key is None or (c.id, key) in seen:
                    continue
                seen.add((c.id, key))
                out.append((c, key))
        return out

    @staticmethod
    def group_key(c: SigmaCorrelation, ev: dict) -> tuple | None:
        vals = []
        for g in c.group_by:
            v = resolve(ev, g)
            if v in (None, "", "-", []):
                return None
            vals.append(str(v).lower() if not isinstance(v, list) else ",".join(map(str, v)).lower())
        return tuple(vals)

    # ------------------------------------------------------------------ feed
    def feed(self, tenant: str, c: SigmaCorrelation, key: tuple, rule_id: str, ev: dict) -> RuleHit | None:
        try:
            ts = parse_time(ev.get("@timestamp")).timestamp()
        except ValueError:
            return None
        skey = (tenant, c.id, key)
        g = self.state.get(skey)
        if g is None:
            if len(self.state) >= MAX_GROUPS:
                self.evict(ts)
            g = self.state[skey] = _Group()
        value = None
        if c.type == "value_count":
            v = resolve(ev, str(c.condition.get("field")))
            value = None if v in (None, "", "-") else str(v).lower()
        g.items.append((ts, event_id(ev), rule_id, value))
        g.last_ts = max(g.last_ts, ts)
        horizon = g.last_ts - c.timespan.total_seconds()
        while g.items and g.items[0][0] < horizon:
            g.items.popleft()
        while len(g.items) > MAX_ITEMS_PER_GROUP:
            g.items.popleft()
        if g.last_ts < g.fired_until:
            return None
        metric = self._metric(c, g)
        if not c.threshold_met(metric):
            return None
        g.fired_until = g.last_ts + c.timespan.total_seconds()
        return self._hit(c, key, g, metric)

    def _metric(self, c: SigmaCorrelation, g: _Group) -> float:
        if c.type == "event_count":
            return float(len(g.items))
        if c.type == "value_count":
            return float(len({v for *_, v in g.items if v is not None}))
        order = self._rule_order.get(c.id, [])
        if c.type == "temporal":
            return float(len({rid for _, _, rid, _ in g.items} & set(order)))
        idx = 0  # temporal_ordered: longest prefix of the rule list seen in order
        for _, _, rid, _ in sorted(g.items):
            if idx < len(order) and rid == order[idx]:
                idx += 1
        return float(idx)

    def _hit(self, c: SigmaCorrelation, key: tuple, g: _Group, metric: float) -> RuleHit:
        op, threshold = next(((k, v) for k, v in c.condition.items() if k != "field"), ("gte", metric))
        sym = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "==", "neq": "!="}.get(op, op)
        what = {"event_count": "events", "value_count": f"distinct {c.condition.get('field')}",
                "temporal": "rules seen", "temporal_ordered": "rules seen in order"}[c.type]
        group_desc = ", ".join(f"{f}={v}" for f, v in zip(c.group_by, key))
        conditions = [{"selection": "correlation", "field": f"{c.type}({what})", "op": sym,
                       "expected": threshold, "actual": int(metric)},
                      {"selection": "correlation", "field": "group-by", "op": "equals", "expected": group_desc,
                       "actual": group_desc},
                      {"selection": "correlation", "field": "timespan", "op": "within",
                       "expected": f"{int(c.timespan.total_seconds())}s", "actual": None}]
        from .engine import entity_type_for_field
        etype = c.ala.get("entity")
        evalue = None
        if not etype:
            for f, v in zip(c.group_by, key):
                t = entity_type_for_field(f)
                if t:
                    etype, evalue = t, v
                    break
        elif key:
            idx = next((i for i, f in enumerate(c.group_by) if entity_type_for_field(f) == etype), 0)
            evalue = key[idx]
        values = sorted({v for *_, v in g.items if v is not None})
        order = self._rule_order.get(c.id, [])
        seen = {rid for _, _, rid, _ in g.items}
        measured: dict[str, Any] = {"metric": int(metric), "window_seconds": int(c.timespan.total_seconds()),
                                    "group": dict(zip(c.group_by, key)), "events": len(g.items), "kind": c.type,
                                    "steps": [{"title": self.titles.get(rid, rid), "times": order.count(rid)}
                                              for rid in dict.fromkeys(order) if rid in seen]}
        if values:
            measured["distinct_values_sample"] = values[:20]
            measured["distinct_values"] = len(values)
            measured["distinct_field"] = str(c.condition.get("field"))
        return RuleHit(rule_id=c.id, title=c.title, level=c.level, source="correlation", family=c.family,
                       techniques=list(c.techniques), tactics=list(c.tactics), conditions=conditions,
                       event_ids=[e for _, e, _, _ in list(g.items)[-50:]], entity_type=etype, entity_value=evalue,
                       labels=list(c.ala.get("labels", [])), summary=c.ala.get("summary"), measured=measured,
                       score=c.ala.get("score"), credit=credit(c))

    # ------------------------------------------------------------ maintenance
    def evict(self, now: float) -> int:
        dead = [k for k, g in self.state.items()
                if g.last_ts < now - self.correlations[k[1]].timespan.total_seconds() * 2]
        for k in dead:
            del self.state[k]
        if len(self.state) >= MAX_GROUPS:
            for k in sorted(self.state, key=lambda k: self.state[k].last_ts)[: MAX_GROUPS // 10]:
                del self.state[k]
        return len(dead)

    def snapshot(self) -> list[dict]:
        return [{"k": [k[0], k[1], list(k[2])], "items": list(g.items), "f": g.fired_until, "l": g.last_ts}
                for k, g in self.state.items()]

    def restore(self, rows: list[dict]) -> None:
        for r in rows:
            k = (r["k"][0], r["k"][1], tuple(r["k"][2]))
            if k[1] in self.correlations:
                self.state[k] = _Group(deque(tuple(i) for i in r["items"]), r["f"], r["l"])


def event_tenant(ev: dict) -> str:
    return get(ev, "ala.tenant", "default")
