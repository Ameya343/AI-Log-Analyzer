"""Stage A (normalise/enrich/route) and stage B (stateful detection, batch scoring, SHAP).

Work items are plain JSON-able dicts so the same code runs in-process or across Kafka.
Every item carries a *routing key*; stage-B state for that key lives in exactly one
partition, which is what makes horizontal scaling exact (SRS section 14, "Partition by
entity").
"""
from __future__ import annotations

import hashlib
import logging
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable

import numpy as np

from ..detect.external import external_hit, prompt_injection_hit
from ..detect.ml import ModelSet
from ..detect.scoring import blend, techniques_for_ml
from ..detect.sigma import SigmaEngine
from ..detect.sigma.rule import SigmaCorrelation, SigmaRule
from ..enrich import Enricher
from ..features.families import FeatureResult, Family, build_families, default_family_for
from ..features.state import LRU
from ..mitre.attack import AttackDB
from ..parsers import Normalizer, RawRecord
from ..schema.event import Event, get, summary
from ..schema.models import Candidate, RuleHit
from ..util.timeutil import parse_time

log = logging.getLogger("ala.pipeline")
RECENT_IDS = 100_000


def partition_for(routing_key: str, partitions: int) -> int:
    if partitions <= 1:
        return 0
    key = routing_key.encode("utf-8", "surrogatepass")   # any str routes; lone surrogates must not crash a batch
    return int.from_bytes(hashlib.blake2b(key, digest_size=8).digest(), "big") % partitions


@dataclass
class NormalizeOutput:
    events: list[Event] = field(default_factory=list)
    items: list[dict] = field(default_factory=list)
    failures: list[tuple[RawRecord, str]] = field(default_factory=list)
    skipped: int = 0


class NormalizeStage:
    """Stateless apart from per-source parser state; scale out freely."""

    def __init__(self, enricher: Enricher, rules: list[SigmaRule], correlations: list[SigmaCorrelation],
                 attack: AttackDB, families: dict[str, Family] | None = None,
                 disabled: dict[str, set[str]] | None = None, is_own_alert: Any = None) -> None:
        self.enricher = enricher
        self.sigma = SigmaEngine(rules, correlations, disabled)
        self.attack = attack
        self.families = families or build_families()
        self.normalizer = Normalizer(is_own_alert)
        self._recent: OrderedDict[str, bool] = OrderedDict()       # key -> was it a copy

    def process(self, records: list[RawRecord]) -> NormalizeOutput:
        res = self.normalizer.normalize(records)
        out = NormalizeOutput(failures=res.failures, skipped=res.skipped)
        for ev in res.events:
            if self._seen_before(ev):
                out.skipped += 1
                continue
            self._process_event(ev, out)
        return out

    def _seen_before(self, ev: Event) -> bool:
        """The same cloud event arriving by a second route (directly and through a SIEM) must not count twice, nor the
        copy of an event that Elastic Security puts into its alerts. Two documents that are both originals are never
        taken for one: two clusters may use the same index names and IDs."""
        doc = get(ev, "ala.doc")
        if get(ev, "ala.vendor_id"):
            key, copy = get(ev, "event.id"), True
        elif doc:
            key, copy = f"{get(ev, 'ala.tenant')}|{get(ev, 'ala.raw_event_id')}", doc == "copy"
        else:
            return False
        if key in self._recent and (copy or self._recent[key]):
            return True
        self._recent[key] = copy
        if len(self._recent) > RECENT_IDS:
            self._recent.popitem(last=False)
        return False

    def flush(self) -> NormalizeOutput:
        out = NormalizeOutput()
        for ev in self.normalizer.flush():
            self._process_event(ev, out)
        return out

    def _process_event(self, ev: Event, out: NormalizeOutput) -> None:
        self.enricher.enrich(ev)
        out.events.append(ev)
        tenant = get(ev, "ala.tenant", "default")
        hits: list[RuleHit] = self.sigma.evaluate(ev)
        same = get(ev, "ala.external_alert.same_as")
        if same and any(h.rule_id == same for h in hits):
            # Wazuh applied a rule that ALA put there, and ALA has just applied it to the same line itself: one finding
            ev["ala"].pop("external_alert")
            ev["event"]["kind"] = "event"
        ext = external_hit(ev, self.attack)
        if ext:
            hits.append(ext)
        inj = prompt_injection_hit(ev)
        if inj:
            hits.append(inj)
        fam_keys: dict[str, str] = {}
        for name, fam in self.families.items():
            k = fam.key(ev)
            if k:
                fam_keys[name] = k
        by_family: dict[str, list[dict]] = {name: [] for name in fam_keys}
        rule_only: dict[tuple[str, str, str], list[dict]] = {}
        for h in hits:
            fam = h.family
            if fam in fam_keys:
                by_family[fam].append(h.to_dict())
                continue
            if not h.generate:
                continue  # base rules that only feed correlations
            if fam is None or fam not in ("host", "iam", "ids") and fam not in self.families:
                fam, etype, evalue = default_family_for(ev)
            else:
                etype, evalue = h.entity_type, h.entity_value
                if not evalue:
                    _, etype, evalue = default_family_for(ev)
            if fam in fam_keys:
                by_family[fam].append(h.to_dict())
            else:
                rule_only.setdefault((fam, etype or "host", evalue or "unknown"), []).append(h.to_dict())
        for name, key in fam_keys.items():
            out.items.append({"type": "family", "tenant": tenant, "family": name, "key": key, "event": ev,
                              "hits": by_family[name], "rk": f"{tenant}|{name}|{key}"})
        for (fam, etype, evalue), hs in rule_only.items():
            out.items.append({"type": "rules", "tenant": tenant, "family": fam, "key": evalue,
                              "entity_type": etype, "event": ev, "hits": hs, "rk": f"{tenant}|{fam}|{evalue}"})
        matched_ids = [h.rule_id for h in hits if h.source == "sigma"]
        for corr, key in self.sigma.correlation.routes(ev, matched_ids):
            feeding = [rid for rid in matched_ids if rid in self.sigma.correlation._rule_order.get(corr.id, [])]
            out.items.append({"type": "corr", "tenant": tenant, "corr_id": corr.id, "group": list(key),
                              "rule_ids": feeding, "event": ev,
                              "rk": f"{tenant}|corr|{corr.id}|{'|'.join(key)}"})


class DetectStage:
    """Owns the state for its partitions: entity windows, baselines and correlation counters."""

    def __init__(self, rules: list[SigmaRule], correlations: list[SigmaCorrelation], attack: AttackDB,
                 models: Callable[[str], ModelSet] | ModelSet | None = None, *, threshold: int = 40,
                 context_threshold: int = 20, warmup: int = 5, max_entities: int = 200_000,
                 thresholds: dict[str, dict[str, float]] | None = None,
                 disabled: dict[str, set[str]] | None = None) -> None:
        self.sigma = SigmaEngine(rules, correlations, disabled)
        self.attack = attack
        self.families = build_families(warmup, thresholds)
        self._models = models
        self.threshold = threshold
        self.context_threshold = context_threshold
        self.max_entities = max_entities
        self.states: dict[tuple[str, str], LRU] = {}
        self.stats = {"items": 0, "candidates": 0, "learned": 0}
        self.recorder: list[tuple[str, list[float], dict | None, str]] | None = None  # training data capture
        # Repeated hits on one entity often have identical feature vectors; exact TreeSHAP is deterministic,
        # so identical (model, vector) pairs reuse the explanation.
        self._explain_cache: OrderedDict[tuple, dict | None] = OrderedDict()
        self.explain_cache_size = 4096
        # Repeat hits on an entity merge into the same detection, and merging keeps the stronger SHAP
        # explanation, so a repeat within the dedupe window is only explained if its ML signal is stronger.
        # Or if a behaviour rule has just counted enough: the reasons should then show the same numbers as the rule.
        # That happens once per rule, and after that at most every five minutes, because a scan can trip some of
        # these rules at every new destination. Kept: time, ML signal, top feature, behaviour rules seen.
        self._explained: OrderedDict[tuple, tuple[float, float, str | None, frozenset[str]]] = OrderedDict()
        self.explain_repeat_seconds = 3600.0
        self.explain_counted_seconds = 300.0

    def models_for(self, tenant: str) -> ModelSet:
        if self._models is None:
            return ModelSet()
        if isinstance(self._models, ModelSet):
            return self._models
        return self._models(tenant)

    def _state(self, tenant: str, fam: Family, key: str) -> Any:
        lru = self.states.get((tenant, fam.name))
        if lru is None:
            lru = self.states[(tenant, fam.name)] = LRU(self.max_entities)
        return lru.get_or_create(key, fam.new_state)

    def process(self, items: list[dict]) -> list[Candidate]:
        rows: list[tuple[dict, FeatureResult | None, list[RuleHit]]] = []
        out: list[Candidate] = []
        for item in items:
            self.stats["items"] += 1
            ev = item["event"]
            if item["type"] == "corr":
                corr = self.sigma.correlation.correlations.get(item["corr_id"])
                if corr is None:
                    continue
                for rid in item["rule_ids"]:
                    hit = self.sigma.correlation.feed(item["tenant"], corr, tuple(item["group"]), rid, ev)
                    if hit:
                        rows.append((dict(item, family=corr.family or default_family_for(ev)[0]), None, [hit]))
                continue
            hits = [RuleHit.from_dict(h) for h in item.get("hits", [])]
            fam = self.families.get(item["family"]) if item["type"] == "family" else None
            fr = None
            if fam is not None:
                try:
                    fr = fam.compute(self._state(item["tenant"], fam, item["key"]), ev)
                except (ValueError, TypeError, KeyError, ZeroDivisionError):
                    log.exception("feature computation failed for %s", item["family"])
                    fr = None
                if fr:
                    hits.extend(fr.hits)
                    if self.recorder is not None:
                        self.recorder.append((fr.family, fam.vector(fr), get(ev, "ala.label"), ev.get("@timestamp")))
            rows.append((item, fr, hits))
        scores = self._batch_scores(rows)
        for i, (item, fr, hits) in enumerate(rows):
            a, c = scores.get(i, (None, None))
            cand = self._candidate(item, fr, hits, a, c)
            if cand is not None:
                out.append(cand)
        self.stats["candidates"] += len(out)
        return out

    def _batch_scores(self, rows: list[tuple[dict, FeatureResult | None, list[RuleHit]]]) -> dict[int, tuple]:
        by_fam: dict[tuple[str, str], list[int]] = {}
        for i, (item, fr, _) in enumerate(rows):
            if fr is not None:
                by_fam.setdefault((item["tenant"], fr.family), []).append(i)
        scores: dict[int, tuple] = {}
        for (tenant, fam_name), idxs in by_fam.items():
            ms = self.models_for(tenant)
            fam = self.families[fam_name]
            X = np.array([fam.vector(rows[i][1]) for i in idxs], dtype=float)  # type: ignore[arg-type]
            a = ms.anomaly[fam_name].score(X) if fam_name in ms.anomaly else None
            c = ms.classifier[fam_name].predict_proba(X) if fam_name in ms.classifier else None
            for j, i in enumerate(idxs):
                scores[i] = (float(a[j]) if a is not None else None, float(c[j]) if c is not None else None)
        return scores

    def _candidate(self, item: dict, fr: FeatureResult | None, hits: list[RuleHit], a: float | None,
                   c: float | None) -> Candidate | None:
        ev = item["event"]
        tenant = item["tenant"]
        score, floor, comps = blend(hits, a, c)
        alerting = [h for h in hits if h.generate]
        if score < self.threshold:
            # below threshold: baselines learn from the event (SRS step 7); low "context" rules may still
            # attach it to an incident that is already open
            if fr is not None and fr.learn is not None:
                fr.learn()
                self.stats["learned"] += 1
            if score < self.context_threshold:
                return None
        ml = None
        techniques: list[str] = []
        for h in alerting:
            for t in h.techniques:
                if t not in techniques:
                    techniques.append(t)
        labels = sorted({lab for h in alerting for lab in h.labels})
        fam_name = fr.family if fr else item.get("family")
        ml_strength = max(a or 0.0, c or 0.0)
        if fr is not None and score >= self.threshold and ml_strength >= 0.3:
            ms = self.models_for(tenant)
            model = ms.classifier.get(fr.family) if (c or 0) >= (a or 0) and fr.family in ms.classifier \
                else ms.anomaly.get(fr.family)
            if model is not None:
                fam = self.families[fr.family]
                vec = fam.vector(fr)
                ekey = (tenant, fr.family, fr.entity_value)
                t_ev = _epoch(ev.get("@timestamp"))
                prev = self._explained.get(ekey)
                age = abs(t_ev - prev[0]) if prev is not None else self.explain_repeat_seconds
                if age >= self.explain_repeat_seconds:
                    prev = None
                counted = frozenset(h.rule_id for h in alerting if h.source == "analytic")
                repeat = prev is not None and ml_strength <= prev[1] + 0.05 and counted <= prev[3] \
                    and (not counted or age < self.explain_counted_seconds)
                ckey = (ms.version_of(fr.family, model.kind).get("model_id") or id(model), tuple(vec))
                if repeat:
                    expl = None
                elif ckey in self._explain_cache:
                    self._explain_cache.move_to_end(ckey)
                    expl = self._explain_cache[ckey]
                else:
                    try:
                        expl = model.explain(np.array(vec, dtype=float))
                    except Exception:  # noqa: BLE001 - explanation failure must not drop the alert
                        log.exception("SHAP explanation failed")
                        expl = None
                    self._explain_cache[ckey] = expl
                    if len(self._explain_cache) > self.explain_cache_size:
                        self._explain_cache.popitem(last=False)
                expl = dict(expl, values=list(expl["values"])) if expl else None
                if expl:
                    best = max(zip(expl["feature_names"], expl["values"]), key=lambda p: p[1], default=(None, 0))
                    top_feature = best[0] if best[1] > 0 else None
                else:
                    top_feature = prev[2] if repeat and prev is not None else None
                if not repeat:
                    self._explained[ekey] = (t_ev, max(ml_strength, prev[1]) if prev else ml_strength, top_feature,
                                             counted | prev[3] if prev else counted)
                    self._explained.move_to_end(ekey)
                    if len(self._explained) > 50_000:
                        self._explained.popitem(last=False)
                ml = {"model": {"family": fr.family, "kind": model.kind,
                                **ms.version_of(fr.family, model.kind)},
                      "explanation": expl, "features": fr.features, "context": fr.context,
                      "anomaly": a, "classifier": c}
                if (expl or repeat) and not techniques:
                    techniques = techniques_for_ml(fr.family, top_feature)
        if not techniques and fam_name in ("auth_src", "auth_user", "process", "dns_domain", "dns_host", "network",
                                           "cloud") and (a or c):
            techniques = techniques_for_ml(fam_name, None)
        techniques, tactics = self.attack.normalize(techniques, [t for h in alerting for t in h.tactics])
        if fr is not None:
            etype, evalue = fr.entity_type, fr.entity_value
        elif alerting and alerting[0].entity_value:
            etype, evalue = alerting[0].entity_type or "host", alerting[0].entity_value
        else:
            _, etype, evalue = default_family_for(ev)
            if item["type"] == "rules":
                etype, evalue = item.get("entity_type", etype), item.get("key", evalue)
        if alerting and alerting[0].source == "correlation" and alerting[0].entity_value:
            etype, evalue = alerting[0].entity_type or etype, alerting[0].entity_value
        context_only = score < self.threshold
        return Candidate(tenant=tenant, family=fam_name or "host", entity_type=etype or "host",
                         entity_value=str(evalue), event_id=get(ev, "event.id"), ts=ev.get("@timestamp"),
                         score=score, floor=floor, components=comps, techniques=techniques, tactics=tactics,
                         rule_hits=[h.to_dict() for h in alerting], ml=ml,
                         entities=dict(get(ev, "ala.entities") or {}), event_summary=summary(ev), labels=labels,
                         pivots={"context_only": context_only},
                         core_entities=dict(get(ev, "ala.core_entities") or {}))

    # ------------------------------------------------------------- persistence
    def snapshot(self) -> dict[str, Any]:
        from ..features.serialize import encode
        return {"correlation": self.sigma.correlation.snapshot(),
                "states": [[t, f, [[k, encode(v)] for k, v in lru.items()]] for (t, f), lru in self.states.items()]}

    def restore(self, snap: dict[str, Any]) -> None:
        from ..features.serialize import decode
        self.sigma.correlation.restore(snap.get("correlation", []))
        for t, f, entries in snap.get("states", []):
            lru = self.states.setdefault((t, f), LRU(self.max_entities))
            for k, v in entries:
                lru[k] = decode(v)


def _epoch(ts: Any) -> float:
    try:
        return parse_time(ts).timestamp() if ts else 0.0
    except (ValueError, TypeError):
        return 0.0
