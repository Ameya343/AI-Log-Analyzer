"""Single-node engine: runs stages A (normalise), B (detect) and C (correlate) in one process,
with N logical detect partitions.

For scale-out the same stage objects run in separate worker pools connected by a message bus
(:mod:`ala.pipeline.distributed`). Detection state is keyed by entity and routed
deterministically, so a given partition count gives the same results either way.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..correlate.correlator import CorrelateResult, Correlator
from ..graph.builder import GraphBuilder
from ..parsers import RawRecord
from ..schema.event import as_list, get
from ..output.alerts import own_alert_checker
from ..util.jsonutil import dumps
from ..util.text import scrub_surrogates
from ..util.timeutil import to_iso, utcnow
from .metrics import Metrics
from .stages import DetectStage, NormalizeOutput, NormalizeStage, partition_for

log = logging.getLogger("ala.engine")


@dataclass
class EngineResult:
    events: int = 0
    failures: int = 0
    skipped: int = 0
    candidates: int = 0
    detections: list = field(default_factory=list)
    incidents: list = field(default_factory=list)
    suppressed: int = 0
    seconds: float = 0.0


def new_detect_stage(ctx: Any) -> DetectStage:
    cfg = ctx.settings.pipeline
    return DetectStage(ctx.rules, ctx.correlations, ctx.attack, models=ctx.models_for,
                       threshold=cfg.alert_threshold, warmup=cfg.baseline_warmup,
                       disabled=getattr(ctx, "rule_disabled", None))


def swap_sigma(stage: Any, ctx: Any) -> None:
    """Give a stage the current rule set, keeping correlation counters for correlations that still exist."""
    from ..detect.sigma import SigmaEngine
    old = stage.sigma
    new = SigmaEngine(ctx.rules, ctx.correlations, getattr(ctx, "rule_disabled", None))
    new.correlation.state = {k: v for k, v in old.correlation.state.items() if k[1] in new.correlation.correlations}
    stage.sigma = new
    stage.attack = ctx.attack


def snapshot_key(partition: int) -> str:
    return f"detect-partition-{partition}"


def unwrap_snapshot(snap: Any) -> tuple[Any, int | None]:
    """Snapshots written by bus workers carry the next offset to read; older ones are bare state."""
    if isinstance(snap, dict) and "__bus_offset" in snap:
        return snap.get("state"), snap["__bus_offset"]
    return snap, None


class Engine:
    def __init__(self, ctx: Any, partitions: int | None = None, *, local_detect: bool = True) -> None:
        self.ctx = ctx
        cfg = ctx.settings.pipeline
        self.cfg = cfg
        self.normalize = NormalizeStage(ctx.enricher, ctx.rules, ctx.correlations, ctx.attack,
                                        disabled=getattr(ctx, "rule_disabled", None),
                                        is_own_alert=own_alert_checker(ctx))
        self.partitions = max(1, partitions or cfg.detect_partitions)
        self.detect = [new_detect_stage(ctx) for _ in range(self.partitions)] if local_detect else []
        self.correlator = Correlator(ctx.store, ctx.attack, cfg, assets=ctx.enricher.assets,
                                     identities=ctx.enricher.identities, keys=ctx.keys)
        self.graph = GraphBuilder(ctx.store, host_for_ip=ctx.enricher.host_for_ip)
        self.metrics = Metrics()
        self.listeners: list[Callable[[CorrelateResult], None]] = []
        self._lock = threading.RLock()
        self._rules_gen = ctx.store.kv_get("_platform", "rules_generation", 0) or 0
        self._rules_checked = time.monotonic()

    # ------------------------------------------------------------------ rules
    def swap_rules(self) -> None:
        """Apply ``ctx.rules`` to every stage between batches (attack patterns edited in the GUI)."""
        with self._lock:
            swap_sigma(self.normalize, self.ctx)
            for d in self.detect:
                swap_sigma(d, self.ctx)
            self.correlator.attack = self.ctx.attack
            self._rules_gen = self.ctx.store.kv_get("_platform", "rules_generation", 0) or 0

    def _maybe_reload_rules(self) -> None:
        """Another process (API pod, admin CLI) changed the rules: reload at most every 10 seconds."""
        now = time.monotonic()
        if now - self._rules_checked < 10:
            return
        self._rules_checked = now
        gen = self.ctx.store.kv_get("_platform", "rules_generation", 0) or 0
        if gen != self._rules_gen:
            self.ctx.reload_rules(bump=False)
            self.swap_rules()

    # ------------------------------------------------------------------ main
    def process(self, records: list[RawRecord]) -> EngineResult:
        t0 = time.perf_counter()
        self._maybe_reload_rules()
        with self._lock:
            out = self.normalize.process(records)
            res = self._continue(out)
        res.seconds = time.perf_counter() - t0
        self.metrics.observe_batch(res, len(records))
        return res

    def flush(self) -> EngineResult:
        with self._lock:
            out = self.normalize.flush()
            res = self._continue(out)
            self.graph.flush()
        return res

    def _continue(self, out: NormalizeOutput) -> EngineResult:
        self._persist(out)
        self.graph.observe(out.events)
        candidates = self._detect(out.items)
        cres = self.correlator.process(candidates)
        if cres.detections:
            self.graph.observe_detections([d for d, _, _ in cres.detections])
        for listener in self.listeners:
            try:
                listener(cres)
            except Exception:  # noqa: BLE001 - delivery problems never stop detection
                log.exception("listener failed")
        return EngineResult(events=len(out.events), failures=len(out.failures), skipped=out.skipped,
                            candidates=len(candidates), detections=cres.detections, incidents=cres.incidents,
                            suppressed=cres.suppressed)

    def _detect(self, items: list[dict]) -> list:
        if self.partitions == 1:
            return self.detect[0].process(items)
        buckets: dict[int, list[dict]] = {}
        for it in items:
            buckets.setdefault(partition_for(it["rk"], self.partitions), []).append(it)
        cands = []
        for p in sorted(buckets):
            cands.extend(self.detect[p].process(buckets[p]))
        return cands

    # ----------------------------------------------------------- persistence
    def _persist(self, out: NormalizeOutput) -> None:
        store = self.ctx.store
        keys = self.ctx.keys
        rows = []
        health: dict[tuple[str, str, str], list] = {}
        for ev in out.events:
            tenant = get(ev, "ala.tenant", "default")
            src = get(ev, "ala.source.id", "unknown")
            h = health.setdefault((tenant, src, get(ev, "ala.source.type", "")), [0, 0, None])
            h[0] += 1
            ts = ev.get("@timestamp")
            if h[2] is None or ts > h[2]:
                h[2] = ts
            if not self.cfg.store_all_events:
                continue
            raw = get(ev, "event.original")
            doc = {k: v for k, v in ev.items()}
            doc["event"] = {k: v for k, v in ev.get("event", {}).items() if k != "original"}
            doc["ala"] = {k: v for k, v in ev.get("ala", {}).items() if k != "native"}
            rows.append({"id": get(ev, "event.id"), "tenant_id": tenant, "ts": ts, "source_id": src,
                         "source_type": get(ev, "ala.source.type"),
                         "category": (as_list(get(ev, "event.category")) or [None])[0],
                         "action": str(get(ev, "event.action") or "")[:128],
                         "host": str(get(ev, "host.name") or "")[:255] or None,
                         "user_name": (get(ev, "ala.user.canonical") or get(ev, "user.name")),
                         "src_ip": get(ev, "source.ip"), "dst_ip": get(ev, "destination.ip"),
                         "doc": dumps(doc), "raw": keys.encrypt(tenant, raw) if raw else None, "pinned": False})
        if rows:
            store.insert_events(rows)
        q = []
        for rec, reason in out.failures:
            h = health.setdefault((rec.tenant, rec.source_id, rec.source_type), [0, 0, None])
            h[1] += 1
            raw = rec.payload if isinstance(rec.payload, str) else dumps(rec.payload)
            q.append({"tenant_id": rec.tenant, "source_id": rec.source_id, "source_type": rec.source_type,
                      "received_at": to_iso(utcnow()), "reason": scrub_surrogates(reason[:500]),
                      "raw": keys.encrypt(rec.tenant, str(raw)[:65536])})
        if q:
            store.add_quarantine(q)
        for (tenant, src, stype), (n, f, last) in health.items():
            store.bump_source_health(tenant, src, stype, events_n=n, failures_n=f, last_event_at=last)

    # ---------------------------------------------------------- state backup
    def snapshot(self) -> None:
        for i, stage in enumerate(self.detect):
            self.ctx.store.kv_set("_engine", snapshot_key(i), stage.snapshot())

    def restore(self) -> int:
        restored = 0
        for i, stage in enumerate(self.detect):
            state, _ = unwrap_snapshot(self.ctx.store.kv_get("_engine", snapshot_key(i)))
            if state:
                stage.restore(state)
                restored += 1
        return restored

    def checkpoint(self, *, snapshot: bool = False) -> None:
        """Make buffered graph updates visible (and optionally save detection state)."""
        with self._lock:
            self.graph.flush()
            if snapshot:
                self.snapshot()
