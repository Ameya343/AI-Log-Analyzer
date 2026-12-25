"""Scale-out pipeline: the single-node stages split into worker pools joined by a message bus.

* **Ingest tier** (API pods, ``ala worker --role ingest``): :class:`BusEngine` normalises,
  enriches, runs Sigma, stores events, updates the graph, and publishes one item per
  (entity, family) to ``<prefix>.items``, partitioned by routing key. Stateless: scale freely.
* **Detect tier** (``--role detect``): :class:`DetectWorker` owns item partitions through the
  consumer group. Each partition's detection state is restored from the store when the
  partition is assigned and saved (with the next offset) on revoke and every
  ``bus.snapshot_seconds``. A hand-over therefore resumes exactly where the old owner
  stopped. After a crash the new owner replays from the last snapshot: detection is
  at-least-once and replayed events can raise a detection's ``count``, never its score.
  Useful replicas = number of item partitions (``pipeline.detect_partitions``).
* **Correlate tier** (``--role correlate``): :class:`CorrelateWorker` owns candidate partitions
  (keyed by tenant), so each tenant's incidents are built by one worker at a time.
"""
from __future__ import annotations

import logging
import os
import secrets
import socket
import threading
import time
from typing import Any

from ..correlate.correlator import CorrelateResult, Correlator
from ..graph.builder import GraphBuilder
from ..schema.models import Candidate
from .bus import BusError, MemoryBus, decode_payload, encode_payload, topics
from .engine import Engine, EngineResult, new_detect_stage, snapshot_key, unwrap_snapshot
from .metrics import Metrics
from .stages import DetectStage, NormalizeOutput, partition_for

log = logging.getLogger("ala.distributed")


def build_bus(ctx: Any) -> Any:
    cfg = ctx.settings.bus
    if cfg.type != "kafka":
        raise BusError("bus.type is 'none': this deployment runs every stage in one process")
    from .bus import KafkaBus
    return KafkaBus(cfg, ctx.resolve_secret, ctx.settings.environment)


def memory_bus_for(settings: Any) -> MemoryBus:
    items, cands = topics(settings.bus.topic_prefix)
    return MemoryBus({items: settings.pipeline.detect_partitions, cands: settings.bus.candidate_partitions})


def _owner_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(4)}"


# ------------------------------------------------------------------ ingest tier
class BusEngine(Engine):
    """Tier 1. Same interface as :class:`Engine`, so the API and connectors are unchanged."""

    def __init__(self, ctx: Any, bus: Any) -> None:
        super().__init__(ctx, local_detect=False)
        self.bus = bus
        self.topic_items, _ = topics(ctx.settings.bus.topic_prefix)
        self.encrypt = ctx.settings.bus.encrypt_payloads

    def _continue(self, out: NormalizeOutput) -> EngineResult:
        self._persist(out)
        self.graph.observe(out.events)
        for it in out.items:
            self.bus.send(self.topic_items, partition_for(it["rk"], self.partitions),
                          encode_payload(self.ctx.keys, self.topic_items, it["tenant"], it, encrypt=self.encrypt))
        self.bus.flush()   # items are durable before the caller checkpoints its source
        self.metrics.inc("ala_bus_items_sent_total", len(out.items))
        return EngineResult(events=len(out.events), failures=len(out.failures), skipped=out.skipped)


# ------------------------------------------------------------------ detect tier
class DetectWorker:
    def __init__(self, ctx: Any, bus: Any, *, group: str = "ala-detect", owner: str | None = None) -> None:
        self.ctx, self.bus = ctx, bus
        cfg = ctx.settings
        self.n_items = cfg.pipeline.detect_partitions
        self.n_cands = cfg.bus.candidate_partitions
        self.topic_items, self.topic_cands = topics(cfg.bus.topic_prefix)
        self.encrypt = cfg.bus.encrypt_payloads
        self.batch = cfg.bus.batch_size
        self.snapshot_seconds = cfg.bus.snapshot_seconds
        self.owner = owner or _owner_id()
        self.stages: dict[int, DetectStage] = {}
        self.positions: dict[int, int] = {}       # next offset to process, per owned partition
        self.metrics = Metrics()
        self._last_snapshot = time.monotonic()
        self._lock = threading.Lock()
        self._rules_gen = ctx.store.kv_get("_platform", "rules_generation", 0) or 0
        self._rules_checked = time.monotonic()
        self.consumer = bus.consumer(self.topic_items, group, self._on_assign, self._on_revoke, self._on_lost)

    def _maybe_reload_rules(self) -> None:
        """Pick up attack patterns and rule switches changed in the GUI (checked at most every 10 s)."""
        now = time.monotonic()
        if now - self._rules_checked < 10:
            return
        self._rules_checked = now
        gen = self.ctx.store.kv_get("_platform", "rules_generation", 0) or 0
        if gen != self._rules_gen:
            from .engine import swap_sigma
            self.ctx.reload_rules(bump=False)
            for stage in self.stages.values():
                swap_sigma(stage, self.ctx)
            self._rules_gen = gen

    # partitions -------------------------------------------------------------
    def _on_assign(self, parts: list[int]) -> dict[int, int | None]:
        starts: dict[int, int | None] = {}
        for p in parts:
            stage = new_detect_stage(self.ctx)
            state, offset = unwrap_snapshot(self.ctx.store.kv_get("_engine", snapshot_key(p)))
            if state:
                stage.restore(state)
            self.stages[p] = stage
            self.ctx.store.kv_set("_engine", f"{snapshot_key(p)}-owner", self.owner)   # fences the old owner
            # no snapshot: rebuild state from the oldest retained message rather than start blind
            start = offset if offset is not None else 0
            self.positions[p] = start
            starts[p] = start
            log.info("detect partition %d assigned to %s (offset %s)", p, self.owner, offset)
        return starts

    def _on_revoke(self, parts: list[int]) -> None:
        for p in parts:
            self._snapshot(p)
            self.stages.pop(p, None)
            self.positions.pop(p, None)

    def _on_lost(self, parts: list[int]) -> None:
        # another worker may already own these partitions: drop state without saving it
        for p in parts:
            self.stages.pop(p, None)
            self.positions.pop(p, None)

    def _snapshot(self, p: int) -> None:
        if p not in self.stages or p not in self.positions:
            return
        if self.ctx.store.kv_get("_engine", f"{snapshot_key(p)}-owner") != self.owner:
            log.warning("detect partition %d now belongs to another worker; not saving stale state", p)
            return
        self.ctx.store.kv_set("_engine", snapshot_key(p),
                              {"__bus_offset": self.positions[p], "state": self.stages[p].snapshot()})

    def snapshot_all(self) -> None:
        for p in sorted(self.stages):
            self._snapshot(p)
        self._last_snapshot = time.monotonic()

    # processing -------------------------------------------------------------
    def run_once(self, timeout: float = 1.0) -> int:
        with self._lock:
            self._maybe_reload_rules()
            msgs = self.consumer.poll(self.batch, timeout)
            by_part: dict[int, list] = {}
            for m in msgs:
                if m.partition in self.stages:
                    by_part.setdefault(m.partition, []).append(m)
            commits: dict[int, int] = {}
            for p in sorted(by_part):
                items = []
                for m in by_part[p]:
                    try:
                        items.append(decode_payload(self.ctx.keys, self.topic_items, m.value,
                                                    require_encrypted=self.encrypt)[1])
                    except Exception as exc:  # noqa: BLE001 - a forged or corrupt message is dropped, not fatal
                        self.metrics.inc("ala_bus_rejected_total")
                        log.warning("dropping bus message %s[%d]@%d: %s", m.topic, m.partition, m.offset, exc)
                cands = self.stages[p].process(items) if items else []
                for c in cands:
                    self.bus.send(self.topic_cands, partition_for(c.tenant, self.n_cands),
                                  encode_payload(self.ctx.keys, self.topic_cands, c.tenant, c.to_dict(),
                                                 encrypt=self.encrypt))
                self.positions[p] = by_part[p][-1].offset + 1
                commits[p] = self.positions[p]
                self.metrics.inc("ala_detect_items_total", len(items))
                self.metrics.inc("ala_detect_candidates_total", len(cands))
            if commits:
                self.bus.flush()            # candidates are durable before input offsets move
                self.consumer.commit(commits)
            if time.monotonic() - self._last_snapshot >= self.snapshot_seconds:
                self.snapshot_all()
            return len(msgs)

    def close(self) -> None:
        with self._lock:
            self.consumer.close()          # revoke -> snapshot of every owned partition


# --------------------------------------------------------------- correlate tier
class CorrelateWorker:
    def __init__(self, ctx: Any, bus: Any, *, group: str = "ala-correlate") -> None:
        from .dispatch import AlertDispatcher

        self.ctx, self.bus = ctx, bus
        cfg = ctx.settings
        _, self.topic_cands = topics(cfg.bus.topic_prefix)
        self.encrypt = cfg.bus.encrypt_payloads
        self.batch = cfg.bus.batch_size
        self.correlator = Correlator(ctx.store, ctx.attack, cfg.pipeline, assets=ctx.enricher.assets,
                                     identities=ctx.enricher.identities, keys=ctx.keys)
        self.graph = GraphBuilder(ctx.store, host_for_ip=ctx.enricher.host_for_ip)
        self.listeners = [AlertDispatcher(ctx)]
        self.metrics = Metrics()
        self._last_flush = time.monotonic()
        self._lock = threading.Lock()
        self.consumer = bus.consumer(self.topic_cands, group, lambda parts: {}, lambda parts: None)

    def run_once(self, timeout: float = 1.0) -> int:
        with self._lock:
            msgs = self.consumer.poll(self.batch, timeout)
            cands: list[Candidate] = []
            commits: dict[int, int] = {}
            for m in msgs:
                try:
                    cands.append(Candidate.from_dict(decode_payload(self.ctx.keys, self.topic_cands, m.value,
                                                                    require_encrypted=self.encrypt)[1]))
                except Exception as exc:  # noqa: BLE001
                    self.metrics.inc("ala_bus_rejected_total")
                    log.warning("dropping bus message %s[%d]@%d: %s", m.topic, m.partition, m.offset, exc)
                commits[m.partition] = m.offset + 1
            res = self.correlator.process(cands) if cands else CorrelateResult()
            if res.detections:
                self.graph.observe_detections([d for d, _, _ in res.detections])
            for listener in self.listeners:
                try:
                    listener(res)
                except Exception:  # noqa: BLE001 - delivery problems never stop correlation
                    log.exception("listener failed")
            if commits:
                self.consumer.commit(commits)
            self.metrics.inc("ala_correlate_candidates_total", len(cands))
            if time.monotonic() - self._last_flush >= 5:
                self.graph.flush()
                self._last_flush = time.monotonic()
            return len(msgs)

    def close(self) -> None:
        with self._lock:
            self.graph.flush()
            self.consumer.close()


def run_worker(worker: Any, stop: threading.Event, idle_wait: float = 0.5) -> None:
    """Loop until ``stop`` is set; bus errors back off instead of crashing the pod."""
    backoff = 1.0
    try:
        while not stop.is_set():
            try:
                if worker.run_once() == 0:
                    stop.wait(idle_wait)
                backoff = 1.0
            except BusError as exc:
                log.warning("bus error: %s (retrying in %.0fs)", exc, backoff)
                stop.wait(backoff)
                backoff = min(backoff * 2, 60.0)
    finally:
        worker.close()
