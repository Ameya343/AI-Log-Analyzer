"""Self-observability: counters and gauges exposed in Prometheus text format (NFR-13)."""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Any


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.counters: dict[str, float] = defaultdict(float)
        self.gauges: dict[str, float] = {}
        self.started = time.time()
        self._window: list[tuple[float, int]] = []

    def inc(self, name: str, value: float = 1.0) -> None:
        with self._lock:
            self.counters[name] += value

    def set(self, name: str, value: float) -> None:
        with self._lock:
            self.gauges[name] = value

    def observe_batch(self, res: Any, records: int) -> None:
        now = time.time()
        with self._lock:
            self.counters["ala_records_received_total"] += records
            self.counters["ala_events_total"] += res.events
            self.counters["ala_parse_failures_total"] += res.failures
            self.counters["ala_candidates_total"] += res.candidates
            self.counters["ala_detections_total"] += len(res.detections)
            self.counters["ala_suppressed_total"] += res.suppressed
            self.counters["ala_batch_seconds_total"] += res.seconds
            self._window.append((now, res.events))
            self._set_rate(now)
            total = self.counters["ala_events_total"] + self.counters["ala_parse_failures_total"]
            self.gauges["ala_parse_failure_ratio"] = (self.counters["ala_parse_failures_total"] / total) if total else 0

    def _set_rate(self, now: float) -> None:
        """Events per second over the last minute. It is worked out again on every look, or it would stay at its last
        value when the logs stop."""
        self._window = [(t, n) for t, n in self._window if now - t <= 60]
        self.gauges["ala_events_per_second"] = sum(n for _, n in self._window) / max(1.0, now - self._window[0][0]) \
            if self._window else 0.0

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            self._set_rate(time.time())
            out = {k: round(v, 3) for k, v in self.counters.items()}
            out.update({k: round(v, 3) for k, v in self.gauges.items()})
        out["uptime_seconds"] = round(time.time() - self.started)
        return out

    def render(self, extra: dict[str, float] | None = None) -> str:
        lines = []
        with self._lock:
            self._set_rate(time.time())
            for k, v in sorted(self.counters.items()):
                lines.append(f"# TYPE {k} counter\n{k} {v:g}")
            gauges = dict(self.gauges)
        gauges["ala_uptime_seconds"] = time.time() - self.started
        gauges.update(extra or {})
        for k, v in sorted(gauges.items()):
            lines.append(f"# TYPE {k} gauge\n{k} {v:g}")
        return "\n".join(lines) + "\n"
