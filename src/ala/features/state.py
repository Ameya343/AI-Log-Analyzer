"""Bounded, serialisable state primitives: sliding windows, frequency profiles and an LRU map.

All windows use *event time*, so replaying historical logs (batch mode) produces the same
features as streaming them live.
"""
from __future__ import annotations

import math
from collections import Counter, OrderedDict, deque
from typing import Any, Hashable


class SlidingCounter:
    __slots__ = ("seconds", "items", "max_items")

    def __init__(self, seconds: float, max_items: int = 20000) -> None:
        self.seconds = seconds
        self.items: deque[float] = deque()
        self.max_items = max_items

    def _trim(self, now: float) -> None:
        horizon = now - self.seconds
        while self.items and self.items[0] < horizon:
            self.items.popleft()
        while len(self.items) > self.max_items:
            self.items.popleft()

    def add(self, ts: float) -> None:
        self.items.append(ts)
        self._trim(ts)

    def count(self, now: float) -> int:
        self._trim(now)
        return len(self.items)

    def to_list(self) -> list:
        return [self.seconds, list(self.items)]

    @classmethod
    def from_list(cls, d: list) -> "SlidingCounter":
        c = cls(d[0])
        c.items.extend(d[1])
        return c


class SlidingDistinct:
    __slots__ = ("seconds", "items", "counts", "max_items")

    def __init__(self, seconds: float, max_items: int = 20000) -> None:
        self.seconds = seconds
        self.items: deque[tuple[float, Hashable]] = deque()
        self.counts: Counter = Counter()
        self.max_items = max_items

    def _pop(self) -> None:
        _, v = self.items.popleft()
        self.counts[v] -= 1
        if self.counts[v] <= 0:
            del self.counts[v]

    def _trim(self, now: float) -> None:
        horizon = now - self.seconds
        while self.items and self.items[0][0] < horizon:
            self._pop()
        while len(self.items) > self.max_items:
            self._pop()

    def add(self, ts: float, value: Hashable) -> None:
        if value is None or value == "":
            return
        self.items.append((ts, value))
        self.counts[value] += 1
        self._trim(ts)

    def distinct(self, now: float) -> int:
        self._trim(now)
        return len(self.counts)

    def total(self, now: float) -> int:
        self._trim(now)
        return len(self.items)

    def values(self) -> list:
        return list(self.counts)

    def to_list(self) -> list:
        return [self.seconds, [list(i) for i in self.items]]

    @classmethod
    def from_list(cls, d: list) -> "SlidingDistinct":
        s = cls(d[0])
        for ts, v in d[1]:
            s.items.append((ts, v))
            s.counts[v] += 1
        return s


class SlidingSum:
    __slots__ = ("seconds", "items", "total")

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.items: deque[tuple[float, float]] = deque()
        self.total = 0.0

    def add(self, ts: float, value: float) -> None:
        self.items.append((ts, float(value)))
        self.total += float(value)
        self.trim(ts)

    def trim(self, now: float) -> None:
        horizon = now - self.seconds
        while self.items and self.items[0][0] < horizon:
            self.total -= self.items.popleft()[1]
        if len(self.items) > 50000:
            self.total -= self.items.popleft()[1]

    def sum(self, now: float) -> float:
        self.trim(now)
        return max(0.0, self.total)

    def to_list(self) -> list:
        return [self.seconds, [list(i) for i in self.items]]

    @classmethod
    def from_list(cls, d: list) -> "SlidingSum":
        s = cls(d[0])
        for ts, v in d[1]:
            s.items.append((ts, v))
            s.total += v
        return s


class Profile:
    """Long-term frequency profile (countries per user, destinations per host...). Bounded."""
    __slots__ = ("counts", "total", "max_size", "first_ts", "last_ts")

    def __init__(self, max_size: int = 256) -> None:
        self.counts: dict[str, list] = {}   # value -> [count, last_ts]
        self.total = 0
        self.max_size = max_size
        self.first_ts = 0.0
        self.last_ts = 0.0

    def seen(self, value: Any) -> bool:
        return value is not None and str(value) in self.counts

    def count(self, value: Any) -> int:
        c = self.counts.get(str(value))
        return c[0] if c else 0

    def frequency(self, value: Any) -> float:
        return self.count(value) / self.total if self.total else 0.0

    def add(self, value: Any, ts: float) -> None:
        if value is None or value == "":
            return
        key = str(value)
        if not self.first_ts:
            self.first_ts = ts
        self.last_ts = max(self.last_ts, ts)
        c = self.counts.get(key)
        if c:
            c[0] += 1
            c[1] = ts
        else:
            if len(self.counts) >= self.max_size:
                victim = min(self.counts.items(), key=lambda kv: (kv[1][0], kv[1][1]))[0]
                del self.counts[victim]
            self.counts[key] = [1, ts]
        self.total += 1

    def to_dict(self) -> dict:
        return {"c": self.counts, "t": self.total, "m": self.max_size, "f": self.first_ts, "l": self.last_ts}

    @classmethod
    def from_dict(cls, d: dict) -> "Profile":
        p = cls(d.get("m", 256))
        p.counts = {k: list(v) for k, v in d.get("c", {}).items()}
        p.total = d.get("t", 0)
        p.first_ts = d.get("f", 0.0)
        p.last_ts = d.get("l", 0.0)
        return p


class LRU(OrderedDict):
    """Size-bounded mapping; evicts the least recently used entity state."""

    def __init__(self, max_size: int = 100_000) -> None:
        super().__init__()
        self.max_size = max_size

    def get_or_create(self, key: Hashable, factory) -> Any:  # noqa: ANN001
        if key in self:
            self.move_to_end(key)
            return self[key]
        value = factory()
        self[key] = value
        if len(self) > self.max_size:
            self.popitem(last=False)
        return value


def log1p_scaled(x: float) -> float:
    return math.log10(1.0 + max(0.0, float(x)))


def coefficient_of_variation(values: list[float]) -> float:
    if len(values) < 2:
        return float("inf")
    mean = sum(values) / len(values)
    if mean <= 0:
        return float("inf")
    var = sum((v - mean) ** 2 for v in values) / (len(values) - 1)
    return math.sqrt(var) / mean
