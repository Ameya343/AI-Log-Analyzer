"""Safe JSON (de)serialisation of detection state for snapshots and worker restarts.

Only registered classes can be rebuilt, so a tampered snapshot cannot instantiate
arbitrary objects (unlike pickle).
"""
from __future__ import annotations

from collections import deque
from typing import Any

from . import families as fam
from .state import LRU, Profile, SlidingCounter, SlidingDistinct, SlidingSum

_CLASSES = {c.__name__: c for c in (fam.AuthSrcState, fam.AuthUserState, fam.ProcGroupState, fam.DnsDomainState,
                                     fam.DnsHostState, fam.NetSrcState, fam.CloudIdState)}


def encode(obj: Any) -> Any:
    if isinstance(obj, SlidingCounter):
        return {"__t": "SC", "d": obj.to_list()}
    if isinstance(obj, SlidingDistinct):
        return {"__t": "SD", "d": obj.to_list()}
    if isinstance(obj, SlidingSum):
        return {"__t": "SS", "d": obj.to_list()}
    if isinstance(obj, Profile):
        return {"__t": "PR", "d": obj.to_dict()}
    if isinstance(obj, LRU):
        return {"__t": "LRU", "m": obj.max_size, "d": [[k, encode(v)] for k, v in obj.items()]}
    if isinstance(obj, deque):
        return {"__t": "DQ", "m": obj.maxlen, "d": list(obj)}
    if type(obj).__name__ in _CLASSES:
        return {"__t": "OBJ", "c": type(obj).__name__, "d": {k: encode(v) for k, v in vars(obj).items()}}
    if isinstance(obj, dict):
        return {"__t": "D", "d": [[k, encode(v)] for k, v in obj.items()]}
    if isinstance(obj, (list, tuple)):
        return [encode(v) for v in obj]
    return obj


def decode(data: Any) -> Any:
    if isinstance(data, list):
        return [decode(v) for v in data]
    if not isinstance(data, dict) or "__t" not in data:
        return data
    t = data["__t"]
    if t == "SC":
        return SlidingCounter.from_list(data["d"])
    if t == "SD":
        s = SlidingDistinct.from_list([data["d"][0], [(ts, tuple(v) if isinstance(v, list) else v)
                                                      for ts, v in data["d"][1]]])
        return s
    if t == "SS":
        return SlidingSum.from_list(data["d"])
    if t == "PR":
        return Profile.from_dict(data["d"])
    if t == "LRU":
        lru = LRU(data["m"])
        for k, v in data["d"]:
            lru[k] = decode(v)
        return lru
    if t == "DQ":
        return deque(data["d"], maxlen=data["m"])
    if t == "D":
        return {k: decode(v) for k, v in data["d"]}
    if t == "OBJ":
        cls = _CLASSES.get(data["c"])
        if cls is None:
            raise ValueError(f"refusing to restore unknown state class {data['c']!r}")
        obj = cls.__new__(cls)
        for k, v in data["d"].items():
            setattr(obj, k, decode(v))
        return obj
    raise ValueError(f"unknown state tag {t!r}")
