"""Single-node guard: one process at a time runs detection against a data store.

Without a bus, detection state lives in the process that runs the engine. A second process
on the same store (say ``ala serve`` plus a separate ``ala worker``) would split each entity's
history and overwrite the other's snapshots. The lease makes that mistake fail loudly.
Scale-out deployments use ``bus.type: kafka`` instead, where workers coordinate through the
bus and need no lease.
"""
from __future__ import annotations

import logging
import os
import secrets
import socket
import threading
import time
from typing import Any

log = logging.getLogger("ala.lease")

LEASE_KEY = "engine-lease"


class LeaseHeld(RuntimeError):
    pass


class EngineLease:
    def __init__(self, store: Any, *, ttl: float = 60.0, purpose: str = "engine", key: str = LEASE_KEY) -> None:
        self.store, self.ttl, self.purpose, self.key = store, ttl, purpose, key
        self.owner = f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(4)}"
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _write(self) -> None:
        self.store.kv_set("_engine", self.key, {"owner": self.owner, "purpose": self.purpose,
                                                 "expires": time.time() + self.ttl})

    def acquire(self, *, wait: float = 0.0) -> EngineLease:
        if self._thread is not None:
            return self
        deadline = time.monotonic() + wait
        while True:
            cur = self.store.kv_get("_engine", self.key) or {}
            if not cur or cur.get("owner") == self.owner or float(cur.get("expires", 0)) < time.time():
                self._write()
                time.sleep(0.05)   # a concurrent claimer's write lands now or never; re-read to settle it
                if (self.store.kv_get("_engine", self.key) or {}).get("owner") == self.owner:
                    break
            if time.monotonic() >= deadline:
                left = max(0, int(float(cur.get("expires", 0)) - time.time()))
                raise LeaseHeld(
                    f"another ALA process ({cur.get('owner')}, {cur.get('purpose')}) is running detection on this "
                    f"data store (lease expires in {left}s). Run a single process (`ala serve --with-connectors`), "
                    f"or set bus.type: kafka to run separate ingest/detect/correlate workers.")
            time.sleep(1.0)
        self._thread = threading.Thread(target=self._renew, name="ala-lease", daemon=True)
        self._thread.start()
        return self

    def _renew(self) -> None:
        while not self._stop.wait(self.ttl / 3):
            try:
                cur = self.store.kv_get("_engine", self.key) or {}
                if cur.get("owner") not in (None, self.owner):
                    log.error("%s lease taken over by %s", self.purpose, cur.get("owner"))
                    return
                self._write()
            except Exception:  # noqa: BLE001 - a database hiccup must not kill the process
                log.exception("lease renewal failed")

    def release(self) -> None:
        self._stop.set()
        try:
            if (self.store.kv_get("_engine", self.key) or {}).get("owner") == self.owner:
                self.store.kv_set("_engine", self.key, {"owner": None, "expires": 0})
        except Exception:  # noqa: BLE001
            log.exception("lease release failed")

    def held(self) -> bool:
        """True while this process still owns the lease (another process may have taken it over)."""
        cur = self.store.kv_get("_engine", self.key) or {}
        return cur.get("owner") == self.owner and float(cur.get("expires", 0)) >= time.time()

    def __enter__(self) -> EngineLease:
        return self.acquire()

    def __exit__(self, *exc: Any) -> None:
        self.release()
