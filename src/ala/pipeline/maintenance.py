"""Periodic housekeeping that every long-running ALA process must do.

Per process (the state lives in this process):

* **alert spool replay**: alerts that could not be delivered while a SIEM or webhook was down
  are retried, so an outage delays write-back but never loses it;
* **e-mail digests**: alerts held back by the per-recipient rate limit are sent as one digest.

Once per data store (a lease picks one process; another takes over if it stops):

* **breach reminders**: open regulatory duties close to their deadline (CERT-In 6 h, DPDP ...);
* **retention purge**: events older than the tenant's retention (never below the framework floors)
  are deleted, except evidence of detections. The last run is recorded in the store, so frequent
  restarts neither skip the daily purge nor repeat it.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Callable

from .lease import EngineLease, LeaseHeld

log = logging.getLogger("ala.maintenance")

JOB_LEASE_KEY = "job-maintenance"
RETENTION_KEY = "retention-last-run"


class Maintenance:
    def __init__(self, ctx: Any, *, spool_seconds: float = 60.0, digest_seconds: float = 900.0,
                 reminder_seconds: float = 60.0, retention_seconds: float = 86400.0, cluster_jobs: bool = True,
                 lease_ttl: float = 180.0) -> None:
        self.ctx = ctx
        self.every = {"spool": spool_seconds, "digest": digest_seconds, "reminders": reminder_seconds}
        self.retention_seconds = retention_seconds
        self.cluster_jobs = cluster_jobs
        self.lease_ttl = lease_ttl
        self.lease: EngineLease | None = None
        now = time.monotonic()
        # Spool leftovers from a previous run and overdue reminders go out on the first tick.
        self._last = {"spool": now - spool_seconds, "digest": now, "reminders": now - reminder_seconds}

    # ------------------------------------------------------------------ scheduling
    def _due(self, job: str) -> bool:
        now = time.monotonic()
        if now - self._last[job] >= self.every[job]:
            self._last[job] = now
            return True
        return False

    @staticmethod
    def _safe(job: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Exception:  # noqa: BLE001 - housekeeping must never take the process down
            log.exception("maintenance job %s failed", job)
            return 0

    def leader(self) -> bool:
        """True if this process runs the once-per-store jobs."""
        if self.lease is not None and not self.lease.held():
            self.lease.release()
            self.lease = None
        if self.lease is None:
            try:
                self.lease = EngineLease(self.ctx.store, ttl=self.lease_ttl, purpose="maintenance",
                                         key=JOB_LEASE_KEY).acquire()
            except LeaseHeld:
                return False
        return True

    def tick(self) -> dict[str, int]:
        """Run whatever is due; returns {job: count} for the jobs that ran."""
        done: dict[str, int] = {}
        if self._due("spool"):
            done["spool"] = self._safe("spool", self.replay_spool)
        if self._due("digest"):
            done["digest"] = self._safe("digest", self.ctx.notifier.flush_digests)
        if self.cluster_jobs and self.leader():
            if self._due("reminders"):
                from ..compliance.breach import run_reminders
                done["reminders"] = self._safe("reminders", lambda: run_reminders(self.ctx))
            purged = self._safe("retention", self.retention_if_due)
            if purged is not None:
                done["retention"] = purged
        return done

    # ------------------------------------------------------------------ jobs
    def replay_spool(self) -> int:
        pool = getattr(self.ctx, "writer_pool", None)
        return pool.replay_spool() if pool is not None else 0

    def retention_if_due(self) -> int | None:
        if not getattr(self.ctx.settings.compliance, "retention_purge", True):
            return None
        last = float((self.ctx.store.kv_get("_engine", RETENTION_KEY) or {}).get("at", 0))
        if time.time() - last < self.retention_seconds:
            return None
        # Record the run first: a purge that crashes part-way must not turn into a restart loop of purges.
        self.ctx.store.kv_set("_engine", RETENTION_KEY, {"at": time.time()})
        from ..compliance.retention import purge
        tenants = {t["id"] for t in self.ctx.store.list_tenants()} | {self.ctx.settings.default_tenant}
        deleted = 0
        for tenant in sorted(tenants):
            try:
                deleted += purge(self.ctx, tenant, actor="scheduler")
            except Exception:  # noqa: BLE001 - one tenant's failure must not block the others
                log.exception("retention purge failed for tenant %s", tenant)
        from ..accounts import Accounts
        self._safe("signups", Accounts(self.ctx).purge)
        log.info("retention purge removed %d events", deleted)
        return deleted

    def close(self) -> None:
        """Send held digests and hand the cluster jobs to another process."""
        self._safe("digest", self.ctx.notifier.flush_digests)
        if self.lease is not None:
            self.lease.release()
            self.lease = None


def run_maintenance(maint: Maintenance, stop: Any, interval: float = 10.0) -> None:
    """Background loop for processes that have no other periodic loop to hook into."""
    try:
        while not stop.wait(interval):
            maint.tick()
    finally:
        maint.close()
