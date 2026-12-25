"""Turns correlation results into signed SIEM alerts and notifications.

Only *significant* changes are re-sent (new, severity change, or score up by 10+), so a
long-running incident does not flood SIEMs or inboxes.
"""
from __future__ import annotations

import logging
from typing import Any

from ..correlate.correlator import CorrelateResult
from ..output.alerts import detection_alert, incident_alert, sign_alert

log = logging.getLogger("ala.dispatch")
_SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def significant(new: bool, prev_score: int, score: int, prev_sev: str | None, sev: str) -> bool:
    return new or score >= prev_score + 10 or (prev_sev is not None and _SEV.get(sev, 0) > _SEV.get(prev_sev, 0))


class AlertDispatcher:
    def __init__(self, ctx: Any) -> None:
        self.ctx = ctx
        self._last_sev: dict[str, str] = {}

    def __call__(self, res: CorrelateResult) -> None:
        docs = []
        changed_incidents = {}
        for inc, is_new, prev in res.incidents:
            changed_incidents[inc.id] = (inc, is_new, prev)
        for det, is_new, prev in res.detections:
            prev_sev = self._last_sev.get(det.id)
            if significant(is_new, prev, det.score, prev_sev, det.severity) and "context" not in det.labels:
                inc = changed_incidents.get(det.incident_id, (None,))[0] if det.incident_id else None
                docs.append(detection_alert(det, self.ctx.attack, inc))
            self._last_sev[det.id] = det.severity
        notify_incidents = []
        for inc, is_new, prev in changed_incidents.values():
            key = f"inc:{inc.id}"
            prev_sev = self._last_sev.get(key)
            if significant(is_new, prev, inc.score, prev_sev, inc.severity) and len(inc.detection_ids) > 1:
                docs.append(incident_alert(inc, self.ctx.attack))
            if significant(is_new, prev, inc.score, prev_sev, inc.severity):
                notify_incidents.append((inc, is_new))
            self._last_sev[key] = inc.severity
        if len(self._last_sev) > 200_000:
            self._last_sev.clear()
        if self.ctx.settings.security.sign_alerts:
            docs = [sign_alert(d, self.ctx.keys) for d in docs]
        if docs and self.ctx.writer_pool is not None:
            self.ctx.writer_pool.submit(docs)
        mgr = getattr(self.ctx, "integrations", None)
        if docs and mgr is not None:
            by_tenant: dict[str, list] = {}
            for d in docs:
                by_tenant.setdefault(d["ala"]["tenant"], []).append(d)
            for tenant, tdocs in by_tenant.items():
                try:
                    pool = mgr.writer_pool(tenant)
                except Exception:  # noqa: BLE001 - a broken tenant output never blocks detection
                    log.exception("cannot build output integrations for %s", tenant)
                    continue
                if pool is not None:
                    pool.submit(tdocs)
        notifier = getattr(self.ctx, "notifier", None)
        if notifier is not None and notify_incidents:
            for inc, is_new in notify_incidents:
                try:
                    notifier.incident(inc, is_new)
                except Exception:  # noqa: BLE001
                    log.exception("notification failed for %s", inc.id)
