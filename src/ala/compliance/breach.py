"""Breach declaration and regulatory notification clocks (DPDP Rule 7, CERT-In 6 h, PCI, ISO, SOC 2)."""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from ..util.ids import random_id
from ..util.timeutil import parse_time, to_iso, utcnow
from .frameworks import load_all

log = logging.getLogger("ala.breach")


def declare(ctx: Any, tenant: str, incident_id: str, actor: str, *, frameworks: list[str] | None = None,
            aware_at: str | None = None, notes: str = "", records_affected: int | None = None) -> dict[str, Any]:
    inc = ctx.store.get_incident(tenant, incident_id)
    if inc is None:
        raise KeyError(incident_id)
    enabled = frameworks or (ctx.tenant_settings(tenant).get("frameworks") or ctx.settings.compliance.frameworks)
    aware = parse_time(aware_at) if aware_at else utcnow()
    tasks = []
    fws = load_all()
    for fid in enabled:
        fw = fws.get(fid)
        if not fw:
            continue
        for duty in fw.get("breach", []):
            tasks.append({"id": random_id("bt-", 6), "framework": fid, "framework_name": fw["name"],
                          "authority": duty["authority"], "action": duty["action"], "basis": duty.get("basis", ""),
                          "due_at": to_iso(aware + timedelta(hours=duty["due_hours"])), "done_at": None,
                          "done_by": None, "reference": None, "reminded": False})
    tasks.sort(key=lambda t: t["due_at"])
    breach = {"id": random_id("brc-"), "tenant_id": tenant, "incident_id": incident_id, "declared_by": actor,
              "declared_at": to_iso(utcnow()), "status": "open",
              "doc": {"aware_at": to_iso(aware), "notes": notes[:4000], "records_affected": records_affected,
                      "tasks": tasks}}
    ctx.store.upsert_breach(breach)
    inc.breach = {"id": breach["id"], "declared_at": breach["declared_at"], "next_due": tasks[0]["due_at"]
                  if tasks else None}
    ctx.store.upsert_incident(inc)
    ctx.audit.record(tenant, actor, "breach.declared", incident_id, {"breach": breach["id"],
                                                                     "frameworks": enabled, "tasks": len(tasks)})
    notifier = getattr(ctx, "notifier", None)
    if notifier is not None:
        notifier.breach(tenant, breach, inc)
    return breach


def complete_task(ctx: Any, tenant: str, breach_id: str, task_id: str, actor: str, reference: str = "") -> dict:
    b = ctx.store.get_breach(tenant, breach_id)
    if b is None:
        raise KeyError(breach_id)
    for t in b["doc"]["tasks"]:
        if t["id"] == task_id:
            t.update(done_at=to_iso(utcnow()), done_by=actor, reference=reference[:300])
            break
    else:
        raise KeyError(task_id)
    if all(t["done_at"] for t in b["doc"]["tasks"]):
        b["status"] = "notified"
    ctx.store.upsert_breach(b)
    ctx.audit.record(tenant, actor, "breach.notified", breach_id, {"task": task_id, "reference": reference[:300]})
    return b


def due_reminders(ctx: Any, tenant: str, within_hours: float = 2.0) -> list[tuple[dict, dict]]:
    """Tasks due soon or overdue and not yet reminded; sends reminders through the notifier."""
    out = []
    horizon = to_iso(utcnow() + timedelta(hours=within_hours))
    for b in ctx.store.list_breaches(tenant):
        changed = False
        for t in b["doc"]["tasks"]:
            if not t["done_at"] and not t["reminded"] and t["due_at"] <= horizon:
                t["reminded"] = True
                changed = True
                out.append((b, t))
                notifier = getattr(ctx, "notifier", None)
                if notifier is not None:
                    notifier.breach_reminder(tenant, b, t)
        if changed:
            ctx.store.upsert_breach(b)
    return out


def run_reminders(ctx: Any, within_hours: float = 2.0) -> int:
    """Send due breach reminders for every tenant; called periodically by ``ala serve``."""
    tenants = {t["id"] for t in ctx.store.list_tenants()} | {ctx.settings.default_tenant}
    sent = 0
    for tenant in sorted(tenants):
        try:
            sent += len(due_reminders(ctx, tenant, within_hours))
        except Exception:  # noqa: BLE001 - one tenant's failure must not stop the others' reminders
            log.exception("breach reminders failed for tenant %s", tenant)
    return sent
