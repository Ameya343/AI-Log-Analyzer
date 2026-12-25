"""Per-tenant retention that never drops below what enabled frameworks require (PCI 12 months,
DPDP Rule 6 one year, CERT-In 180 days). Evidence of open or recent incidents is pinned and kept."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from ..util.timeutil import to_iso, utcnow
from .frameworks import minimum_retention_days

DEFAULT_RETENTION_DAYS = 90


def policy_for(ctx: Any, tenant: str) -> dict[str, Any]:
    st = ctx.tenant_settings(tenant) or {}
    frameworks = st.get("frameworks") or ctx.settings.compliance.frameworks
    required = minimum_retention_days(frameworks)
    configured = int(st.get("retention_days", DEFAULT_RETENTION_DAYS))
    return {"configured_days": configured, "required_days": required,
            "retention_days": max(configured, required), "frameworks": frameworks}


def purge(ctx: Any, tenant: str, actor: str = "system") -> int:
    p = policy_for(ctx, tenant)
    cutoff = to_iso(utcnow() - timedelta(days=p["retention_days"]))
    n = ctx.store.purge_events(tenant, cutoff, keep_pinned=True)
    ctx.audit.record(tenant, actor, "retention.purge", tenant, {"before": cutoff, "deleted": n, **p})
    return n
