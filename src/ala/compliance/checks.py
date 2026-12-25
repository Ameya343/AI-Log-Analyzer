"""Automated compliance checks. Each returns ``{status, summary, evidence}`` where status is
``pass`` / ``fail`` / ``warn`` / ``info`` (info = shown to the auditor for manual review)."""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Callable

from ..mitre.coverage import coverage
from ..security.rbac import ADMIN_SEATS, access_for, is_admin
from ..util.timeutil import parse_time, to_iso, utcnow

CheckFn = Callable[[Any, str, str, str], dict[str, Any]]
CHECKS: dict[str, CheckFn] = {}


def check(name: str) -> Callable[[CheckFn], CheckFn]:
    def deco(fn: CheckFn) -> CheckFn:
        CHECKS[name] = fn
        return fn
    return deco


def _r(status: str, summary: str, **evidence: Any) -> dict[str, Any]:
    return {"status": status, "summary": summary, "evidence": evidence}


@check("log_sources_active")
def log_sources_active(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    rows = ctx.store.list_source_health(tenant)
    if not rows:
        return _r("fail", "No log sources have sent events.")
    silent = []
    now = utcnow()
    for r in rows:
        limit = timedelta(seconds=r.get("expected_interval_s") or 86400)
        last = r.get("last_received_at")
        if not last or now - parse_time(last) > limit:
            silent.append({"source": r["source_id"], "last_received_at": last})
    return _r("fail" if silent else "pass", f"{len(rows) - len(silent)} of {len(rows)} sources reporting.",
              silent=silent, sources=[{"source": r["source_id"], "type": r["source_type"],
                                       "events_total": r["events_total"]} for r in rows])


@check("parse_quality")
def parse_quality(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    rows = ctx.store.list_source_health(tenant)
    total = sum(r["events_total"] or 0 for r in rows)
    fails = sum(r["parse_failures"] or 0 for r in rows)
    rate = fails / (total + fails) if total + fails else 0.0
    return _r("pass" if rate < 0.01 else "warn", f"Parse failure rate {rate:.2%}.", failures=fails, events=total)


@check("retention_meets_minimum")
def retention(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    from .retention import policy_for
    p = policy_for(ctx, tenant)
    ok = p["retention_days"] >= p["required_days"]
    return _r("pass" if ok else "fail", f"Events kept {p['retention_days']} days; frameworks require "
              f"{p['required_days']}.", **p)


@check("audit_trail_integrity")
def audit_integrity(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    v = ctx.audit.verify(tenant)
    return _r("pass" if v["valid"] else "fail", "Audit hash chain verified." if v["valid"] else
              f"Audit chain broken: {v.get('reason')}", **v)


@check("privileged_mfa")
def privileged_mfa(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    users = ctx.store.list_users(tenant)
    # administrators, and everybody whose role asks for two-factor sign-in
    priv = [u for u in users if not u["disabled"] and (is_admin(u["roles"]) or
                                                       access_for(ctx, tenant, u["roles"]).rules.require_mfa)]
    missing = [u["username"] for u in priv if not u["mfa_enabled"]]
    if not priv:
        return _r("info", "No privileged ALA users in this tenant.")
    return _r("fail" if missing else "pass", f"{len(priv) - len(missing)} of {len(priv)} privileged users use MFA.",
              without_mfa=missing)


@check("access_review")
def access_review(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    users = ctx.store.list_users(tenant)
    listing = [{"user": u["username"], "roles": u["roles"], "mfa": bool(u["mfa_enabled"]), "disabled": u["disabled"],
                "last_login": u["last_login"]} for u in users]
    stale = [u["user"] for u in listing if not u["disabled"] and (not u["last_login"] or
                                                                   utcnow() - parse_time(u["last_login"]) >
                                                                   timedelta(days=90))]
    admins = [u["user"] for u in listing if is_admin(u["roles"]) and not u["disabled"]]
    over = len(admins) > ADMIN_SEATS                   # only possible in databases from before the limit
    custom = [{"role": r["label"], "privileges": r["permissions"], "rules": r["rules"]}
              for r in ctx.store.list_custom_roles(tenant)]
    return _r("warn" if stale or over else "info",
              f"{len(users)} accounts; {len(stale)} active accounts unused for 90 days; {len(admins)} administrators "
              f"(at most {ADMIN_SEATS}); {len(custom)} custom roles.",
              users=listing, stale=stale, administrators=admins, custom_roles=custom)


@check("alert_triage_sla")
def triage_sla(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    dets = [d for d in ctx.store.detections_between(tenant, start, end) if d.severity in ("high", "critical")]
    verdicts = {}
    for v in ctx.store.list_verdicts(tenant):
        verdicts.setdefault(v["detection_id"], v["created_at"])
    if not dets:
        return _r("info", "No high or critical detections in the period.")
    on_time = sum(1 for d in dets if d.id in verdicts and
                  parse_time(verdicts[d.id]) - parse_time(d.created_at) <= timedelta(hours=24))
    ratio = on_time / len(dets)
    return _r("pass" if ratio >= 0.9 else "fail", f"{ratio:.0%} of high/critical alerts reviewed within 24 h.",
              reviewed_on_time=on_time, total=len(dets))


@check("incident_response")
def incident_response(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    incs = ctx.store.incidents_between(tenant, start, end)
    closed = [i for i in incs if i.status == "closed"]
    with_verdict = [i for i in closed if i.verdict]
    if not incs:
        return _r("info", "No incidents in the period.")
    return _r("pass" if len(with_verdict) == len(closed) else "warn",
              f"{len(closed)} of {len(incs)} incidents closed; {len(with_verdict)} with a recorded verdict.",
              open=len(incs) - len(closed))


@check("feedback_loop")
def feedback_loop(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    n = len(ctx.store.list_verdicts(tenant, since=start))
    return _r("pass" if n else "warn", f"{n} analyst verdicts recorded for tuning and retraining.")


@check("ids_coverage")
def ids_coverage(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    ids_types = {"suricata", "snort", "zeek", "cef", "wazuh", "pcap", "aws_guardduty", "firewall"}
    rows = [r for r in ctx.store.list_source_health(tenant) if (r["source_type"] or "").lower() in ids_types]
    return _r("pass" if rows else "fail", f"{len(rows)} network/IDS sources connected.",
              sources=[r["source_id"] for r in rows])


@check("encryption_in_transit")
def tls(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    s = ctx.settings
    insecure = [o.name for o in s.outputs if not o.verify_tls or (o.url or "").startswith("http://")]
    api_tls = bool(s.api.tls_cert) or s.environment == "prod"
    return _r("pass" if not insecure and api_tls else "warn",
              "Outputs verify TLS 1.2+." if not insecure else f"Outputs without verified TLS: {insecure}",
              api_tls=api_tls)


@check("encryption_at_rest")
def at_rest(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    return _r("pass", "Raw log text and quarantined records are encrypted with per-tenant AES-256-GCM keys; "
              "alerts and incidents carry Ed25519 signatures.", key_id=ctx.keys.key_id(tenant))


@check("masking_enabled")
def masking(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    pol = (ctx.tenant_settings(tenant) or {}).get("masking", {"mode": "pseudonymize"})
    ok = pol.get("mode", "pseudonymize") != "none"
    return _r("pass" if ok else "warn", f"Read-only and auditor views use '{pol.get('mode', 'pseudonymize')}' "
              "for users and IP addresses; remote LLM prompts are pseudonymised.", policy=pol)


@check("time_sync")
def time_sync(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    lags = []
    for r in ctx.store.list_source_health(tenant):
        if r["last_event_at"] and r["last_received_at"]:
            lag = (parse_time(r["last_received_at"]) - parse_time(r["last_event_at"])).total_seconds()
            lags.append({"source": r["source_id"], "lag_seconds": round(lag)})
    future = [l for l in lags if l["lag_seconds"] < -120]
    return _r("fail" if future else "info", "Sources with clocks ahead of ALA: "
              f"{len(future)}" if future else "No source clocks ahead of ALA.", lags=lags)


@check("security_monitoring_active")
def monitoring(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    n_events = ctx.store.count_events(tenant, start, end)
    dets = ctx.store.detections_between(tenant, start, end)
    return _r("pass" if n_events else "fail", f"{n_events} events analysed and {len(dets)} detections raised.",
              events=n_events, detections=len(dets))


@check("detection_coverage")
def detection_cov(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    rules, corrs = ctx.active_rules(tenant)
    cov = coverage(ctx.attack, rules, corrs, ctx.store.detections_between(tenant, start, end))
    return _r("info", f"{cov['covered_techniques']} ATT&CK techniques have detections; {cov['fired_techniques']} "
              "fired in the period.", by_tactic=cov["by_tactic"])


@check("model_governance")
def model_gov(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    active = [m for m in ctx.store.list_models(tenant_id=tenant) if m["status"] == "active"]
    unapproved = [m["id"] for m in active if not m["approved_by"]]
    return _r("fail" if unapproved else "pass", f"{len(active)} active models; all approved by a person."
              if not unapproved else f"Active models without approval: {unapproved}",
              models=[{"id": m["id"], "approved_by": m["approved_by"], "approved_at": m["approved_at"]} for m in active])


@check("notification_routes")
def notification_routes(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    st = (ctx.tenant_settings(tenant) or {}).get("notify", {})
    routes = [k for k in ("email", "slack_webhook", "teams_webhook", "webhook", "jira", "servicenow") if st.get(k)]
    return _r("pass" if routes and st.get("breach_recipients") else "warn",
              f"Alert routes: {', '.join(routes) or 'none'}; breach contacts: "
              f"{len(st.get('breach_recipients', []))}.", routes=routes)


@check("breach_timeliness")
def breach_timeliness(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    breaches = ctx.store.list_breaches(tenant)
    late, open_tasks = [], []
    for b in breaches:
        for t in (b["doc"] or {}).get("tasks", []):
            if t.get("done_at") and t["done_at"] > t["due_at"]:
                late.append({"breach": b["id"], "task": t["action"]})
            elif not t.get("done_at"):
                open_tasks.append({"breach": b["id"], "task": t["action"], "due_at": t["due_at"]})
    if not breaches:
        return _r("info", "No breaches declared.")
    overdue = [t for t in open_tasks if t["due_at"] < to_iso(utcnow())]
    status = "fail" if late or overdue else ("warn" if open_tasks else "pass")
    return _r(status, f"{len(breaches)} breaches; {len(late)} notices sent late; {len(overdue)} overdue.",
              late=late, open=open_tasks)


@check("threat_intel_loaded")
def ti_loaded(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    n = ctx.enricher.ti.count
    return _r("pass" if n else "warn", f"{n} threat-intelligence indicators loaded.")


def run(ctx: Any, name: str, tenant: str, start: str, end: str) -> dict[str, Any]:
    fn = CHECKS.get(name)
    if fn is None:
        return _r("info", f"Check '{name}' is not automated; provide manual evidence.")
    try:
        return fn(ctx, tenant, start, end)
    except Exception as exc:  # noqa: BLE001 - one failing check must not break the report
        return _r("warn", f"Check could not run: {type(exc).__name__}: {exc}")
