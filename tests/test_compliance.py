"""Compliance and GRC: framework catalogues, automated control checks, signed tamper-evident auditor
reports, retention floors (PCI DSS, DPDP, CERT-In) and breach-notification clocks."""
from __future__ import annotations

from datetime import timedelta

import pytest

from ala.compliance import breach as breach_mod
from ala.compliance import reports, retention
from ala.compliance.checks import CHECKS
from ala.compliance.frameworks import load_all, minimum_retention_days
from ala.mitre.attack import default_db
from ala.util.timeutil import parse_time, to_iso, utcnow

START, END = "2026-11-01T00:00:00Z", "2026-12-31T00:00:00Z"


def test_framework_catalogues_are_consistent():
    fws = load_all()
    assert {"iso27001_2022", "soc2_tsc", "pci_dss_4_0_1", "dpdp_2023", "cert_in_2022"} <= set(fws)
    attack = default_db()
    for fid, fw in fws.items():
        assert fw["name"] and fw["controls"], fid
        ids = [c["id"] for c in fw["controls"]]
        assert len(ids) == len(set(ids)), f"duplicate control ids in {fid}"
        for c in fw["controls"]:
            for name in c.get("checks", []):
                assert name in CHECKS, f"{fid} {c['id']}: unknown check {name}"
            for t in c.get("techniques", []):
                assert attack.resolve(t) == t, f"{fid} {c['id']}: {t} not active in ATT&CK v20.1"
        for duty in fw.get("breach", []):
            assert duty["due_hours"] > 0 and duty["authority"] and duty["action"]


def test_regulatory_retention_floors():
    assert minimum_retention_days(["cert_in_2022"]) == 180
    assert minimum_retention_days(["dpdp_2023"]) == 365
    assert minimum_retention_days(["pci_dss_4_0_1", "cert_in_2022"]) == 365
    assert minimum_retention_days([]) == 0


def test_breach_clocks_match_the_regulations():
    fws = load_all()
    hours = {fid: sorted(d["due_hours"] for d in fw.get("breach", [])) for fid, fw in fws.items()}
    assert 6 in hours["cert_in_2022"]           # CERT-In: report within 6 hours
    assert 72 in hours["dpdp_2023"]             # DPDP Rule 7: detailed report to the Board within 72 hours


def test_retention_policy_never_goes_below_requirements(ctx):
    ctx.store.update_tenant("default", settings={"retention_days": 30})
    p = retention.policy_for(ctx, "default")
    assert p["configured_days"] == 30 and p["retention_days"] == p["required_days"] == 365
    ctx.store.update_tenant("default", settings={"retention_days": 30, "frameworks": ["cert_in_2022"]})
    assert retention.policy_for(ctx, "default")["retention_days"] == 180
    ctx.store.update_tenant("default", settings={"retention_days": 400, "frameworks": ["cert_in_2022"]})
    assert retention.policy_for(ctx, "default")["retention_days"] == 400


def _event(eid, days_ago, tenant="default"):
    ts = to_iso(utcnow() - timedelta(days=days_ago))
    return {"id": eid, "tenant_id": tenant, "ts": ts, "source_id": "s", "source_type": "linux", "category": "auth",
            "action": "x", "host": "h", "user_name": "u", "src_ip": None, "dst_ip": None, "doc": "{}",
            "raw": None, "pinned": False}


def test_purge_keeps_evidence_and_is_audited(ctx):
    ctx.store.update_tenant("default", settings={"frameworks": ["cert_in_2022"]})
    ctx.store.insert_events([_event("old", 200), _event("old-evidence", 200), _event("recent", 10),
                             _event("other-tenant-old", 200, tenant="acme")])
    ctx.store.pin_events("default", ["old-evidence"])
    assert retention.purge(ctx, "default", actor="scheduler") == 1
    left = {r["id"] for r in ctx.store.get_events("default", ["old", "old-evidence", "recent"])}
    assert left == {"old-evidence", "recent"}
    assert ctx.store.get_events("acme", ["other-tenant-old"])  # other tenants untouched
    last = ctx.store.audit_rows("default")[-1]
    assert last["action"] == "retention.purge" and last["details"]["deleted"] == 1


def test_every_check_runs_without_crashing(sim_ctx):
    for name in CHECKS:
        r = CHECKS[name](sim_ctx, "default", START, END)
        assert r["status"] in ("pass", "warn", "fail", "info"), name
        assert r.get("summary"), name


def test_report_is_signed_and_tamper_evident(sim_ctx):
    rep = reports.build(sim_ctx, "default", "iso27001_2022", START, END, "auditor-1")
    assert rep["summary"] and rep["audit_chain"]["valid"] is True and rep["attack_release"] == "20.1"
    assert all(c["status"] in ("met", "partial", "gap", "manual-review") for c in rep["controls"])
    assert reports.verify(sim_ctx, "default", rep["id"])
    assert not reports.verify(sim_ctx, "acme", rep["id"])  # not visible from another tenant
    row = sim_ctx.store.get_report("default", rep["id"])
    row["content"]["summary"]["gap"] = 0
    row["content"]["controls"][0]["status"] = "met"
    from sqlalchemy import update

    from ala.store.db import reports as reports_table
    from ala.util.jsonutil import dumps
    with sim_ctx.store.engine.begin() as c:
        c.execute(update(reports_table).where(reports_table.c.id == rep["id"]).values(content=dumps(row["content"])))
    assert not reports.verify(sim_ctx, "default", rep["id"]), "edited report must fail verification"


def test_report_exports_are_safe(sim_ctx):
    rep = reports.build(sim_ctx, "default", "pci_dss_4_0_1", START, END, "auditor-1")
    rep["controls"][0]["title"] = "<script>alert(1)</script>"
    rep["controls"][0]["checks"] = [{"check": "=HYPERLINK(\"http://evil\")", "status": "pass", "summary": "@x"}]
    html = reports.to_html(rep, rep["sha256"], rep["signature"])
    assert "<script>alert" not in html and rep["sha256"] in html
    csv_text = reports.to_csv(rep)
    assert "'=HYPERLINK" in csv_text and ",'@x" in csv_text


def test_attestation_is_bound_to_report_hash(sim_ctx):
    rep = reports.build(sim_ctx, "default", "soc2_tsc", START, END, "auditor-1")
    entry = reports.attest(sim_ctx, "default", rep["id"], "grc-lead", "Reviewed: controls operating.")
    assert entry["sha256"] == rep["sha256"]
    with pytest.raises(KeyError):
        reports.attest(sim_ctx, "acme", rep["id"], "x", "cross-tenant attempt")


def test_breach_deadlines_reminders_and_completion(sim_ctx):
    inc = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"][0]
    aware = utcnow() - timedelta(hours=5)
    b = breach_mod.declare(sim_ctx, "default", inc.id, "ana", frameworks=["cert_in_2022", "dpdp_2023"],
                           aware_at=to_iso(aware), notes="customer table exposed", records_affected=1200)
    tasks = b["doc"]["tasks"]
    certin = next(t for t in tasks if t["framework"] == "cert_in_2022")
    assert parse_time(certin["due_at"]) - parse_time(b["doc"]["aware_at"]) == timedelta(hours=6)
    assert sim_ctx.store.get_incident("default", inc.id).breach["id"] == b["id"]
    due = breach_mod.due_reminders(sim_ctx, "default", within_hours=2)
    assert any(t["id"] == certin["id"] for _, t in due)
    assert not any(t["id"] == certin["id"] for _, t in breach_mod.due_reminders(sim_ctx, "default", 2))  # once
    for t in tasks:
        b = breach_mod.complete_task(sim_ctx, "default", b["id"], t["id"], "dpo", reference="ack-123")
    assert b["status"] == "notified"
    with pytest.raises(KeyError):
        breach_mod.complete_task(sim_ctx, "default", b["id"], "bt-missing", "dpo")



def test_breach_reminders_are_sent_once_across_pods(sim_ctx, monkeypatch):
    """Reminders must actually go out on a schedule, and only one pod sends them."""
    from ala.pipeline.maintenance import Maintenance
    inc = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"][-1]
    b = breach_mod.declare(sim_ctx, "default", inc.id, "ana", frameworks=["cert_in_2022"],
                           aware_at=to_iso(utcnow() - timedelta(hours=5)))     # CERT-In 6 h report due in 1 h
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(sim_ctx.notifier, "breach_reminder", lambda tenant, br, t: sent.append((br["id"], t["id"])))
    pod_a = Maintenance(sim_ctx, reminder_seconds=0)
    pod_b = Maintenance(sim_ctx, reminder_seconds=0)
    try:
        assert pod_a.tick()["reminders"] >= 1
        assert [br for br, _ in sent].count(b["id"]) == 1
        assert "reminders" not in pod_b.tick() and pod_b.lease is None                  # lease held by pod A
        pod_a.tick()
        assert [br for br, _ in sent].count(b["id"]) == 1                                # each reminder once
        pod_a.close()                                                                    # pod A goes away
        assert "reminders" in pod_b.tick() and pod_b.lease.held()                       # pod B takes over
        assert "reminders" not in pod_a.tick()
    finally:
        pod_a.close()
        pod_b.close()
        for t in b["doc"]["tasks"]:
            breach_mod.complete_task(sim_ctx, "default", b["id"], t["id"], "dpo")


def test_serve_background_loop_runs_housekeeping(ctx):
    import threading
    import time

    from ala import cli
    ticks: list[int] = []

    class Probe:
        def tick(self):
            ticks.append(1)
            return {}

    stop = threading.Event()
    th = threading.Thread(target=cli._checkpointer, args=(ctx, stop), kwargs={"graph_seconds": 0.01, "maint": Probe()})
    th.start()
    deadline = time.monotonic() + 5
    while not ticks and time.monotonic() < deadline:
        time.sleep(0.02)
    stop.set()
    th.join(5)
    assert ticks, "serve's background loop never ran housekeeping"


def test_retention_purge_runs_daily_once_per_store(ctx):
    from ala.pipeline.maintenance import Maintenance
    ctx.store.update_tenant("default", settings={"frameworks": ["cert_in_2022"]})
    ctx.store.insert_events([_event("ancient", 400), _event("fresh", 5)])
    m = Maintenance(ctx)
    assert m.tick()["retention"] == 1                           # first run purges at once
    assert {r["id"] for r in ctx.store.get_events("default", ["ancient", "fresh"])} == {"fresh"}
    ctx.store.insert_events([_event("ancient-2", 400)])
    assert "retention" not in m.tick()                          # not again within the day...
    m.close()
    restarted = Maintenance(ctx)
    assert restarted.leader() and "retention" not in restarted.tick()   # ...not even after a restart
    restarted.close()
    assert ctx.store.get_events("default", ["ancient-2"])
    ctx.settings.compliance.retention_purge = False
    off = Maintenance(ctx, retention_seconds=0)
    assert off.leader() and "retention" not in off.tick()       # operators can switch the purge off
    off.close()
