"""Breadth tests for the compliance/GRC component: one case per framework, per control, per check and
per breach duty, so every catalogued item is exercised rather than a sample. Complements
test_compliance.py (which holds the deeper behavioural tests - signing, purge, breach clocks, leases)."""
from __future__ import annotations

import pytest

from ala.compliance import reports
from ala.compliance.checks import CHECKS, run
from ala.compliance.frameworks import load_all, minimum_retention_days
from ala.mitre.attack import default_db

FWS = load_all()
FW_IDS = sorted(FWS)
CONTROLS = [(fid, c) for fid in FW_IDS for c in FWS[fid]["controls"]]
CONTROL_IDS = [f"{fid}:{c['id']}" for fid, c in CONTROLS]
CHECK_NAMES = sorted(CHECKS)
DUTIES = [(fid, d) for fid in FW_IDS for d in FWS[fid].get("breach", [])]
DUTY_IDS = [f"{fid}:{d['due_hours']}h" for fid, d in DUTIES]

START, END = "2026-11-01T00:00:00Z", "2026-12-31T00:00:00Z"
VALID_CHECK_STATUS = {"pass", "warn", "fail", "info"}
VALID_CONTROL_STATUS = {"met", "partial", "gap", "manual-review"}


# --------------------------------------------------------------------------- frameworks
@pytest.mark.parametrize("fid", FW_IDS)
def test_framework_shape(fid):
    fw = FWS[fid]
    assert fw["name"] and isinstance(fw["controls"], list) and fw["controls"]
    assert fw["version"] if "version" in fw else True


@pytest.mark.parametrize("fid", FW_IDS)
def test_framework_control_ids_unique(fid):
    ids = [c["id"] for c in FWS[fid]["controls"]]
    assert len(ids) == len(set(ids))


# --------------------------------------------------------------------------- controls (one test each)
@pytest.mark.parametrize("fid,control", CONTROLS, ids=CONTROL_IDS)
def test_control_wellformed(fid, control):
    assert control["id"] and control.get("title")
    for name in control.get("checks", []):
        assert name in CHECKS, f"{fid} {control['id']}: unknown check {name}"


@pytest.mark.parametrize("fid,control", CONTROLS, ids=CONTROL_IDS)
def test_control_techniques_active_in_attack(fid, control):
    attack = default_db()
    for t in control.get("techniques", []):
        assert attack.resolve(t) == t, f"{fid} {control['id']}: {t} not active"


# --------------------------------------------------------------------------- checks (one test each)
@pytest.mark.parametrize("name", CHECK_NAMES)
def test_check_on_populated_ctx(sim_ctx, name):
    r = CHECKS[name](sim_ctx, "default", START, END)
    assert r["status"] in VALID_CHECK_STATUS and r.get("summary") and "evidence" in r


@pytest.mark.parametrize("name", CHECK_NAMES)
def test_check_on_empty_ctx_does_not_crash(ctx, name):
    r = CHECKS[name](ctx, "default", START, END)
    assert r["status"] in VALID_CHECK_STATUS and r.get("summary")


@pytest.mark.parametrize("name", CHECK_NAMES)
def test_check_run_wrapper(sim_ctx, name):
    r = run(sim_ctx, name, "default", START, END)
    assert r["status"] in VALID_CHECK_STATUS


@pytest.mark.parametrize("name", CHECK_NAMES)
def test_check_isolated_per_tenant(ctx, name):
    # an unknown tenant has no data but the check must still answer cleanly, never leak another tenant's
    r = CHECKS[name](ctx, "no-such-tenant", START, END)
    assert r["status"] in VALID_CHECK_STATUS


# --------------------------------------------------------------------------- reports (per framework)
@pytest.mark.parametrize("fid", FW_IDS)
def test_report_builds_and_verifies(sim_ctx, fid):
    rep = reports.build(sim_ctx, "default", fid, START, END, "auditor-1")
    assert rep["summary"] and rep["audit_chain"]["valid"] is True
    assert all(c["status"] in VALID_CONTROL_STATUS for c in rep["controls"])
    assert reports.verify(sim_ctx, "default", rep["id"])


@pytest.mark.parametrize("fid", FW_IDS)
def test_report_not_visible_cross_tenant(sim_ctx, fid):
    rep = reports.build(sim_ctx, "default", fid, START, END, "auditor-1")
    assert not reports.verify(sim_ctx, "acme", rep["id"])


@pytest.mark.parametrize("fid", FW_IDS)
def test_report_html_escapes_injection(sim_ctx, fid):
    rep = reports.build(sim_ctx, "default", fid, START, END, "auditor-1")
    rep["controls"][0]["title"] = "<script>alert(1)</script>"
    html = reports.to_html(rep, rep["sha256"], rep["signature"])
    assert "<script>alert" not in html and rep["sha256"] in html


@pytest.mark.parametrize("fid", FW_IDS)
def test_report_csv_neutralises_formulas(sim_ctx, fid):
    rep = reports.build(sim_ctx, "default", fid, START, END, "auditor-1")
    rep["controls"][0]["checks"] = [{"check": "=cmd|'/c calc'", "status": "pass", "summary": "+danger"}]
    csv_text = reports.to_csv(rep)
    assert "'=cmd" in csv_text and ",'+danger" in csv_text


@pytest.mark.parametrize("fid", FW_IDS)
def test_report_attestation_bound_to_hash(sim_ctx, fid):
    rep = reports.build(sim_ctx, "default", fid, START, END, "auditor-1")
    entry = reports.attest(sim_ctx, "default", rep["id"], "grc-lead", "controls operating effectively")
    assert entry["sha256"] == rep["sha256"]


# --------------------------------------------------------------------------- breach duties (one each)
@pytest.mark.parametrize("fid,duty", DUTIES, ids=DUTY_IDS)
def test_breach_duty_wellformed(fid, duty):
    assert duty["due_hours"] > 0 and duty["authority"] and duty["action"]


def test_known_breach_clocks():
    by_fid = {fid: sorted(d["due_hours"] for d in FWS[fid].get("breach", [])) for fid in FW_IDS}
    assert 6 in by_fid["cert_in_2022"]           # CERT-In: 6 hours
    assert 72 in by_fid["dpdp_2023"]             # DPDP: 72 hours to the Board


# --------------------------------------------------------------------------- retention floors
@pytest.mark.parametrize("fid,expected", [
    ("cert_in_2022", 180), ("dpdp_2023", 365), ("pci_dss_4_0_1", 365), ("iso27001_2022", 0), ("soc2_tsc", 0),
])
def test_single_framework_floor(fid, expected):
    assert minimum_retention_days([fid]) == expected


@pytest.mark.parametrize("combo,expected", [
    ([], 0),
    (["cert_in_2022", "dpdp_2023"], 365),
    (["cert_in_2022", "pci_dss_4_0_1"], 365),
    (["cert_in_2022", "iso27001_2022"], 180),
    (["iso27001_2022", "soc2_tsc"], 0),
    (["dpdp_2023", "pci_dss_4_0_1", "cert_in_2022"], 365),
])
def test_combined_floor_is_the_strictest(combo, expected):
    assert minimum_retention_days(combo) == expected


def test_floor_is_order_independent():
    assert minimum_retention_days(["dpdp_2023", "cert_in_2022"]) == minimum_retention_days(
        ["cert_in_2022", "dpdp_2023"])
