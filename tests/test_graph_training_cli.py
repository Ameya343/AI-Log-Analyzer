"""Cross-device graph (suspicious vs normal, attack paths to crown jewels), model training/evaluation with
release gates, and the `ala` command line."""
from __future__ import annotations

import json

import pytest

from ala.graph.analytics import attack_paths, graph_view, risk_propagation


def _crit(ctx):
    return {a["name"] for a in ctx.enricher.assets.entries if a["criticality"] >= 0.75 and a.get("name")}


# --------------------------------------------------------------------- graph
def test_graph_separates_suspicious_from_normal(sim_ctx):
    g = graph_view(sim_ctx.store, "default", since="2026-11-01T00:00:00Z", critical_hosts=_crit(sim_ctx))
    status = {n["key"]: n["status"] for n in g["nodes"]}
    for k in ("ip:198.51.100.23", "ip:203.0.113.91", "user:alice", "host:ws-12"):
        assert status.get(k) in ("alerted", "at-risk"), k
    assert status.get("domain:google.com", "baseline") in ("baseline", "new")
    assert g["stats"]["alerted"] < len(g["nodes"]) * 0.25, "most of a normal network must stay unflagged"
    assert g["attack_paths"], "overview should show paths from alerted entities to crown jewels"
    assert len({tuple(p) for p in g["attack_paths"]}) == len(g["attack_paths"])


def test_incident_graph_shows_route_to_the_database(sim_ctx):
    incs = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=200) if i.status != "merged"]
    chain = next(i for i in incs if "host:ws-12" in {f"host:{h}" for h in i.entities.get("host", [])})
    centers = [f"{t}:{str(v).lower()}" for t, vals in chain.core_entities.items() for v in vals]
    g = graph_view(sim_ctx.store, "default", center=centers, depth=2, critical_hosts=_crit(sim_ctx))
    assert any(p[0] == "host:ws-12" and p[-1] == "host:srv-db" for p in g["attack_paths"])


def test_graph_is_tenant_scoped(sim_ctx):
    g = graph_view(sim_ctx.store, "acme", since="2026-01-01T00:00:00Z")
    assert g["nodes"] == [] and g["edges"] == []


def test_risk_propagation_and_paths_unit():
    nodes = {k: {"key": k, "risk": r} for k, r in [("ip:x", 95), ("host:a", 0), ("host:b", 0), ("host:db", 0),
                                                    ("host:far", 0)]}
    edges = [{"src": "ip:x", "dst": "host:a", "relation": "connects", "attrs": {"ports": [3389]}},
             {"src": "host:a", "dst": "host:b", "relation": "connects", "attrs": {"ports": [445]}},
             {"src": "host:b", "dst": "host:db", "relation": "connects", "attrs": {"ports": [5985]}},
             {"src": "host:a", "dst": "host:far", "relation": "connects", "attrs": {"ports": [443]}}]
    prop = risk_propagation(nodes, edges)
    assert prop["host:a"] > prop["host:b"] > 0 and prop["host:a"] < 95
    paths = attack_paths(edges, "ip:x", {"host:db"})
    assert paths == [["ip:x", "host:a", "host:b", "host:db"]]
    assert attack_paths(edges, "ip:x", {"host:far"}) == []  # HTTPS is not a lateral-movement route


# ------------------------------------------------------------------ training
@pytest.mark.slow
def test_training_meets_gates_and_explanations_agree(ctx):
    from ala.feedback.training import bootstrap
    regs = bootstrap(ctx, seeds=(11,), test_seed=21, approve=False)
    by_id = {r["id"]: r for r in regs}
    net = by_id["global:network:classifier:v1"]["metrics"]
    assert net["recall"] >= 0.9 and net["fpr"] <= 0.01 and net["explanation_agreement"] >= 0.9
    assert net["explanations_stable"] is True
    for r in regs:
        m = r["metrics"]
        assert r["manifest"]["dataset"]["test_sha256"], "held-out data must be recorded"
        if r["kind"] == "anomaly" and m.get("positives"):
            assert m["recall_above_q95"] >= 0.5
    # gates block a model that misses them unless an admin records why
    weak = next((r for r in regs if ctx.registry.gate_check(r)), None)
    if weak is not None:
        with pytest.raises(ValueError):
            ctx.registry.approve(weak["id"], "admin")
        assert ctx.registry.approve(weak["id"], "admin", override_reason="pilot only")["status"] == "active"
    ctx.registry.approve(net["id"] if "id" in net else "global:network:classifier:v1", "admin")
    assert any(r["status"] == "active" for r in ctx.store.list_models("network"))


def test_rollback_restores_previous_model(ctx):
    import numpy as np

    from ala.detect.ml import AnomalyModel
    X = np.random.default_rng(3).normal(size=(100, 2))
    r1 = ctx.registry.register(AnomalyModel.train("network", ["a", "b"], X))
    ctx.registry.approve(r1["id"], "admin")
    r2 = ctx.registry.register(AnomalyModel.train("network", ["a", "b"], X * 2))
    ctx.registry.approve(r2["id"], "admin")
    ctx.registry.rollback("network", "anomaly", None, "admin")
    active = [r["id"] for r in ctx.store.list_models("network") if r["status"] == "active"]
    assert active == [r1["id"]]


# ----------------------------------------------------------------------- CLI
def _cli(*args):
    from ala.cli import main
    return main(list(args))


def test_cli_version_rules_and_keygen(capsys):
    with pytest.raises(SystemExit):
        _cli("--version")
    assert "ATT&CK 20.1" in capsys.readouterr().out
    assert _cli("rules", "validate") == 0
    assert "0 errors" in capsys.readouterr().out
    assert _cli("keygen") == 0
    key = capsys.readouterr().out.strip()
    assert len(key) >= 43


def test_cli_rule_conversion(tmp_path, capsys):
    out = tmp_path / "spl.txt"
    assert _cli("rules", "convert", "--target", "splunk", "--out", str(out)) == 0
    text = out.read_text(encoding="utf-8")
    assert "index=" in text and text.count("# ") > 40


def test_cli_onboarding_and_compliance(tmp_path, capsys, monkeypatch):
    from conftest import TEST_KEY
    monkeypatch.setenv("ALA_MASTER_KEY", TEST_KEY)
    monkeypatch.setenv("NEW_ADMIN_PW", "Correct-Horse-Battery-9")
    d = str(tmp_path / "data")
    assert _cli("--data-dir", d, "tenant", "create", "acme", "--name", "Acme") == 0
    assert _cli("--data-dir", d, "user", "create", "--tenant", "acme", "--username", "boss", "--roles", "admin",
                "--password-env", "NEW_ADMIN_PW") == 0
    assert "MFA enrolment will be required" in capsys.readouterr().out
    monkeypatch.setenv("WEAK_PW", "password")
    with pytest.raises(SystemExit):
        _cli("--data-dir", d, "user", "create", "--username", "x", "--roles", "analyst", "--password-env", "WEAK_PW")
    assert _cli("--data-dir", d, "token", "create", "--name", "collector", "--tenant", "acme") == 0
    assert capsys.readouterr().out.strip().startswith("ala_")
    report = tmp_path / "iso.html"
    assert _cli("--data-dir", d, "compliance", "report", "--tenant", "acme", "--framework", "iso27001_2022",
                "--out", str(report)) == 0
    assert "<html" in report.read_text(encoding="utf-8").lower()
    capsys.readouterr()
    assert _cli("--data-dir", d, "audit", "verify", "--tenant", "acme") == 0
    res = json.loads(capsys.readouterr().out)
    assert res["valid"] is True and res["entries"] >= 3


def test_cli_replay(tmp_path, capsys, monkeypatch, data_dir):
    from conftest import TEST_KEY
    monkeypatch.setenv("ALA_MASTER_KEY", TEST_KEY)
    rc = _cli("--data-dir", str(tmp_path / "d"), "replay", str(data_dir / "samples" / "linux" / "auth.log"),
              "--source-type", "linux")
    assert rc == 0
    out = capsys.readouterr().out
    assert "replayed" in out and "0 quarantined" in out


def test_models_load_on_nodes_without_the_artifact_file(ctx):
    """Scale-out: a detect worker on another node has no local file; it loads the verified shared copy."""
    from pathlib import Path

    import numpy as np

    from ala.detect.ml import AnomalyModel
    from ala.feedback.registry import ModelIntegrityError
    row = ctx.registry.register(AnomalyModel.train("network", ["a", "b"], np.random.default_rng(1).normal(size=(80, 2))))
    Path(row["artifact_path"]).unlink()
    ctx.registry._cache.clear()
    assert ctx.registry.load_row(row).family == "network"
    from ala.store.db import model_blobs
    from sqlalchemy import update
    with ctx.store.engine.begin() as c:                  # tampering with the shared copy is caught too
        c.execute(update(model_blobs).where(model_blobs.c.id == row["id"]).values(data=b"\x80\x04N."))
    ctx.registry._cache.clear()
    with pytest.raises(ModelIntegrityError):
        ctx.registry.load_row(row)
