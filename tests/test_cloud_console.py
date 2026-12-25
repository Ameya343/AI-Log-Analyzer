"""Cloud connections from the console: saving, testing, reading, switching off and rolling back for every vendor, several
vendors at once, and nothing secret anywhere it could be seen."""
from __future__ import annotations

import json
import random

import pytest
from cloud_mock import FakeCloud
from consolekit import small, world  # noqa: F401
from test_cloud import NOW, SETTINGS, fill

from ala.cloud.kinds import CLOUD_KINDS
from ala.ingest.connectors import Runner

KINDS = {k.kind: k for k in CLOUD_KINDS}
FEED = {"in.aws": "cloudtrail:eu-west-1", "in.azure": "signIns", "in.gcp": "gcp", "in.google_workspace": "workspace", "in.oci": "oci",
        "in.alibaba": "alibaba", "in.ibm": "ibm", "in.okta": "okta", "in.github": "github"}


def body(kind: str, **change):
    """The form as the console sends it: credentials apart from the settings."""
    secret = {f.name for f in KINDS[kind].fields if f.type == "secret"}
    s = SETTINGS[kind.split(".", 1)[1]]
    return {"kind": kind, "name": f"{KINDS[kind].label} test"[:60], "config": {k: v for k, v in s.items() if k not in secret},
            "secrets": {k: v for k, v in s.items() if k in secret}, **change}


def ok(r, code=200):
    assert r.status_code == code, r.text[:600]
    return r.json()


def polls(ctx, cloud: FakeCloud, run: Runner, n: int = 6) -> int:
    run.refresh_integrations(force=True)
    got = 0
    for _ in range(n):
        for _, conn in run.dynamic.values():
            conn.clock = lambda: cloud.now
        got += run.run_once()
        cloud.now += 61
    return got


def test_every_vendor_is_offered_with_its_steps_and_rights(small):  # noqa: F811
    offered = {k["kind"]: k for k in ok(small["adm"].get("/api/v1/integrations/catalog"))["kinds"]}
    assert set(KINDS) <= set(offered) and set(FEED) == set(KINDS)
    for kind in KINDS:
        assert offered[kind]["group"] == "cloud" and len(offered[kind]["guide"]) >= 1 and offered[kind]["fields"]


@pytest.mark.parametrize("kind", FEED)
def test_a_vendor_from_the_form_to_the_events_and_back(small, kind):  # noqa: F811
    ctx, adm = small["ctx"], small["adm"]
    cloud = FakeCloud(page=50)
    cloud.feeds[FEED[kind]] = fill(random.Random(5), 9, NOW - 2000, NOW - 1500, 0)
    ctx.transport = cloud.transport()
    form = body(kind)
    made = ok(adm.post("/api/v1/integrations", json=form), 201)
    url = f"/api/v1/integrations/{made['id']}"
    res = ok(adm.post(url + "/test"))
    assert res["ok"], res
    assert res["details"]["feeds"] and all(f["ok"] for f in res["details"]["feeds"])

    run = Runner(ctx, [], integrations=True)
    polls(ctx, cloud, run)
    ctx.engine.flush()
    items = ok(adm.get("/api/v1/events", params={"start": "2026-12-24T10:00:00Z", "end": "2026-12-24T13:00:00Z", "limit": 100}))
    assert len(items) == 9, "every record once"

    # nothing secret in any answer, in the change record, in the audit trail or in the database in the clear
    seen = "".join(adm.get(u).text for u in ("/api/v1/integrations", "/api/v1/changes", "/api/v1/audit", "/api/v1/health/sources", "/api/v1/health"))
    row = ctx.store.get_integration("default", made["id"])
    for name, value in form["secrets"].items():
        for piece in {value, json.dumps(value)[1:-1], value.strip().splitlines()[-1] if len(value) > 60 else value}:
            assert piece not in seen and piece not in str(row["secrets"]) and piece not in json.dumps(row["config"]), name

    ok(adm.post(url + "/enabled", json={"enabled": False}))
    cloud.feeds[FEED[kind]] += fill(random.Random(6), 5, cloud.now - 100, cloud.now, 0)
    assert polls(ctx, cloud, run, 2) == 0 and not run.dynamic, "switched off means no more calls"
    before = len(cloud.requests)
    polls(ctx, cloud, run, 2)
    assert len(cloud.requests) == before


@pytest.mark.parametrize("kind", FEED)
def test_a_wrong_credential_is_explained_and_kept_apart(small, kind):  # noqa: F811
    """The vendor refuses: the reason is shown, not the vendor's answer, and nothing is read."""
    import httpx
    ctx, adm = small["ctx"], small["adm"]
    ctx.transport = httpx.MockTransport(lambda r: httpx.Response(403, json={
        "error": "access_denied", "error_description": "VENDOR INTERNAL DETAIL", "message": "VENDOR INTERNAL DETAIL"}))
    made = ok(adm.post("/api/v1/integrations", json=body(kind)), 201)
    res = ok(adm.post(f"/api/v1/integrations/{made['id']}/test"))
    assert not res["ok"] and res["message"] and "VENDOR INTERNAL" not in json.dumps(res)
    run = Runner(ctx, [], integrations=True)
    run.refresh_integrations(force=True)
    assert run.run_once() == 0
    assert "VENDOR INTERNAL" not in adm.get("/api/v1/health").text + json.dumps(ctx.store.list_quarantine("default"), default=str)


@pytest.mark.parametrize("kind,config,words", [
    ("in.aws", {"regions": "mars"}, "region"), ("in.azure", {"tenant_id": "common"}, "tenant"), ("in.gcp", {"resources": ""}, "resource"),
    ("in.oci", {"fingerprint": "zz"}, "fingerprint"), ("in.okta", {"url": "https://evil.example"}, ""),
    ("in.github", {"organization": "a/b"}, ""), ("in.ibm", {"instance_id": "x"}, "instance"), ("in.alibaba", {"regions": "x"}, "region"),
    ("in.google_workspace", {"admin_email": "x"}, "")])
def test_wrong_settings_are_reported_in_the_form(small, kind, config, words):  # noqa: F811
    form = body(kind)
    form["config"] = {**form["config"], **config}
    r = small["adm"].post("/api/v1/integrations", json=form)
    assert r.status_code in (400, 422) and words in r.text.lower(), r.text
    assert not any(v in r.text for v in form["secrets"].values() if len(v) > 5)
    assert small["adm"].get("/api/v1/integrations").json() == []


def test_changing_and_rolling_back_a_connection(small):  # noqa: F811
    ctx, adm = small["ctx"], small["adm"]
    made = ok(adm.post("/api/v1/integrations", json=body("in.aws")), 201)
    form = body("in.aws", secrets={})                                              # the key is not typed again
    form["config"] = {**form["config"], "guardduty": True}
    ok(adm.put(f"/api/v1/integrations/{made['id']}", json=form))
    row = ctx.store.get_integration("default", made["id"])
    assert row["config"]["guardduty"] is True and ctx.integrations.secrets(row)["access_key_id"] == SETTINGS["aws"]["access_key_id"]
    change = ok(adm.get("/api/v1/changes"))
    change = change["items"] if isinstance(change, dict) else change
    ok(adm.post(f"/api/v1/changes/{change[0]['id']}/rollback", json={"reason": "not wanted", "acknowledged": True}))
    row = ctx.store.get_integration("default", made["id"])
    assert not row["config"].get("guardduty") and ctx.integrations.secrets(row)["access_key_id"] == SETTINGS["aws"]["access_key_id"]


def test_several_vendors_at_once_and_one_of_them_down(small):  # noqa: F811
    """Two accounts of one vendor and five other vendors; the failure of one never stops the rest."""
    import httpx
    ctx, adm = small["ctx"], small["adm"]
    cloud = FakeCloud(page=50)
    kinds = ["in.aws", "in.azure", "in.gcp", "in.oci", "in.alibaba", "in.okta"]
    for i, k in enumerate(kinds):
        cloud.feeds[FEED[k]] = fill(random.Random(i), 6, NOW - 2000, NOW - 1500, 0)

    def handle(r: httpx.Request) -> httpx.Response:
        if "okta" in r.url.host:
            raise httpx.ConnectError("down")
        return cloud.handle(r)
    ctx.transport = httpx.MockTransport(handle)
    for k in kinds:
        ok(adm.post("/api/v1/integrations", json=body(k)), 201)
    ok(adm.post("/api/v1/integrations", json=body("in.aws", name="second account")), 201)
    run = Runner(ctx, [], integrations=True)
    polls(ctx, cloud, run)
    ctx.engine.flush()
    items = ok(adm.get("/api/v1/events", params={"start": "2026-12-24T10:00:00Z", "end": "2026-12-24T13:00:00Z", "limit": 200}))
    by = {}
    for e in items:
        p = e.get("cloud", {}).get("provider") if isinstance(e.get("cloud"), dict) else e.get("cloud.provider") or e.get("product")
        by[p] = by.get(p, 0) + 1
    assert sum(by.values()) == 30, by               # 5 working vendors with 6 each; the same trail through two connections counts once


def test_who_may_connect_a_cloud(world):  # noqa: F811
    for who in ("ana", "aud", "ro"):
        assert world[who].post("/api/v1/integrations", json=body("in.aws")).status_code == 403
    made = ok(world["adm"].post("/api/v1/integrations", json=body("in.aws", enabled=False)), 201)
    acme = world["acme"]
    assert made["id"] not in acme.get("/api/v1/integrations").text
    assert acme.post(f"/api/v1/integrations/{made['id']}/test").status_code in (400, 404)
    ok(world["adm"].request("DELETE", f"/api/v1/integrations/{made['id']}"))
