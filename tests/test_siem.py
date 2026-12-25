"""ALA's dashboards and alerts inside Splunk, Elastic, OpenSearch and Wazuh: forms, preview, writing, failures half-way,
rollback, removal, and that nothing of anybody else is ever touched. The SIEMs are stand-ins (siem_mock.py)."""
from __future__ import annotations

import copy
import io
import json
import re
import tarfile
import xml.etree.ElementTree as ET
import zipfile

import httpx
import pytest
import yaml
from conftest import build_ctx
from consolekit import add_users, session
from siem_mock import CONNECTIONS, World

from ala.api.app import create_app
from ala.siem import ADAPTERS, Choice, SiemError
from ala.siem.base import Door, seg
from ala.siem.content import ALERT_RULES, DASHBOARD_IDS, DASHBOARDS, LISTS, mark, read_mark, slug
from ala.siem.template import index_template

KINDS = list(CONNECTIONS)
ALL = {"dashboards": list(DASHBOARD_IDS), "alerts": True, "rules": True, "products": ["windows", "linux", "aws", "azure", "gcp"],
       "limit": 12}
PLAIN = {"dashboards": ["overview"], "alerts": True}
ACK = {"acknowledged": True}


def ok(r, code=None):
    assert r.status_code in ((code,) if code else (200, 201)), f"{r.status_code} {r.text[:600]}"
    return r.json()


class Kit:
    """One organisation with an administrator, connected to stand-in SIEMs."""

    def __init__(self, tmp_path):
        self.ctx = build_ctx(tmp_path)
        self.world = World()
        self.ctx.transport = self.world.transport
        add_users(self.ctx, ("adm", ["admin"], "default"), ("l1", ["soc_l1"], "default"), ("l3", ["soc_l3"], "default"),
                  ("man", ["soc_manager"], "default"))
        self.app = create_app(self.ctx)
        self.adm = session(self.app, "adm")
        self.ids: dict[str, str] = {}

    def connect(self, kind, **config):
        cfg, sec = CONNECTIONS[kind]
        r = ok(self.adm.post("/api/v1/integrations", json={"kind": kind, "name": f"My {kind}", "config": {**cfg, **config},
                                                           "secrets": sec, "enabled": True}))
        self.ids[kind] = r["id"]
        return r["id"]

    def plan(self, rid, choice=PLAIN, c=None, **kw):
        return ok((c or self.adm).post(f"/api/v1/siem/{rid}/plan", json={"choice": choice, **kw}))

    def deploy(self, rid, choice=PLAIN, c=None, plan=None, code=200, prune=False, **kw):
        plan = plan or self.plan(rid, choice, c, prune=prune)
        return ok((c or self.adm).post(f"/api/v1/siem/{rid}/deploy", json={
            "choice": choice, "plan_sha": plan["plan_sha"], "prune": prune, **ACK, **kw}), code or 200)

    def undo(self, cid, code=200):
        return ok(self.adm.post(f"/api/v1/changes/{cid}/rollback", json={"reason": "not wanted", **ACK}), code)

    def content(self, kind):
        """Everything stored in the stand-ins of one SIEM."""
        w = self.world
        parts = {"siem.splunk": [w.splunk.searches, w.splunk.views], "siem.elastic": [w.kibana.objects, w.kibana.rules],
                 "siem.opensearch": [w.osd.objects, {m["name"]: m for m in w.opensearch.monitors.values()}],
                 "siem.wazuh": [w.wazuh.objects, {m["name"]: m for m in w.wazuh_indexer.monitors.values()}, w.manager.files]}
        return copy.deepcopy(parts[kind])

    def servers(self, kind):
        w = self.world
        return {"siem.splunk": [w.splunk], "siem.elastic": [w.kibana, w.elastic], "siem.opensearch": [w.osd, w.opensearch],
                "siem.wazuh": [w.wazuh, w.wazuh_indexer, w.manager]}[kind]


@pytest.fixture
def kit(tmp_path):
    k = Kit(tmp_path)
    yield k
    k.ctx.close()


def strip(content):
    """Without what a product adds by itself on every write."""
    text = json.dumps([[repr(k), v] for box in content for k, v in sorted(box.items(), key=lambda x: repr(x[0]))],
                      default=str, sort_keys=True)
    return text


# ============================================================================================== the connection form
def test_the_catalogue_describes_every_siem(kit):
    kinds = {k["kind"]: k for k in ok(kit.adm.get("/api/v1/integrations/catalog"))["kinds"]}
    assert set(ADAPTERS) == {k for k in kinds if k.startswith("siem.")} == set(KINDS)
    for k in KINDS:
        assert kinds[k]["guide"] and kinds[k]["policy"] and kinds[k]["group"] == "siem"


@pytest.mark.parametrize("kind", KINDS)
def test_connection_test_and_credentials(kit, kind):
    rid = kit.connect(kind)
    r = ok(kit.adm.post(f"/api/v1/integrations/{rid}/test"))
    assert r["ok"] and "connected" in r["message"], r
    assert not [c for s in kit.servers(kind) for c in s.writes()]                       # a test never writes
    text = kit.adm.get("/api/v1/integrations").text + kit.adm.get("/api/v1/siem").text
    assert not any(v in text for v in CONNECTIONS[kind][1].values())
    cfg, sec = CONNECTIONS[kind]
    ok(kit.adm.put(f"/api/v1/integrations/{rid}", json={"kind": kind, "name": "n", "config": cfg, "enabled": True,
                                                        "secrets": {k: "wrong" for k in sec}}))
    r = ok(kit.adm.post(f"/api/v1/integrations/{rid}/test"))
    assert not r["ok"] and "rejected the credentials" in r["message"]


@pytest.mark.parametrize("kind", KINDS)
def test_a_new_address_needs_the_credentials_again(kit, kind):
    rid = kit.connect(kind)
    cfg, _ = CONNECTIONS[kind]
    for field in ("url", "indexer_url", "manager_url"):
        if field in cfg:
            r = kit.adm.put(f"/api/v1/integrations/{rid}", json={"kind": kind, "name": "n", "enabled": True, "secrets": {},
                                                                 "config": {**cfg, field: "https://10.0.0.99:1234"}})
            assert r.status_code == 400 and "enter the credentials again" in r.text, field


BAD = [
    ("siem.splunk", {"app": "../etc"}, "app"), ("siem.splunk", {"alert_index": "ala | delete"}, "Index"),
    ("siem.splunk", {"log_index": "* OR index=_*"}, "Index"), ("siem.splunk", {"sources": "aws/cloudtrail = index=x | delete"}, "line 1"),
    ("siem.splunk", {"sources": "aws/cloudtrail = [search index=_audit]"}, "line 1"),
    ("siem.splunk", {"sources": "aws/cloudtrail = `macro`"}, "line 1"),
    ("siem.splunk", {"sources": 'aws = index="x'}, "line 1"), ("siem.splunk", {"sources": "aws = (index=x"}, "line 1"),
    ("siem.splunk", {"sources": "aws = $token$"}, "line 1"), ("siem.splunk", {"sources": "nonsense"}, "line 1"),
    ("siem.elastic", {"space": "a/b"}, "space"), ("siem.elastic", {"space": "..%2f"}, "space"),
    ("siem.elastic", {"alert_index": "*,secret"}, "Index"), ("siem.elastic", {"sources": "aws = logs-*, -x y"}, "line 1"),
    ("siem.elastic", {"sources": "# note\naws = logs-*\nazure ="}, "line 3"),
    ("siem.opensearch", {"dashboards_tenant": "a\r\nx: y"}, "Dashboards tenant"),
    ("siem.opensearch", {"sources": "aws = ../_all"}, "line 1"),
    ("siem.wazuh", {"first_rule_id": 5}, "First rule number"), ("siem.wazuh", {"first_rule_id": 119500}, "First rule number"),
    ("siem.wazuh", {"sources": "aws = logs-*"}, "line 1"), ("siem.wazuh", {"manager_username": ""}, "manager API"),
]


@pytest.mark.parametrize("kind,change,word", BAD, ids=[f"{k}-{i}" for i, (k, _, _) in enumerate(BAD)])
def test_the_form_refuses_what_could_end_up_in_a_query(kit, kind, change, word):
    cfg, sec = CONNECTIONS[kind]
    r = kit.adm.post("/api/v1/integrations", json={"kind": kind, "name": "n", "config": {**cfg, **change}, "secrets": sec})
    assert r.status_code == 400 and word in r.text, r.text


def test_elastic_needs_a_key_or_a_user(kit):
    cfg, _ = CONNECTIONS["siem.elastic"]
    for config, secrets in (({}, {}), ({"username": "x"}, {}), ({}, {"password": "p"})):
        r = kit.adm.post("/api/v1/integrations", json={"kind": "siem.elastic", "name": "n", "config": {**cfg, **config},
                                                       "secrets": secrets})
        assert r.status_code == 400 and "API key" in r.text


# ================================================================================================= preview and writing
@pytest.mark.parametrize("kind", KINDS)
def test_preview_deploy_and_roll_back(kit, kind):
    rid = kit.connect(kind)
    empty = kit.content(kind)
    p = kit.plan(rid, ALL)
    assert {o["status"] for o in p["objects"]} == {"new"} and p["counts"]["new"] == len(p["objects"])
    assert not [c for s in kit.servers(kind) for c in s.writes()], "a preview must not write"
    assert p["reason"]["effect"] and p["reason"]["pros"] and p["reason"]["cons"]
    assert all(k[0] != "_" for k in p)
    r = kit.deploy(rid, ALL, plan=p)
    assert r["written"] == len(p["objects"]) and r["removed"] == 0
    # nothing left to do, and doing nothing is not recorded as a change
    again = kit.plan(rid, ALL)
    assert {o["status"] for o in again["objects"]} == {"same"}
    kit.deploy(rid, ALL, plan=again, code=400)
    # the record: who, why, both snapshots, signature
    ch = ok(kit.adm.get(f"/api/v1/changes/{r['change_id']}"))
    assert ch["action"] == "siem.deploy" and ch["acknowledged"] and ch["signature_valid"] and ch["conflicts"] == []
    assert ch["reason"]["cons"] and len(ch["diff"]) == len(p["objects"]) and f"My {kind}" in ch["summary"]
    assert not any(v in json.dumps(ch) for v in CONNECTIONS[kind][1].values())
    # undone, the SIEM is as it was; done again, it is as it became
    full = kit.content(kind)
    rb = kit.undo(r["change_id"])
    assert kit.content(kind) == empty
    kit.undo(rb["id"])
    assert strip(kit.content(kind)) == strip(full)
    assert {o["status"] for o in kit.plan(rid, ALL)["objects"]} == {"same"}


@pytest.mark.parametrize("kind", KINDS)
def test_what_others_made_is_left_alone(kit, kind):
    """The same names, but without ALA's mark."""
    rid = kit.connect(kind)
    kit.deploy(rid, ALL)
    w = kit.world
    if kind == "siem.splunk":
        name = next(iter(w.splunk.searches))
        w.splunk.searches[name]["description"] = "made by lee"
        w.splunk.views["ala_default_overview"] = "<form><label>lee's own</label></form>"
        w.splunk.searches["Lee's search"] = {"search": "index=main", "description": "x"}
        hit = 2
    elif kind == "siem.elastic":
        rule = next(iter(w.kibana.rules.values()))
        rule["description"] = "made by lee"
        w.kibana.objects["dashboard", "ala-default-overview"]["attributes"]["description"] = "lee's"
        w.elastic.templates["ala-alerts"].pop("_meta")
        hit = 3
    else:
        box = w.opensearch if kind == "siem.opensearch" else w.wazuh_indexer
        m = next(iter(box.monitors.values()))
        m["triggers"][0]["query_level_trigger"]["name"] = "lee"
        osd = w.osd if kind == "siem.opensearch" else w.wazuh
        osd.objects["dashboard", "ala-default-overview"]["attributes"]["description"] = "lee's"
        hit = 2
        if kind == "siem.wazuh":
            w.manager.files["rules", "ala_rules.xml"] = '<group name="lee"><rule id="110000" level="3"></rule></group>'
            hit = 3
    before = kit.content(kind)
    p = kit.plan(rid, ALL)
    assert p["counts"]["foreign"] == hit and p["counts"]["same"] == len(p["objects"]) - hit
    # new content for everything: only ALA's own objects change
    kit.ctx.siem.ctx.store.update_integration("default", rid, config={**kit.ctx.store.get_integration("default", rid)["config"],
                                                                     "alert_index": "ala2"})
    p = kit.plan(rid, ALL)
    assert p["counts"]["foreign"] >= hit - 1 and p["counts"]["update"]
    kit.deploy(rid, ALL, plan=p)
    gone = ok(kit.adm.get(f"/api/v1/siem/{rid}/objects"))["objects"]
    r = ok(kit.adm.post(f"/api/v1/siem/{rid}/remove", json=ACK))
    assert r["removed"] == len(gone)
    after = kit.content(kind)
    left = {(i, k) for i, box in enumerate(after) for k in box}
    assert len(left) >= hit - (1 if kind == "siem.elastic" else 0)
    for i, k in left:
        if "overview" in str(k) and kind != "siem.splunk":
            continue                                   # charts below somebody's dashboard may have been replaced
        assert after[i][k] == before[i][k], k


@pytest.mark.parametrize("kind", KINDS)
def test_a_failure_half_way_puts_everything_back(kit, kind):
    """The write number n fails: whatever n is, the SIEM must be as before and the failure must be on record."""
    rid = kit.connect(kind)
    kit.deploy(rid, {**ALL, "limit": 3})
    before = kit.content(kind)
    choice = {**ALL, "limit": 9, "products": ["windows"]}
    kit.ctx.store.update_integration("default", rid, config={**kit.ctx.store.get_integration("default", rid)["config"],
                                                             "alert_index": "ala2"})
    p = kit.plan(rid, choice)
    seen = {"n": 0, "at": 0}

    def fail(req):
        if req.method == "GET" or req.url.path.endswith(("_export", "/authenticate", "/_search")):
            return None
        seen["n"] += 1
        return httpx.Response(500, json={"message": "disk is full"}) if seen["n"] == seen["at"] else None
    for s in kit.servers(kind):
        s.fail = fail
    tried = 0
    for at in (1, 2, 4, 7, 11, 16):
        seen.update(n=0, at=at)
        r = kit.adm.post(f"/api/v1/siem/{rid}/deploy", json={"choice": choice, "plan_sha": p["plan_sha"], **ACK})
        if r.status_code == 200:
            break
        tried += 1
        assert r.status_code == 400 and "disk is full" in r.text and "put back" in r.text, r.text
        assert strip(kit.content(kind)) == strip(before), at
        newest = kit.ctx.store.list_changes("default", limit=1)[0]
        assert newest["status"] == "failed" and newest["before"] == newest["after"]
        assert kit.adm.post(f"/api/v1/changes/{newest['id']}/rollback", json={"reason": "undo", **ACK}).status_code == 409
        assert kit.plan(rid, choice)["plan_sha"] == p["plan_sha"]
    assert tried >= 2


@pytest.mark.parametrize("kind", KINDS)
def test_the_plan_that_was_shown_is_the_one_that_runs(kit, kind):
    rid = kit.connect(kind)
    p = kit.plan(rid, PLAIN)
    r = kit.adm.post(f"/api/v1/siem/{rid}/deploy", json={"choice": ALL, "plan_sha": p["plan_sha"], **ACK})
    assert r.status_code == 409 and "preview" in r.text                       # other choices than shown
    kit.deploy(rid, PLAIN)
    r = kit.adm.post(f"/api/v1/siem/{rid}/deploy", json={"choice": PLAIN, "plan_sha": p["plan_sha"], **ACK})
    assert r.status_code == 409                                               # the SIEM is not as it was
    r = kit.adm.post(f"/api/v1/siem/{rid}/deploy", json={"choice": ALL, "plan_sha": kit.plan(rid, ALL)["plan_sha"]})
    assert r.status_code == 400 and "tick" in r.text                          # the box


def test_a_change_between_the_last_check_and_the_writing_is_not_overwritten(kit):
    rid = kit.connect("siem.splunk")
    kit.deploy(rid, PLAIN)
    name = "ALA default - Critical alerts"
    plan = kit.ctx.siem.plan("default", rid, Choice(**{**PLAIN, "dashboards": ("overview", "cloud")}))
    write = {**plan["_write"], f"search/{name}": {**kit.world.splunk.searches[name], "cron_schedule": "0 * * * *"}}
    before = {k: kit.ctx.siem.load("default", f"{rid}/{k}") for k in write}
    kit.world.splunk.searches[name]["cron_schedule"] = "*/1 * * * *"             # somebody else, at this moment
    content = strip(kit.content("siem.splunk"))
    with pytest.raises(SiemError, match="a moment ago; nothing was written"):
        kit.ctx.siem.apply("default", rid, write, restart=False, before=before)
    assert strip(kit.content("siem.splunk")) == content


@pytest.mark.parametrize("kind", KINDS)
def test_edits_made_in_the_siem_are_shown_and_kept_in_the_snapshot(kit, kind):
    rid = kit.connect(kind)
    kit.deploy(rid, ALL)
    w = kit.world
    if kind == "siem.splunk":
        w.splunk.searches["ALA default - Critical alerts"]["cron_schedule"] = "*/1 * * * *"
        look = lambda: w.splunk.searches["ALA default - Critical alerts"]["cron_schedule"]         # noqa: E731
        mine = "*/1 * * * *"
    elif kind == "siem.elastic":
        w.kibana.rules["ala-default-alert-critical"].update(interval="1m", enabled=False, actions=[{"id": "mail", "group": "default"}])
        look = lambda: w.kibana.rules["ala-default-alert-critical"]["interval"]                    # noqa: E731
        mine = "1m"
    else:
        box = (w.opensearch if kind == "siem.opensearch" else w.wazuh_indexer).monitors
        mid = next(i for i, m in box.items() if m["name"].endswith("Critical alerts"))
        box[mid]["schedule"]["period"]["interval"] = 1
        box[mid]["enabled"] = False
        box[mid]["triggers"][0]["query_level_trigger"]["actions"] = [{"name": "mail"}]
        look = lambda: next(m for m in box.values() if m["name"].endswith("Critical alerts"))["schedule"]["period"]["interval"]  # noqa: E731
        mine = 1
    p = kit.plan(rid, ALL)
    assert p["counts"]["edited"] == 1 and p["counts"]["same"] == len(p["objects"]) - 1
    r = kit.deploy(rid, ALL, plan=p)
    assert r["written"] == 1 and look() != mine
    if kind == "siem.elastic":                       # the analysts' own settings are not ALA's to change
        rule = w.kibana.rules["ala-default-alert-critical"]
        assert rule["enabled"] is False and rule["actions"] == [{"id": "mail", "group": "default"}]
    elif kind != "siem.splunk":
        m = next(m for m in box.values() if m["name"].endswith("Critical alerts"))
        assert m["enabled"] is False and m["triggers"][0]["query_level_trigger"]["actions"] == [{"name": "mail"}]
    kit.undo(r["change_id"])
    assert look() == mine


@pytest.mark.parametrize("kind", KINDS)
def test_no_rollback_over_later_edits_or_without_a_look(kit, kind):
    rid = kit.connect(kind)
    cid = kit.deploy(rid, PLAIN)["change_id"]
    for s in kit.servers(kind):
        s.fail = lambda req: httpx.Response(503, text="maintenance")
    before = kit.content(kind)
    r = kit.undo(cid, 409)
    assert "cannot be checked" in json.dumps(r)
    ch = ok(kit.adm.get(f"/api/v1/changes/{cid}"))                           # the record itself can still be read
    assert "cannot be checked" in json.dumps(ch["conflicts"]) and ch["signature_valid"]
    for s in kit.servers(kind):
        s.fail = lambda req: None
    if kind == "siem.splunk":
        kit.world.splunk.searches["ALA default - Critical alerts"]["search"] = "index=other"
    elif kind == "siem.elastic":
        kit.world.kibana.rules["ala-default-alert-critical"]["query"] = "x: 1"
    else:
        box = kit.world.opensearch if kind == "siem.opensearch" else kit.world.wazuh_indexer
        next(iter(box.monitors.values()))["enabled"] = False
    changed = kit.content(kind)
    r = kit.undo(cid, 409)
    assert "changed after" in json.dumps(r) and kit.content(kind) == changed != before


@pytest.mark.parametrize("kind", KINDS)
def test_prune_removes_what_is_no_longer_chosen(kit, kind):
    rid = kit.connect(kind)
    kit.deploy(rid, ALL)
    p = kit.plan(rid, PLAIN)
    assert p["counts"]["remove"] == 0 and any("will stay" in n for n in p["notes"])
    p = kit.plan(rid, PLAIN, prune=True)
    assert p["counts"]["remove"] >= 5
    r = kit.deploy(rid, PLAIN, plan=p, prune=True)
    assert r["removed"] == p["counts"]["remove"]
    after = kit.plan(rid, PLAIN, prune=True)
    assert after["counts"]["remove"] == 0 and {o["status"] for o in after["objects"]} == {"same"}
    kit.undo(r["change_id"])
    assert {o["status"] for o in kit.plan(rid, ALL)["objects"]} == {"same"}


@pytest.mark.parametrize("kind", KINDS)
def test_remove_and_bring_back(kit, kind):
    rid = kit.connect(kind)
    empty = kit.content(kind)
    r = kit.adm.post(f"/api/v1/siem/{rid}/remove", json=ACK)
    assert r.status_code == 400 and "nothing" in r.text
    kit.deploy(rid, ALL)
    full = kit.content(kind)
    # even when ALA's own list is lost, its objects are found by their mark
    kit.ctx.store.kv_set("default", f"siem:{rid}", {})
    assert kit.adm.post(f"/api/v1/siem/{rid}/remove", json={}).status_code == 400
    r = ok(kit.adm.post(f"/api/v1/siem/{rid}/remove", json=ACK))
    left = kit.content(kind)
    if kind != "siem.splunk":
        assert any("field types" in n for n in r["notes"])
    assert left == empty
    kit.undo(r["change_id"])
    assert set(map(str, full[0])) == set(map(str, kit.content(kind)[0]))


# ================================================================================================= who may do it
def test_only_the_right_roles_can_write(kit):
    rid = kit.connect("siem.splunk")
    l3, l1, man = (session(kit.app, u) for u in ("l3", "l1", "man"))
    kit.deploy(rid, PLAIN, l3)
    for c, code in ((l1, 403), (man, 403)):
        for path, body in (("plan", {"choice": PLAIN}), ("deploy", {"choice": PLAIN, "plan_sha": "0" * 64, **ACK}), ("remove", ACK)):
            assert c.post(f"/api/v1/siem/{rid}/{path}", json=body).status_code == code
        assert c.post("/api/v1/siem/package", json={"kind": "siem.splunk", "choice": PLAIN}).status_code == code
    assert l1.get("/api/v1/siem").status_code == 403 and man.get("/api/v1/siem").status_code == 200
    # and a rollback needs the same right as the change
    cid = kit.ctx.store.list_changes("default", limit=1)[0]["id"]
    assert l1.post(f"/api/v1/changes/{cid}/rollback", json={"reason": "undo it", **ACK}).status_code == 403


def test_the_assistant_cannot_suggest_it():
    from ala.changes import ACTIONS
    assert not ACTIONS["siem.deploy"].assistant_allowed and not ACTIONS["siem.remove"].assistant_allowed


def test_another_organisation_cannot_reach_the_connection(kit):
    rid = kit.connect("siem.splunk")
    kit.ctx.store.create_tenant("acme", "Acme Ltd")
    add_users(kit.ctx, ("acme-adm", ["admin"], "acme"))
    acme = session(kit.app, "acme-adm", tenant="acme")
    assert acme.get("/api/v1/siem").json()["connections"] == []
    for path, body in (("plan", {"choice": PLAIN}), ("deploy", {"choice": PLAIN, "plan_sha": "0" * 64, **ACK}), ("remove", ACK)):
        r = acme.post(f"/api/v1/siem/{rid}/{path}", json=body)
        assert r.status_code == 400 and "no longer exists" in r.text
    r = acme.post("/api/v1/siem/package", json={"kind": "siem.splunk", "integration_id": rid, "choice": PLAIN})
    assert r.status_code == 400


@pytest.mark.parametrize("kind", KINDS)
def test_two_organisations_share_a_siem(kit, kind):
    kit.ctx.store.create_tenant("acme", "Acme Ltd")
    add_users(kit.ctx, ("acme-adm", ["admin"], "acme"))
    mine = kit.connect(kind)
    kit.deploy(mine, ALL)
    before = kit.content(kind)
    acme, me = session(kit.app, "acme-adm", tenant="acme"), kit.adm
    kit.adm = acme
    theirs = kit.connect(kind)
    p = kit.plan(theirs, ALL)
    assert not p["counts"]["foreign"] and not p["counts"]["edited"] and not p["counts"]["update"]
    kit.deploy(theirs, ALL, plan=p)
    after = kit.content(kind)
    for i, box in enumerate(before):                     # nothing of the first one changed
        assert all(after[i][k] == v for k, v in box.items())
    everything = json.dumps([[str(k), v] for box in after for k, v in box.items() if "acme" in str(k)])
    assert '"default"' not in everything.replace('\\"', '"').replace("alert_actions", "")
    kit.adm = me
    r = ok(me.post(f"/api/v1/siem/{mine}/remove", json=ACK))
    if kind == "siem.wazuh":
        assert any("another organisation" in n for n in r["notes"]) and ("rules", "ala_rules.xml") in kit.world.manager.files
    kit.adm = acme
    assert {o["status"] for o in kit.plan(theirs, ALL)["objects"]} == {"same"}


def test_organisation_names_never_meet():
    names = ["default", "a", "A", "a b", "a_b", "a-b", "a.b", "ä", "ü", "", "x" * 50, "x" * 60, "all", "ALA default"]
    slugs = [slug(n) for n in names]
    assert len(set(slugs)) == len(names) and all(re.fullmatch(r"[a-z0-9_]{1,48}", s) for s in slugs)
    for s in slugs:
        assert read_mark(f"text {mark(s, 'ab' * 6)} more") == (s, "ab" * 6)


# ================================================================================================= each SIEM's own rules
def test_wazuh_numbers_restart_and_faults(kit):
    m = kit.world.manager
    m.other_ids = {i: "local_rules.xml" for i in range(111000, 112500)}
    rid = kit.connect("siem.wazuh")
    choice = {**ALL, "limit": 40}
    r = kit.deploy(rid, choice)
    assert m.restarts == 0 and any("next restart" in n for n in r["notes"])
    xml = m.files["rules", "ala_sigma_default.xml"]
    ids = [int(i) for i in re.findall(r'<rule id="(\d+)"', xml)]
    assert len(ids) == len(set(ids)) >= 40 and not set(ids) & set(m.other_ids) and all(112500 <= i < 120000 for i in ids)
    # the same rule keeps its number when the choice grows
    def numbers():
        return dict(re.findall(r'<rule id="(\d+)"[^>]*>.*?<description>(.*?)</description>', m.files["rules", "ala_sigma_default.xml"], re.S))
    old = {v: k for k, v in numbers().items()}
    r = kit.deploy(rid, {**choice, "limit": 80}, restart=True)
    assert m.restarts == 1 and any("restarting" in n for n in r["notes"])
    new = {v: k for k, v in numbers().items()}
    assert all(new.get(t) == n for t, n in old.items())
    # undoing it needs the restart as well, because the change had one
    rb = kit.undo(r["change_id"])
    assert m.restarts == 2 and rb["reason"]["notes"]
    # Wazuh finds a fault: the old file comes back, no restart
    before = dict(m.files)
    m.fault = "<rule id="
    kit.ctx.store.update_integration("default", rid, config={**kit.ctx.store.get_integration("default", rid)["config"]})
    m.files, keep = dict(before), before
    p = kit.plan(rid, {**choice, "limit": 60})
    r = kit.adm.post(f"/api/v1/siem/{rid}/deploy", json={"choice": {**choice, "limit": 60}, "plan_sha": p["plan_sha"],
                                                         "restart": True, **ACK})
    assert r.status_code == 400 and "fault" in r.text and m.restarts == 2 and m.files == keep


def test_wazuh_takes_alerts_only_from_ala(kit):
    rid = kit.connect("siem.wazuh")
    p = kit.plan(rid, PLAIN)
    assert any("ALA's address" in n for n in p["notes"])
    kit.deploy(rid, PLAIN, plan=p)
    assert "<location>" not in re.sub(r"<!--.*?-->", "", kit.world.manager.files["rules", "ala_rules.xml"], flags=re.S)
    rid = kit.connect("siem.wazuh", alert_sender="10.0.5.21")
    p = kit.plan(rid, PLAIN)
    assert p["counts"]["update"] == 1 and not any("ALA's address" in n for n in p["notes"])
    kit.deploy(rid, PLAIN, plan=p)
    xml = kit.world.manager.files["rules", "ala_rules.xml"]
    assert "<location>10.0.5.21</location>" in xml and "10.0.5.20<" not in xml
    cfg, sec = CONNECTIONS["siem.wazuh"]
    for bad in ("10.0.5.0/24", "x</location><if_sid>5</if_sid>", "10.0.5"):
        r = kit.adm.post("/api/v1/integrations", json={"kind": "siem.wazuh", "name": "n", "secrets": sec,
                                                       "config": {**cfg, "alert_sender": bad}})
        assert r.status_code == 400 and "IP address" in r.text


def test_wazuh_5_and_no_manager(kit):
    """No rule files there: dashboards and monitors work, and the rules can still be downloaded, as Sigma too."""
    kit.world.manager.version = "5.1.0"
    rid = kit.connect("siem.wazuh")
    p = kit.plan(rid, ALL)
    assert not p["restart"] and not any(o["key"].startswith("rule-file") for o in p["objects"])
    assert any("Wazuh 5" in n for n in p["notes"])
    kit.deploy(rid, ALL, plan=p)
    cfg, sec = CONNECTIONS["siem.wazuh"]
    other = ok(kit.adm.post("/api/v1/integrations", json={
        "kind": "siem.wazuh", "name": "no manager", "secrets": {"password": "os-pw"}, "enabled": True,
        "config": {k: v for k, v in cfg.items() if not k.startswith("manager")}}))["id"]
    assert ok(kit.adm.post(f"/api/v1/integrations/{other}/test"))["ok"]
    assert any("manager's API" in n for n in kit.plan(other, ALL)["notes"])


def test_elastic_rules_carry_attack_and_credit(kit):
    rid = kit.connect("siem.elastic")
    kit.deploy(rid, {**ALL, "origins": ["community"], "limit": 40})
    rules = [r for i, r in kit.world.kibana.rules.items() if "-alert-" not in i]
    assert len(rules) == 40
    for r in rules:
        assert r["type"] == "eql" and "DRL 1.1" in r["tags"] and r["license"] == "Detection Rule License 1.1"
        assert r["author"] and r["author"] != ["ALA"]
    assert sum(bool(r["threat"]) for r in rules) >= 35
    assert any(s for r in rules for t in r["threat"] for x in t["technique"] for s in x["subtechnique"])


@pytest.mark.parametrize("kind", KINDS)
def test_rules_in_the_siem_name_their_source_and_author(kit, kind):
    """The licence of the community rules asks for it, also where a SIEM has no field for it."""
    rid = kit.connect(kind)
    kit.deploy(rid, {**ALL, "alerts": False, "dashboards": [], "origins": ["community"]})
    text = json.dumps([[str(k), v] for box in kit.content(kind) for k, v in box.items()], default=str, ensure_ascii=False)
    rules = {r.id: r for r in kit.ctx.active_rules("default")[0]}
    found = set(re.findall(r"Sigma rule ([0-9a-f-]{36})", text))
    assert len(found) == ALL["limit"] and all(rules[i].author.split(",")[0].split("(")[0].strip()[:20] in text for i in found)
    assert "Detection Rule License 1.1" in text


def test_a_rule_author_cannot_write_code_into_a_monitor(kit):
    kit.connect("siem.opensearch")
    a = kit.ctx.siem.adapter("default", kit.ids["siem.opensearch"])[1]
    o = a._monitor("n", "t", "rules", "high", 5, ["logs-*"], {}, "d", "Sigma rule x by a\n; return true; /* \u2028 \r\n } */ \\u000a")
    src = o.state["triggers"][0]["condition"]["script"]["source"]
    assert src == "ctx.results[0].hits.total.value > 0 // Sigma rule x by a return true u000a"


def test_notes_warn_about_empty_dashboards_and_double_alerts(kit):
    rid = kit.connect("siem.splunk")
    notes = " ".join(kit.plan(rid, ALL)["notes"])
    assert "does not send its alerts" in notes and "two alerts" not in notes
    ok(kit.adm.post("/api/v1/integrations", json={"kind": "out.splunk_hec", "name": "out", "enabled": True,
                                                  "config": {"url": "https://10.0.0.1:8088", "index": "soc"}, "secrets": {"token": "t"}}))
    ok(kit.adm.post("/api/v1/integrations", json={"kind": "in.splunk", "name": "in", "enabled": True,
                                                  "config": {"url": "https://10.0.0.1:8089", "search": "index=main"},
                                                  "secrets": {"token": "t"}}))
    notes = " ".join(kit.plan(rid, ALL)["notes"])
    assert "does not send its alerts" not in notes and "looks in 'ala'" in notes and "two alerts for one" in notes


def test_a_connection_that_is_off_or_changed(kit):
    rid = kit.connect("siem.splunk")
    kit.plan(rid, PLAIN)
    ok(kit.adm.post(f"/api/v1/integrations/{rid}/enabled", json={"enabled": False}))
    r = kit.adm.post(f"/api/v1/siem/{rid}/plan", json={"choice": PLAIN})
    assert r.status_code == 400 and "switched off" in r.text
    ok(kit.adm.post(f"/api/v1/integrations/{rid}/enabled", json={"enabled": True}))
    cfg, _ = CONNECTIONS["siem.splunk"]
    ok(kit.adm.put(f"/api/v1/integrations/{rid}", json={"kind": "siem.splunk", "name": "n", "config": {**cfg, "app": "other"},
                                                        "secrets": {}, "enabled": True}))
    r = kit.adm.post(f"/api/v1/siem/{rid}/plan", json={"choice": PLAIN})         # not a cached client with old settings
    assert r.status_code == 400 or kit.world.splunk.calls[-1][1].startswith("/servicesNS/nobody/other/")


@pytest.mark.parametrize("body", [
    {"dashboards": ["nope"]}, {"products": ["dos"]}, {"min_level": "low"}, {"limit": 0}, {"limit": 201}, {"limit": 10**9},
    {"rules": True}, {"rules": True, "products": ["aws"], "origins": []}, {"origins": ["x"]}, {"extra": 1}, {"dashboards": "overview"}])
def test_choices_are_checked(kit, body):
    rid = kit.connect("siem.splunk")
    assert kit.adm.post(f"/api/v1/siem/{rid}/plan", json={"choice": body}).status_code == 422


# ================================================================================================= to install by hand
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("connected", [True, False])
def test_the_download(kit, kind, connected):
    rid = kit.connect(kind) if connected else None
    calls = [len(s.calls) for s in kit.servers(kind)]
    r = kit.adm.post("/api/v1/siem/package", json={"kind": kind, "integration_id": rid, "choice": {**ALL, "limit": 30}})
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip" and "attachment" in r.headers["content-disposition"]
    assert [len(s.calls) for s in kit.servers(kind)] == calls, "a download asks nothing of the SIEM"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert not z.testzip() and all(not n.startswith("/") and ".." not in n for n in z.namelist())
    text = b"".join(z.read(n) for n in z.namelist()).decode("utf-8", "replace")
    assert not any(v in text for v in CONNECTIONS[kind][1].values()) and "localhost" not in text
    notice = z.read("RULES.txt").decode()
    assert "Detection Rule License 1.1" in notice and notice.count("\n") > 30 and z.read("README.txt")
    if kind == "siem.splunk":
        t = tarfile.open(fileobj=io.BytesIO(z.read("ala_default.tar.gz")))
        files = {m.name: t.extractfile(m).read().decode() for m in t.getmembers()}
        assert all(n.startswith("ala_default/") and ".." not in n for n in files)
        stanzas = re.findall(r"^\[(.+)\]$", files["ala_default/default/savedsearches.conf"], re.M)
        assert len(stanzas) == len(set(stanzas)) == 30 + len(ALERT_RULES)
        for line in files["ala_default/default/savedsearches.conf"].splitlines():
            assert not line or line[0] in "[#" or re.match(r"[\w.]+ = \S", line), line
        assert sum(n.endswith(".xml") for n in files) == len(DASHBOARDS) + 1
        for n in files:
            if n.endswith(".xml"):
                ET.fromstring(files[n])
        return
    rows = [json.loads(x) for x in z.read("dashboards.ndjson").decode().splitlines()]
    assert sum(o["type"] == "dashboard" for o in rows) == len(DASHBOARDS)
    assert json.loads(z.read("index-template.json"))["index_patterns"] == ["ala-alerts-*"]
    if kind == "siem.elastic":
        assert len(z.read("detection-rules.ndjson").splitlines()) == 30 + len(ALERT_RULES)
    else:
        assert len(json.loads(z.read("monitors.json"))) == len(ALERT_RULES) + (30 if kind == "siem.opensearch" else 0)
    if kind == "siem.wazuh":
        ET.fromstring(z.read("manager/ala_sigma_rules.xml"))
        sigma = [yaml.safe_load(z.read(n)) for n in z.namelist() if n.startswith("sigma/")]
        assert len(sigma) == 30 and all(s["title"] and s["detection"] and s["logsource"] for s in sigma)


# ================================================================================================= the locked door
def test_the_door_lets_only_known_calls_through():
    seen = []
    client = httpx.Client(transport=httpx.MockTransport(lambda r: (seen.append(r), httpx.Response(200, json={}))[1]))
    from ala.siem.kibana import DASHBOARD_CALLS, RULE_CALLS, TEMPLATE_CALLS
    from ala.siem.opensearch import MANAGER_CALLS, MONITOR_CALLS
    from ala.siem.splunk import ALLOWED
    refused = {
        ALLOWED: [("POST", "/services/search/jobs"), ("DELETE", "/servicesNS/nobody/search/saved/searches/Lee%27s"),
                  ("POST", "/servicesNS/nobody/search/saved/searches/Lee%27s"), ("GET", "/services/authentication/users"),
                  ("DELETE", "/servicesNS/nobody/search/saved/searches/ALA%20x/../../y"), ("POST", "/services/server/control/restart"),
                  ("POST", "/servicesNS/nobody/search/data/ui/views/search"), ("PUT", "/services/server/info")],
        DASHBOARD_CALLS + RULE_CALLS: [
            ("DELETE", "/api/saved_objects/dashboard/lee"), ("POST", "/api/saved_objects/_bulk_delete"),
            ("DELETE", "/api/saved_objects/config/ala-x"), ("GET", "/api/security/role"), ("POST", "/api/console/proxy"),
            ("DELETE", "/s/a/b/api/saved_objects/dashboard/ala-x"), ("GET", "/api/saved_objects/dashboard/ala-x/../../y")],
        TEMPLATE_CALLS + MONITOR_CALLS: [
            ("DELETE", "/ala-alerts-default"), ("GET", "/_search"), ("GET", "/logs-*/_search"), ("DELETE", "/_index_template/ala-alerts"),
            ("PUT", "/_index_template/other"), ("POST", "/_plugins/_alerting/monitors/x/_execute"), ("PUT", "/_cluster/settings")],
        MANAGER_CALLS: [
            ("PUT", "/rules/files/local_rules.xml"), ("DELETE", "/rules/files/0010-rules_config.xml"), ("PUT", "/active-response"),
            ("GET", "/rules/files/ala_../../ossec.conf"), ("PUT", "/manager/configuration"), ("GET", "/security/users"),
            ("DELETE", "/agents"), ("PUT", "/agents/restart"), ("GET", "/manager/configuration")]}
    for allowed, calls in refused.items():
        door = Door("https://siem.example", allowed, client, "the SIEM")
        for method, path in calls:
            with pytest.raises(SiemError, match="refused"):
                door(method, path)
    assert seen == []
    for bad in ("", ".", "..", "a/b", "a\\b", "a\nb"):
        with pytest.raises(SiemError):
            seg(bad)


def test_a_huge_or_strange_answer_does_no_harm(kit):
    rid = kit.connect("siem.splunk")
    answers = [httpx.Response(200, text="x" * (41 * 1024 * 1024)), httpx.Response(200, text="<html>login</html>"),
               httpx.Response(200, json=[]), httpx.Response(200, json={"entry": "x"}), httpx.Response(200, json={"entry": [1]}),
               httpx.Response(302, headers={"location": "http://169.254.169.254/"}), httpx.Response(200, text='{"a":'),
               httpx.Response(200, text="[" * 100_000), httpx.Response(500, json={"messages": [{"text": "\x1b[31m<b>x</b>\n" * 99}]})]
    for a in answers:
        kit.world.splunk.fail = lambda req, a=a: a
        r = ok(kit.adm.post(f"/api/v1/integrations/{rid}/test"))
        assert not r["ok"] and len(r["message"]) < 500 and "\x1b" not in r["message"], r["message"][:200]
        r = kit.adm.post(f"/api/v1/siem/{rid}/plan", json={"choice": PLAIN})
        assert r.status_code in (200, 400), r.text[:300]


# ================================================================================================= what the panels count
def test_template_files_and_code_agree():
    from pathlib import Path
    root = Path(__file__).parents[1] / "integrations"
    for name, lifecycle in (("elastic", True), ("opensearch", False)):
        assert json.loads((root / name / "ala-alerts-template.json").read_text(encoding="utf-8")) == index_template(lifecycle)
    for n in ("ala_rules.xml", "ala_decoders.xml"):
        packaged = Path(__file__).parents[1] / "src" / "ala" / "data" / "siem" / "wazuh" / n
        assert packaged.read_bytes() == (root / "wazuh" / n).read_bytes()


def _mapped(path):
    node = index_template(True)["template"]["mappings"]
    for p in path.split("."):
        node = node["properties"].get(p)
        if node is None:
            return None
    return node


def test_every_field_on_a_dashboard_can_be_grouped_and_filtered():
    for d in DASHBOARDS:
        ids = [p.id for p in d.panels]
        assert len(ids) == len(set(ids))
        for p in d.panels:
            for f in [p.by] * bool(p.by) + list(p.columns) + [w[0] for w in p.where]:
                m = _mapped(f)
                assert m and m["type"] in ("keyword", "ip", "integer", "long", "boolean", "date"), (d.id, p.id, f)


def kql_matches(q, doc):
    """KQL as far as ALA's dashboards use it: field: value, field: (a or b), and."""
    for part in re.split(r" and (?=[a-z_.]+: )", q):
        field, _, vals = part.partition(": ")
        v = doc.get(field)
        have = [str(x) for x in (v if isinstance(v, list) else [] if v is None else [v])]
        want = [x for x in re.split(r" or ", vals.removeprefix("(").removesuffix(")"))]
        if not any(w == "*" and have or json.loads(w if w != "*" else '"\\u0000"') in have for w in want):
            return False
    return True


def test_filters_agree_with_a_plain_reading_of_the_alerts(sim_ctx):
    """Real alert documents of a simulated multi-cloud organisation, counted by each SIEM's own query language."""
    from siem_eval import SPL, dsl
    from ala.output.alerts import detection_alert, incident_alert
    from ala.siem import kibana, opensearch, splunk
    ctx = sim_ctx
    docs = [detection_alert(d, ctx.attack) for d in ctx.store.list_detections("default", limit=1000)]
    docs += [incident_alert(i, ctx.attack) for i in ctx.store.list_incidents("default", limit=500)]
    assert sum("cloud" in d for d in docs) >= 5 and sum(d["ala"]["type"] == "incident" for d in docs) >= 3

    def value(doc, path):
        for p in path.split("."):
            doc = doc.get(p) if isinstance(doc, dict) else None
        return [str(x) for x in (doc if isinstance(doc, list) else [] if doc is None else [doc])]

    def flat(doc, prefix=""):                                   # the field names Splunk makes of JSON
        out = {}
        for k, v in doc.items():
            if isinstance(v, dict):
                out.update(flat(v, f"{prefix}{k}."))
            elif isinstance(v, list):
                out[f"{prefix}{k}{{}}"] = [str(x) for x in v if not isinstance(x, dict)]
            else:
                out[prefix + k] = v
        return out
    wheres = {p.where for d in DASHBOARDS for p in d.panels} | {a.where for a in ALERT_RULES}
    hits = dict.fromkeys(wheres, 0)
    for doc in docs:
        rows = flat(doc)
        for w in wheres:
            want = all(any(v == "*" or v in value(doc, f) for v in vs) and value(doc, f) for f, vs in w)
            hits[w] += want
            plain = {k.removesuffix("{}"): v or None if isinstance(v, list) else v for k, v in rows.items()}
            assert dsl({"bool": {"filter": opensearch.dsl(w)}}, plain) == want, (w, doc["ala"])
            assert SPL("search " + splunk.terms(w)).matches({k: v for k, v in rows.items() if v != []}) == want, splunk.terms(w)
            assert kql_matches(kibana.kql(w), plain) == want, kibana.kql(w)
    empty = [w for w, n in hits.items() if not n]
    assert not empty, empty
    lists = {k.removesuffix("{}") for d in docs for k in flat(d) if k.endswith("{}")}
    used = {f for d in DASHBOARDS for p in d.panels for f in [p.by, *p.columns] if f}
    assert {f for f in used if f in lists} == {f for f in used if f in LISTS}


def test_choice_defaults_are_modest():
    c = Choice()
    assert not c.rules and c.min_level == "high" and c.limit == 50
