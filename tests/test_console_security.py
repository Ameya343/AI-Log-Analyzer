"""Security of the console backend: what masked roles see, stored credentials, one active LLM, tenant isolation."""
from __future__ import annotations

import json
import re

import httpx
from conftest import build_ctx
from consolekit import SECRET, add_users, session, small, world  # noqa: F401 - fixtures

from ala.security.masking import _GENERIC_NAMES


def _identities(ctx) -> set[str]:
    """Real user names and IP addresses in this tenant. Shared accounts such as "root" are not personal data and may
    appear in prose (rule titles), so they are checked separately."""
    out = set()
    for x in ctx.store.list_incidents("default", status=None, limit=500) + ctx.store.list_detections("default", limit=500):
        for kind in ("user", "ip"):
            out |= {v for v in (x.entities or {}).get(kind, []) if len(v) >= 4}
    return {v for v in out if v.casefold() not in _GENERIC_NAMES}


def _leaks(ctx, text: str) -> list[str]:
    return sorted(v for v in _identities(ctx) if re.search(rf"(?<![\w.]){re.escape(v)}(?![\w.])", text, re.I))


# ------------------------------------------------------------------ masking
def test_masked_roles_never_see_identities_in_change_records(world):
    ana, aud = world["ana"], world["aud"]
    r = ana.post("/api/v1/suppressions", json={"entity_type": "user", "entity_value": "jane.realname",
                                               "reason": "jane.realname runs the backup from 10.77.66.55", "days": 3})
    sid, cid = r.json()["id"], r.json()["change_id"]
    assert ana.delete(f"/api/v1/suppressions/{sid}").status_code == 200        # makes the first change conflict
    for path in (f"/api/v1/changes/{cid}", "/api/v1/changes", f"/api/v1/changes/{cid}/export"):
        text = aud.get(path).text
        assert "jane.realname" not in text and "10.77.66.55" not in text, path
        assert "jane.realname" in ana.get(path).text, path                      # analysts still see the data
    doc = aud.get(f"/api/v1/changes/{cid}").json()
    assert doc["conflicts"] and doc["signature_valid"] is True
    pseudo = doc["params"]["entity_value"]
    assert pseudo and pseudo == doc["diff"][0]["after"]["entity_value"]         # the same pseudonym everywhere


def test_masked_roles_and_assistant_suggestions(world):
    """An applied suggestion stores its reasoning, which names users and addresses; auditors read it masked."""
    ctx, ana, aud = world["ctx"], world["ana"], world["aud"]
    inc = next(i for i in ctx.store.list_incidents("default", limit=500) if not i.assignee and i.status == "open"
               and (i.entities or {}).get("user"))
    ans = ana.post("/api/v1/assistant/ask", json={"question": f"tell me about {inc.id}", "mode": "rules"}).json()
    sug = next(s for s in ans["suggestions"] if s["action"].startswith("incident."))
    done = ana.post(f"/api/v1/assistant/suggestions/{sug['id']}/apply", json={
        "acknowledged": True, "note": f"seen on {sorted(_identities(ctx))[0]}"})
    assert done.status_code == 200, done.text
    text = aud.get(f"/api/v1/changes/{done.json()['change']['id']}").text
    assert not _leaks(ctx, text)


def test_no_read_endpoint_shows_identities_to_masked_roles(world):
    """Every GET route of the API, so that a new endpoint is covered the day it is added."""
    ctx, app = world["ctx"], world["app"]
    inc = next(i for i in ctx.store.list_incidents("default", limit=500) if (i.entities or {}).get("user"))
    det = next(d for d in ctx.store.list_detections("default", limit=500) if d.entity_type == "user" and d.event_ids)
    world["ana"].post("/api/v1/suppressions", json={"entity_type": "ip", "entity_value": sorted(
        v for v in _identities(ctx) if v[0].isdigit())[0], "reason": "scanner", "days": 1})
    world["aud"].post("/api/v1/compliance/reports", json={
        "framework": "iso27001_2022", "start": "2026-11-01T00:00:00Z", "end": "2026-12-31T00:00:00Z"})
    fill = {"inc_id": inc.id, "det_id": det.id, "event_id": det.event_ids[0], "sup_id": "x", "thread_id": "x",
            "change_id": ctx.store.list_changes("default", limit=1)[0]["id"],
            "report_id": ctx.store.list_reports("default")[0]["id"]}
    seen = {"aud": 0, "ro": 0}
    for route in app.routes:
        path = getattr(route, "path", "")
        if "GET" not in getattr(route, "methods", ()) or not path.startswith("/api/v1/") or path == "/api/v1/stream":
            continue
        url = re.sub(r"\{(\w+)(?::path)?\}", lambda m: fill.get(m.group(1), "x"), path)
        for who in seen:
            for q in ("", "?status=&limit=200", "?format=html", "?format=csv"):
                r = world[who].get(url + q)
                assert r.status_code < 500, (url, r.text[:200])
                seen[who] += r.status_code == 200
                assert not _leaks(ctx, r.text), (who, url + q, _leaks(ctx, r.text)[:5])
    assert min(seen.values()) > 60                       # the loop really read data
    shown = world["ana"].get(f"/api/v1/incidents/{inc.id}").text
    assert _leaks(ctx, shown)                            # and the analyst sees the real names


def test_redactor_details(tmp_path):
    from ala.security.masking import MaskingPolicy, Redactor
    ctx = build_ctx(tmp_path)
    r = Redactor(MaskingPolicy(), ctx.keys, "t", {"jane.realname", "the", "admin", "zoë"})
    jane, ip4, ip6 = (r.value("user", "jane.realname"), r.value("ip", "10.77.66.55"), r.value("ip", "fe80::1"))

    def one(text, **extra):
        return r.redact({"text": text, **extra})["text"]
    assert one("JANE.Realname, then ACME\\jane.realname and jane.realname@acme.com.") == (
        f"{jane}, then ACME\\{jane} and {jane}@acme.com.")
    assert one("/home/jane.realname/x from 10.77.66.55:22, src=10.77.66.55. host-10.77.66.55") == (
        f"/home/{jane}/x from {ip4}:22, src={ip4}. host-{ip4}")
    assert one("via fe80::1 at 12:30:45, build 10.0.19041.1") == f"via {ip6} at 12:30:45, build 10.0.19041.1"
    assert one("the admin approved it") == "the admin approved it"            # prose, shared accounts
    assert one("asked user:admin and user:\"Bob Smith\"") == (
        f"asked user:{r.value('user', 'admin')} and user:{r.value('user', 'Bob Smith')}")
    # names with spaces: known to the tenant, or known only from another field of the same document
    r2 = Redactor(MaskingPolicy(), ctx.keys, "t", {"Eve Stone", "jane.realname"})
    assert r2.redact({"text": "eve stone called"})["text"] == f"{r.value('user', 'Eve Stone')} called"
    assert r2.find_users("Did Eve Stone, ACME\\Jane.Realname or user:x9 do it?") == {
        "Eve Stone": "user", "Jane.Realname": "user", "x9": "user"}
    assert one("Bob Smith logged in", user="Bob Smith") == f"{r.value('user', 'Bob Smith')} logged in"
    assert r.redact({"a": "bobby", "b": "x"}, {"user": {"name": "bobby"}})["a"] == r.value("user", "bobby")
    # operators, vocabulary and ids stay; field names never change even if a user is called "title"
    doc = {"actor": "jane.realname", "status": "open", "id": "inc-1", "title": "x", "entities": {"user": ["title", "open"]}}
    out = r.redact(doc)
    assert (out["actor"], out["status"], out["id"], out["title"]) == ("jane.realname", "open", "inc-1", "x")
    assert out["entities"]["user"] == [r.value("user", "title"), r.value("user", "open")]
    m = r.redact({"distinct_field": "user.name", "distinct_values_sample": ["root"], "group": {"user.name": "root"}})
    assert "root" not in json.dumps(m)
    for doc in (doc, {"text": "jane.realname 10.77.66.55 fe80::1", "key": "user:jane.realname"}):
        assert r.redact(r.redact(doc)) == r.redact(doc)                        # masking twice changes nothing
        for mode in ("mask", "none"):
            q = Redactor(MaskingPolicy(mode=mode), ctx.keys, "t", {"jane.realname"})
            assert q.redact(q.redact(doc)) == q.redact(doc)
    ctx.close()


def test_cloud_identities_are_hidden_like_user_names(tmp_path):
    """Wherever one can stand: in an event, as a name of a field, as a graph entity, in a sentence."""
    from ala.security.masking import MaskingPolicy, Redactor, mask_document
    ctx = build_ctx(tmp_path)
    arn = "arn:aws:iam::123456789012:user/jane.realname"
    ev = mask_document({"ala": {"cloud_identity": arn}, "event": {"action": "CreateAccessKey"}}, policy=MaskingPolicy(), keys=ctx.keys,
                       tenant="t")
    assert "jane" not in json.dumps(ev) and ev["event"]["action"] == "CreateAccessKey"
    r = Redactor(MaskingPolicy(), ctx.keys, "t")
    hidden = r.value("user", arn)
    out = r.redact({"counts": {f"cloud_identity:{arn}": 3}, "key": f"cloud_identity:{arn}", "distinct_field": "ala.cloud_identity",
                    "distinct_values_sample": [arn], "entity_type": "cloud_identity", "entity_value": arn, "text": f"{arn} made a key"})
    assert "jane" not in json.dumps(out), out
    assert out["counts"] == {f"cloud_identity:{hidden}": 3} and out["key"] == f"cloud_identity:{hidden}" and out["entity_value"] == hidden
    ctx.close()


def test_masked_alert_is_signed_as_returned(world):
    from ala.output.alerts import verify_alert
    ctx = world["ctx"]
    inc = next(i for i in ctx.store.list_incidents("default", limit=500) if (i.entities or {}).get("user"))
    for who in ("aud", "ana"):
        assert verify_alert(world[who].get(f"/api/v1/incidents/{inc.id}/alert").json(), ctx.keys), who


def test_masked_user_can_follow_a_pseudonym_in_the_graph(world):
    ro, ana = world["ro"], world["ana"]
    real = next(e["key"] for e in ana.get("/api/v1/entities?type=user").json() if e["value"] == "alice")
    want = {n["type"] for n in ana.get("/api/v1/graph", params={"center": real, "hours": 2000}).json()["nodes"]}
    masked = world["ctx"].keys.pseudonymize("default", "user", "alice")
    g = ro.get("/api/v1/graph", params={"center": f"user:{masked}", "hours": 2000}).json()
    keys = {n["key"] for n in g["nodes"]}
    assert f"user:{masked}" in keys and {n["type"] for n in g["nodes"]} == want
    assert all(e["src"] in keys and e["dst"] in keys for e in g["edges"])          # still one connected picture
    answer = ro.post("/api/v1/assistant/ask", json={"question": f"user:{masked}", "mode": "rules"}).json()["answer"]
    assert masked in answer and "alice" not in answer


def test_masking_policy_of_the_tenant_is_respected(small):
    ctx, adm = small["ctx"], small["adm"]
    add_users(ctx, ("aud", ["auditor"], "default"))
    aud = session(adm.app, "aud")
    adm.post("/api/v1/suppressions", json={"entity_type": "ip", "entity_value": "10.77.66.55", "reason": "scanner", "days": 1})
    ctx.store.update_tenant("default", settings={"masking": {"mode": "mask"}})
    assert aud.get("/api/v1/suppressions").json()[0]["entity_value"] == "10.77.x.x"
    ctx.store.update_tenant("default", settings={"masking": {"mode": "none"}})
    assert aud.get("/api/v1/suppressions").json()[0]["entity_value"] == "10.77.66.55"


# -------------------------------------------------------------- credentials
def _hook(url="https://127.0.0.1:9/x", **kw):
    return {"kind": "out.elastic", "name": "siem", "config": {"url": url}, "secrets": {"api_key": SECRET}, **kw}


def test_stored_credentials_are_never_sent_to_a_new_address(small):
    ctx, adm = small["ctx"], small["adm"]
    seen = []
    ctx.transport = httpx.MockTransport(lambda req: (seen.append((str(req.url), dict(req.headers))),
                                                     httpx.Response(200, json={}))[1])
    r = adm.post("/api/v1/integrations", json=_hook("https://10.1.1.1:9200"))
    assert r.status_code == 201, r.text
    iid = r.json()["id"]
    moved = _hook("https://10.9.9.9:9200", secrets={})
    r = adm.put(f"/api/v1/integrations/{iid}", json=moved)
    assert r.status_code == 400 and "again" in r.text
    adm.post(f"/api/v1/integrations/{iid}/test")
    assert not [u for u, _ in seen if "10.9.9.9" in u]
    # same address: the stored credential stays usable; new address with the credential typed again: fine
    assert adm.put(f"/api/v1/integrations/{iid}", json=_hook("https://10.1.1.1:9200/", secrets={}, name="b")).status_code == 200
    assert adm.put(f"/api/v1/integrations/{iid}", json=_hook("https://10.9.9.9:9200")).status_code == 200


def test_only_one_llm_can_be_switched_on(small):
    adm = small["adm"]
    a = adm.post("/api/v1/integrations", json={"kind": "llm.ollama", "name": "a", "config": {"endpoint": "http://127.0.0.1:11434"}})
    b = adm.post("/api/v1/integrations", json={"kind": "llm.openai", "name": "b", "enabled": False,
                                               "config": {"endpoint": "http://127.0.0.1:1234", "model": "m"}})
    assert a.status_code == b.status_code == 201, a.text + b.text
    r = adm.post(f"/api/v1/integrations/{b.json()['id']}/enabled", json={"enabled": True})
    assert r.status_code == 400 and "only one LLM" in r.text
    # a rollback must not bring back a second active LLM either
    off = adm.post(f"/api/v1/integrations/{a.json()['id']}/enabled", json={"enabled": False}).json()
    assert adm.post(f"/api/v1/integrations/{b.json()['id']}/enabled", json={"enabled": True}).status_code == 200
    r = adm.post(f"/api/v1/changes/{off['change_id']}/rollback", json={"acknowledged": True, "reason": "undo"})
    assert r.status_code == 409, r.text
    assert [x["name"] for x in adm.get("/api/v1/integrations").json() if x["enabled"]] == ["b"]


def test_a_webhook_the_writer_would_refuse_cannot_be_saved(small):
    ctx, adm = small["ctx"], small["adm"]
    r = adm.post("/api/v1/integrations", json={"kind": "out.webhook", "name": "w", "config": {"url": "http://10.0.0.5/x"}})
    assert r.status_code == 400 and "https" in r.text
    ctx.transport = httpx.MockTransport(lambda req: httpx.Response(200, json={}))
    assert adm.post("/api/v1/integrations", json=_hook("https://10.1.1.1:9200")).status_code == 201
    assert ctx.integrations.writer_pool("default") is not None                  # the other outputs still build
