"""The parts of ALA must not get in each other's way: rules from several sources, the same event arriving by several routes,
alerts that come back from a SIEM, and content that ALA creates in a SIEM next to content installed by hand."""
from __future__ import annotations

import collections
import copy
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from cloud_samples import DEVICES, SAMPLES
from conftest import build_ctx, throwaway_dir
from test_siem import ALL, KINDS, Kit, ok

from ala.config import ConnectorConfig, OutputConfig
from ala.ingest.connectors import Runner, alert_origin, build_connector, own_output_indexes
from ala.ingest.gate import NotALog
from ala.integrations import KINDS as INTEGRATIONS
from ala.output.alerts import detection_alert, incident_alert, sign_alert
from ala.parsers.base import RawRecord
from ala.siem import SHARED, Choice, SiemError
from ala.siem.content import slug

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def stamp(seconds: int = 0) -> str:
    return (NOW - timedelta(seconds=600 - seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(scope="module")
def big():
    c = build_ctx(throwaway_dir("ala-conflicts-"))
    yield c
    c.close()


@pytest.fixture
def kit(tmp_path):
    k = Kit(tmp_path)
    yield k
    k.ctx.close()


def run(ctx, tenant, *records):
    """Records -> the detections of a fresh organisation."""
    if ctx.store.get_tenant(tenant) is None:
        ctx.store.create_tenant(tenant, tenant)
    ctx.engine.process([RawRecord(tenant, "src", st, p, raw_event_id=rid, meta=meta) for st, p, rid, meta in records])
    ctx.engine.flush()
    return ctx.store.list_detections(tenant, limit=200)


# ================================================================================================= rules
def test_no_two_rules_share_an_id(big):
    rules, corrs = big.active_rules("default")
    ids = [r.id for r in [*rules, *corrs]]
    assert len(ids) > 3500
    assert not [i for i, n in collections.Counter(ids).items() if n > 1]
    built_in = set(re.findall(r'"(ala-an-[a-z0-9-]+)"', "".join(
        p.read_text(encoding="utf-8") for p in (ROOT / "src/ala").rglob("*.py"))))
    assert len(built_in) > 10 and not built_in & set(ids)


def test_a_title_stands_for_one_rule_in_every_siem_name(big):
    """Names in the SIEMs are cut from the title, so two rules with one title still need different names."""
    from ala.siem.base import digest
    rules, corrs = big.active_rules("default")
    short = collections.Counter(digest(r.id)[:8] for r in [*rules, *corrs])
    assert max(short.values()) == 1


@pytest.mark.parametrize("name", [*SAMPLES, *DEVICES])
def test_one_event_gives_at_most_one_alert(big, name):
    """Own, shared and community rules may all match one event. That is one finding with several reasons, not several."""
    st, payload, *_ = {**SAMPLES, **DEVICES}[name]
    found = run(big, "one-" + slug(name), (st, payload, None, {}))
    assert len(found) <= 1, [(d.family, d.entity_type, d.entity_value, d.rule_ids) for d in found]
    for d in found:
        assert len(d.rule_ids) == len(set(d.rule_ids))
        if d.entity_type == "user":
            assert not re.fullmatch(r"[\d.]+|[0-9a-f:]+:[0-9a-f:]*", d.entity_value), "an address is not a user"


@pytest.mark.parametrize("name", ["waf block", "gcp load balancer"])
def test_a_request_without_a_user_belongs_to_its_address(big, name):
    st, payload, *_ = SAMPLES[name]
    found = run(big, "ip-" + slug(name), (st, payload, None, {}))
    assert [(d.family, d.entity_type, d.entity_value) for d in found] == [("cloud", "ip", "203.0.113.7")]


# =========================================================================== the same cloud event by two routes
TRAIL = {"eventVersion": "1.10", "eventID": "e-1", "eventTime": stamp(), "eventSource": "iam.amazonaws.com", "eventName":
         "CreateAccessKey", "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.7", "recipientAccountId": "123456789012",
         "userAgent": "aws-cli/2", "userIdentity": {"type": "IAMUser", "userName": "eva", "arn": "arn:aws:iam::123456789012:user/eva"},
         "requestParameters": {"userName": "eva"}, "responseElements": None}


def test_directly_from_the_cloud_and_through_splunk_is_one_event(big):
    out = big.engine.normalize.process([
        RawRecord("default", "aws-direct", "aws_cloudtrail", TRAIL),
        RawRecord("default", "splunk", "splunk", {"_raw": json.dumps(TRAIL), "sourcetype": "aws:cloudtrail", "index": "aws", "_cd": "1:2"}),
        RawRecord("default", "aws-bucket", "aws_cloudtrail", copy.deepcopy(TRAIL))])
    assert len(out.events) == 1 and out.skipped == 2
    other = big.engine.normalize.process([RawRecord("other-org", "aws-direct", "aws_cloudtrail", TRAIL)])
    assert len(other.events) == 1, "another organisation's copy is its own event"


# ===================================================================== ALA's alerts come back out of a SIEM
@pytest.fixture(scope="module")
def alert():
    c = build_ctx(throwaway_dir("ala-back-"))
    c.engine.process([RawRecord("default", "aws", "aws_cloudtrail", {**TRAIL, "eventID": f"x{i}", "eventTime": stamp(i), "eventName": n})
                      for i, n in enumerate(("StopLogging", "DeleteTrail", "CreateAccessKey"))])
    c.engine.flush()
    d, i = c.store.list_detections("default", limit=1)[0], c.store.list_incidents("default", limit=1)[0]
    yield c, [sign_alert(detection_alert(d, c.attack), c.keys), sign_alert(incident_alert(i, c.attack), c.keys)]
    c.close()


def counted(ctx, *records):
    out = ctx.engine.normalize.process([RawRecord("default", "back", st, p, raw_event_id=rid, meta=meta) for st, p, rid, meta in records])
    return len(out.events)


def test_own_alerts_are_not_analysed_again_whatever_way_they_come_back(alert):
    ctx, docs = alert
    for doc in docs:
        text = json.dumps(doc)
        assert counted(ctx, ("ecs", copy.deepcopy(doc), "ala-alerts-default-2026.12:1", {"doc": "original"})) == 0
        assert counted(ctx, ("splunk", {"_raw": text, "sourcetype": "ala:alert", "index": "main"}, None, {})) == 0
        assert counted(ctx, ("splunk", {"_raw": text, "sourcetype": "ala:alert", "index": "ala"}, None, {})) == 0


def elastic(hits, **kw):
    """A connector on a stand-in for Elasticsearch, and what it asked for."""
    asked = []

    def answer(req):
        asked.append(json.loads(req.content))
        return httpx.Response(200, json={"hits": {"hits": hits if len(asked) == 1 else []}})
    c = build_connector(ConnectorConfig(id=kw.pop("id", "es"), type="elastic", params={"url": "https://es.test:9200", "index": "logs-*", **kw.pop("params", {})}),
                        None, transport=httpx.MockTransport(answer), **kw)
    return c, asked


def hit(index, oid, source):
    return {"_index": index, "_id": oid, "_source": {"@timestamp": stamp(), **source}, "sort": [1, oid]}


LOGON = {"event": {"category": ["authentication"], "outcome": "failure", "action": "logon-failed"}, "user": {"name": "eva"},
         "source": {"ip": "203.0.113.7"}, "host": {"name": "srv1"}}


def kibana(oid, index, ancestor, **extra):
    """The document Elastic Security writes: a copy of the event with what the rule added."""
    return hit(index, oid, {**LOGON, "event": {**LOGON["event"], "kind": "signal"}, "kibana.alert.rule.name": "r",
                            "kibana.alert.ancestors": ancestor, **extra})


def test_an_elastic_alert_does_not_count_its_event_a_second_time(ctx):
    log = ".ds-logs-system.auth-default-2026.12.01-000001"
    one = [{"id": "a1", "type": "event", "index": log, "depth": 0}]
    original, dup = hit(log, "a1", LOGON), kibana("s1", ".internal.alerts-security.alerts-default-000001", one)
    for order in ([original, dup], [dup, original], [dup, copy.deepcopy(dup), original]):
        c, _ = elastic(order)
        eng = build_ctx(throwaway_dir("ala-dup-"))
        out = eng.engine.normalize.process(c.poll())
        assert len(out.events) == 1, [e["event"] for e in out.events]
        eng.close()
    # by two connections, one for the logs and one for the alerts
    a, b = elastic([original], id="logs")[0], elastic([dup], id="alerts")[0]
    assert len(ctx.engine.normalize.process(a.poll() + b.poll()).events) == 1


def test_only_real_copies_are_dropped(ctx):
    log = "logs-app-1"
    # two clusters, same index name and ID: two events
    a, b = elastic([hit(log, "1", LOGON)], id="cluster-1")[0], elastic([hit(log, "1", LOGON)], id="cluster-2")[0]
    assert len(ctx.engine.normalize.process(a.poll() + b.poll()).events) == 2
    # a log that writes Kibana's fields into itself stays a log
    fake = kibana("x9", "logs-app-2", [{"id": "1", "type": "event", "index": log, "depth": 0}])
    own = kibana("x8", "logs-app-2", [{"id": "1", "type": "event", "index": "ala-alerts-default-2026.12", "depth": 0}])
    out = ctx.engine.normalize.process(elastic([fake, own], id="cluster-3")[0].poll())
    assert len(out.events) == 2 and out.skipped == 0
    # an alert about a sequence of events says something new
    many = kibana("s2", ".alerts-security.alerts-default", [{"id": str(i), "type": "event", "index": log, "depth": 0} for i in range(3)])
    assert alert_origin(many["_index"], many["_source"]) is None
    assert len(ctx.engine.normalize.process(elastic([many], id="cluster-4")[0].poll()).events) == 1
    # the mark is the connector's; a sender cannot set it
    sent = {**LOGON, "@timestamp": stamp(), "ala": {"doc": "copy", "raw_event_id": f"{log}:1"}, "ala.doc": "copy"}
    assert counted(ctx, ("ecs", sent, None, {"origin": "shipper"}), ("ecs", {**sent, "message": "b"}, None, {})) == 2


@pytest.mark.parametrize("bad", [None, "x", 5, [], [None], ["a"], [{}], [{"depth": 0, "type": "event"}],
                                 [{"depth": 0, "type": "event", "index": 1, "id": "a"}], [{"depth": 1, "type": "signal", "index": "a", "id": "b"}],
                                 {"depth": 0, "type": "event", "index": {"a": 1}, "id": "b"}])
def test_damaged_alert_documents_are_ordinary_documents(bad):
    doc = kibana("s", ".alerts-security.alerts-default", bad)
    assert alert_origin(doc["_index"], doc["_source"]) is None
    assert len(elastic([doc])[0].poll()) == 1
    assert alert_origin(".alerts-x", None) is None


def test_elastic_alerts_about_alas_alerts_do_not_come_back(alert):
    ctx, docs = alert
    changed = {**copy.deepcopy(docs[0]), "event": {**docs[0]["event"], "kind": "signal"}}     # the signature no longer fits
    doc = hit(".internal.alerts-security.alerts-default-000001", "s1", {
        **changed, "kibana.alert.ancestors": [{"id": "1", "type": "event", "index": "ala-alerts-default-2026.12", "depth": 0}]})
    assert elastic([doc])[0].poll() == []


# ---------------------------------------------------------------------------------------------- own output indexes
def test_a_carelessly_named_output_hides_no_logs(ctx):
    outs = [OutputConfig(name="e", type="elastic", url="https://es.test:9200", index="logs"),
            OutputConfig(name="s", type="splunk_hec", url="https://sp.test:8088", index="main")]
    c, asked = elastic([hit("logs-system-1", "1", LOGON), hit("logs-default-2026.12", "2", LOGON)], outputs=outs)
    assert [r.raw_event_id for r in c.poll()] == ["logs-system-1:1"]
    assert {"prefix": {"_index": "logs-default-"}} in asked[0]["query"]["bool"]["must_not"]
    form = []

    def splunk(req):
        form.append(dict(httpx.QueryParams(req.content.decode())))
        rows = [{"_raw": "Nov 26 10:00:00 web-01 sshd[1]: x", "_time": stamp(), "index": "main", "sourcetype": st, "_cd": f"1:{i}"}
                for i, st in enumerate(("linux_secure", "ala:alert"))]
        return httpx.Response(200, text="\n".join(json.dumps({"result": r}) for r in rows))
    s = build_connector(ConnectorConfig(id="sp", type="splunk", params={"url": "https://sp.test:8089"}), None,
                        transport=httpx.MockTransport(splunk), outputs=outs)
    assert [r.payload["sourcetype"] for r in s.poll()] == ["linux_secure"]
    assert 'NOT index="main"' not in form[0]["search"] and 'NOT sourcetype="ala:alert"' in form[0]["search"]


def test_outputs_made_in_the_console_are_never_read_back(kit):
    """Also for connections that run already, and only for the organisation that owns the output."""
    ctx = kit.ctx
    ctx.store.create_tenant("acme", "Acme")
    static = elastic([])[0]
    acme = elastic([], id="acme-es")[0]
    acme.cfg.tenant = "acme"
    ok(kit.adm.post("/api/v1/integrations", json={"kind": "in.elastic", "name": "logs", "enabled": True, "secrets": {"api_key": "k"},
                                                  "config": {"url": "https://10.0.0.3:9200", "index": "soc-*"}}))
    r = Runner(ctx, [static, acme], integrations=True)
    r.refresh_integrations(force=True)
    dyn = [c for _, c in r.dynamic.values()]
    assert len(dyn) == 1 and dyn[0].exclude == static.exclude == ["ala-alerts"]
    ok(kit.adm.post("/api/v1/integrations", json={"kind": "out.elastic", "name": "alerts", "enabled": False, "secrets": {"api_key": "k"},
                                                  "config": {"url": "https://10.0.0.3:9200", "index": "soc-alerts"}}))
    r.refresh_integrations(force=True)
    assert dyn == [c for _, c in r.dynamic.values()], "the connection goes on where it was"
    assert dyn[0].exclude == static.exclude == ["ala-alerts", "soc-alerts-default-"] and acme.exclude == ["ala-alerts"]


def test_the_name_of_the_excluded_index_is_the_name_alerts_are_written_to(alert):
    from ala.output.writers import BulkWriter
    docs = alert[1]
    for index in ("ala-alerts", "soc", "logs"):
        out = OutputConfig(name="e", type="elastic", url="https://es.test:9200", index=index)
        w = BulkWriter("w", "https://es.test:9200", index)
        assert w.index_for(docs[0]).startswith(tuple(own_output_indexes([out], "default")))
    assert own_output_indexes([OutputConfig(name="e", type="elastic", url="https://es.test:9200", index='x"} rm')]) == ["ala-alerts"]


# =================================================================================== Wazuh applies ALA's rules
FAILED = "Dec 24 10:00:00 web-01 sudo:   eva : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"


def wazuh(rule_id, *, groups=("ala", "sigma"), info=None, log=FAILED, **extra):
    return {"timestamp": stamp(), "id": "1766577600.1", "full_log": log, "agent": {"id": "001", "name": "web-01"},
            "decoder": {"name": "sudo"}, "rule": {"id": "111234", "level": 12, "description": "Something", "groups": list(groups),
                                                  "info": info if info is not None else f"Sigma rule {rule_id}"}, **extra}


@pytest.fixture(scope="module")
def matched(big):
    """A log line that one of ALA's rules matches, and that rule."""
    out = big.engine.normalize.process([RawRecord("default", "s", "syslog", FAILED)])
    ids = [h["rule_id"] for i in out.items for h in i.get("hits", [])]
    if not ids:
        pytest.fail("no rule matches the sample line")
    return ids[0]


def reasons(ctx, doc):
    out = ctx.engine.normalize.process([RawRecord("default", "w", "wazuh", doc)])
    assert len(out.events) == 1
    return out.events[0], [h["rule_id"] for i in out.items for h in i.get("hits", [])]


def test_a_rule_that_alas_wazuh_copy_also_found_counts_once(big, matched):
    ev, ids = reasons(big, wazuh(matched))
    assert matched in ids and not [i for i in ids if i.startswith("wazuh:")] and "external_alert" not in ev["ala"]
    assert ev["event"]["kind"] == "event"


@pytest.mark.parametrize("doc", [
    {"groups": ("syslog", "sudo")}, {"groups": ("ala",)}, {"groups": ("sigma",)}, {"info": ""}, {"info": "Sigma rule"},
    {"info": "Sigma rule not-the-one"}, {"info": ["Sigma rule x"]}, {"info": {"a": 1}}, {"info": "see Sigma rule {id} for more"}])
def test_every_other_wazuh_alert_stays_evidence(big, matched, doc):
    if isinstance(doc.get("info"), str):
        doc = {**doc, "info": doc["info"].replace("{id}", matched)}
    ev, ids = reasons(big, wazuh(matched, **doc))
    assert "wazuh:111234" in ids and matched in ids


def test_wazuh_alerts_ala_cannot_reproduce_stay_evidence(big, matched):
    """The rule matched in the manager, but not in ALA: switched off there, or the line could not be read."""
    ev, ids = reasons(big, wazuh(matched, log="something ALA has no rule for"))
    assert ids == ["wazuh:111234"]


def test_a_log_cannot_claim_to_be_a_known_finding(big, matched):
    """What the log says is under data and full_log; only the manager writes rule.*"""
    doc = wazuh(matched, groups=("syslog",), info="", data={"rule": {"groups": ["ala", "sigma"], "info": f"Sigma rule {matched}"},
                                                            "ala": {"external_alert": {"same_as": matched}}})
    assert "wazuh:111234" in reasons(big, doc)[1]


def test_the_rules_ala_installs_in_wazuh_carry_the_mark_it_looks_for(kit):
    from ala.parsers.platform import _SIGMA_INFO
    kit.deploy(kit.connect("siem.wazuh"), ALL)
    xml = next(v for k, v in kit.world.manager.files.items() if "ala_sigma" in str(k))
    infos = re.findall(r'<info type="text">([^<]*)</info>', xml)
    known = {r.id for r in kit.ctx.active_rules("default")[0]}
    assert infos and all((m := _SIGMA_INFO.fullmatch(i)) and m[1] in known for i in infos)
    assert re.search(r'<group name="ala,sigma,">', xml)


# ============================================================ what ALA creates in a SIEM, and what is there already
def numbers(xml):
    return [int(i) for i in re.findall(r'<rule id="(\d+)"', xml)]


def test_wazuh_rule_numbers_never_meet(kit):
    by_hand = numbers((ROOT / "integrations/wazuh/ala_rules.xml").read_text(encoding="utf-8"))
    rid = kit.connect("siem.wazuh", first_rule_id=min(by_hand) - 1)            # the worst choice somebody can make
    kit.deploy(rid, ALL)
    files = {str(k): numbers(v) for k, v in kit.world.manager.files.items() if "rules" in str(k)}
    assert len([f for f in files if "ala" in f]) == 2
    every = [n for v in files.values() for n in v]
    assert len(every) == len(set(every)), [n for n, c in collections.Counter(every).items() if c > 1]
    assert not set(by_hand) & {n for f, v in files.items() if "ala_sigma" in f for n in v}
    assert by_hand and max(by_hand) < 111000


def test_wazuh_numbers_stay_apart_when_they_run_short(kit):
    from ala.siem.opensearch import LAST_RULE_ID
    a = kit.ctx.siem.adapter("default", kit.connect("siem.wazuh"))[1]
    a.first_id = LAST_RULE_ID - 20
    taken = {a.first_id + i for i in range(0, 20, 2)}
    wanted = [(f"rule-{i}", 0) for i in range(10)]
    kept = {("rule-3", 0): a.first_id + 1}
    got = a._assign(wanted, taken, kept)
    assert set(got) == set(wanted) and len(set(got.values())) == 10 and not set(got.values()) & taken
    assert got["rule-3", 0] == a.first_id + 1 and max(got.values()) < LAST_RULE_ID
    with pytest.raises(SiemError, match="no free rule numbers"):
        a._assign([*wanted, ("one-more", 0)], taken, kept)


@pytest.mark.parametrize("kind", KINDS)
def test_two_organisations_and_the_hand_installed_content_live_side_by_side(kit, kind):
    row = kit.ctx.store.get_integration("default", kit.connect(kind))
    keys = {}
    for tenant in ("default", "acme", "acme-2"):
        a = kit.ctx.siem.build(kind, row["config"], kit.ctx.integrations.secrets(row), tenant)
        r = a.render(Choice(dashboards=tuple(ALL["dashboards"])), lambda f: ([], [], 0))
        keys[tenant] = {o.key for o in r.objects}
        assert len(keys[tenant]) == len(r.objects)
        a.close()
    for a, b in (("default", "acme"), ("acme", "acme-2"), ("default", "acme-2")):
        assert keys[a] & keys[b] <= set(SHARED), (a, b)
    by_hand = {json.loads(line).get("id") for line in (ROOT / "integrations/elastic/kibana-saved-objects.ndjson").read_text(encoding="utf-8").splitlines()}
    by_hand |= set(re.findall(r"^\[(.+)\]$", (ROOT / "integrations/splunk/ala/default/savedsearches.conf").read_text(encoding="utf-8"), re.M))
    by_hand |= {p.stem for p in (ROOT / "integrations/splunk/ala/default/data/ui/views").glob("*.xml")}
    names = {k.partition("/")[2] for v in keys.values() for k in v - set(SHARED)}
    assert len(by_hand) >= 8 and not by_hand & names


def test_the_preview_says_when_the_splunk_app_already_alerts(kit):
    rid = kit.connect("siem.splunk")
    assert "reported twice" not in " ".join(kit.plan(rid, ALL)["notes"])
    kit.world.splunk.apps["ala"] = {"ALA - High and critical incidents": {"is_scheduled": "1", "disabled": "0"},
                                    "ALA - Critical detections": {"is_scheduled": "1", "disabled": "1"}}
    notes = " ".join(kit.plan(rid, ALL)["notes"])
    assert "ALA - High and critical incidents" in notes and "ALA - Critical detections" not in notes and "reported twice" in notes
    assert "reported twice" not in " ".join(kit.plan(rid, {"dashboards": ["overview"], "alerts": False})["notes"])
    kit.world.splunk.apps["ala"]["ALA - High and critical incidents"]["disabled"] = "1"
    assert "reported twice" not in " ".join(kit.plan(rid, ALL)["notes"])


def test_the_searches_the_note_speaks_of_exist():
    from ala.siem.splunk import BY_HAND
    conf = (ROOT / "integrations/splunk/ala/default/savedsearches.conf").read_text(encoding="utf-8")
    for name in BY_HAND:
        assert re.search(rf"^\[{re.escape(name)}\]\n(?:(?!^\[).*\n)*?enableSched = 1", conf, re.M), name


@pytest.mark.parametrize("kind", KINDS)
def test_a_rule_switched_off_in_ala_is_not_given_to_the_siem(kit, kind):
    rid = kit.connect(kind)

    def written():
        return set(re.findall(r"Sigma rule ([A-Za-z0-9_-]+)", json.dumps(
            kit.ctx.siem.plan("default", rid, Choice(**ALL))["_write"], default=str)))
    before = written()
    off = sorted(before)[0]
    ok(kit.adm.post(f"/api/v1/rules/{off}/disable", json={"reason": "noise"}))
    after = written()
    assert len(before) > 3 and off not in after and before - {off} <= after


# ================================================================================================= settings
def test_connections_have_one_meaning_each():
    labels = collections.Counter((k.group, k.label) for k in INTEGRATIONS.values())
    assert max(labels.values()) == 1, labels.most_common(3)
    assert {k for k in INTEGRATIONS if k.startswith("siem.")} == set(KINDS)


def test_every_connection_that_reads_has_a_connector_of_its_own():
    kinds = [k for k in INTEGRATIONS if k.startswith("in.")]
    assert len(kinds) >= 12
    for k in kinds:
        try:
            build_connector(ConnectorConfig(id="c", type=k[3:], params={"url": "https://x.test"}), None)
        except ValueError as exc:
            assert "unknown connector type" not in str(exc), k
        except (KeyError, NotALog, TypeError):
            pass                                        # the settings are missing, the connector is there
