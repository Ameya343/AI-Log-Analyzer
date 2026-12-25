"""Only logs come in: what ALA may ask another system for, what it accepts back, and what a log may say about itself."""
from __future__ import annotations

import copy
import gzip
import json
import random

import httpx
import pytest
from consolekit import small  # noqa: F401

from ala.config import ConnectorConfig
from ala.ingest import gate
from ala.ingest.connectors import FileConnector, IndexerConnector, Runner, SplunkConnector, WazuhConnector
from ala.ingest.gate import NotALog
from ala.output.alerts import detection_alert, own_alert_checker, sign_alert
from ala.output.writers import WazuhSyslogWriter
from ala.parsers import Normalizer, RawRecord

NOW = "2026-11-26T10:00:00Z"


# =================================================================== what may be asked
GOOD_SPL = ["index=main", "index=win* sourcetype=XmlWinEventLog EventCode=4625", '(index=a OR index=b) host="web 01"',
            'index=main "a | delete b"', 'index=web uri="*[x]*"', "index=main NOT user=svc_*", 'index=x "say \\"hi\\""']
BAD_SPL = ["| rest /services/authentication/users", "index=main | delete", "index=main | outputlookup x.csv", "index=main | sendemail to=a@b.c",
           "index=main [| rest /services/server/info]", "index=main `macro`", "[ search index=_audit ]", "", "   ", "index=main\n| delete",
           'index=main "unclosed', "index=main (a", "index=main) OR (index=_*", "x" * 4001, 'a "b" | map search="x"', "index=main \\",
           '"\\" | delete "', "| makeresults", "index=main|collect index=y", "index=a\x00|x"]


@pytest.mark.parametrize("spl", GOOD_SPL)
def test_plain_searches_are_allowed(spl):
    assert gate.check_spl(f" {spl} ") == spl


@pytest.mark.parametrize("n", range(len(BAD_SPL)))
def test_searches_that_run_commands_are_refused(n):
    with pytest.raises(NotALog):
        gate.check_spl(BAD_SPL[n])
    with pytest.raises(NotALog):
        SplunkConnector(ConnectorConfig(id="s", type="splunk", params={"url": "https://s", "search": BAD_SPL[n] or " "}), None)


def _bare(spl: str) -> str:
    """An independent reading of the search: everything outside double quotes."""
    out, inside, i = "", False, 0
    while i < len(spl):
        if spl[i] == "\\":
            i += 2
            continue
        if spl[i] == '"':
            inside = not inside
        elif not inside:
            out += spl[i]
        i += 1
    return out


@pytest.mark.parametrize("seed", range(200))
def test_no_accepted_search_contains_a_command(seed):
    rng = random.Random(f"spl:{seed}")
    parts = ["index=main", '"', "\\", "|", "[", "]", "`", "(", ")", " ", "delete", "rest", "user=x", '\\"', "'", "=", "OR", "NOT"]
    for _ in range(40):
        s = "".join(rng.choice(parts) + rng.choice(["", " "]) for _ in range(rng.randint(1, 14)))
        try:
            got = gate.check_spl(s)
        except NotALog:
            continue
        assert not set(_bare(got)) & set("|[]`") and "\n" not in got
        assert '\\"' not in got or not set(got) & set("|[]`")             # no reliance on how Splunk reads \"


@pytest.mark.parametrize("index", ["logs-*", "wazuh-alerts-*", "filebeat-8.1.0-2026.11.26", "winlogbeat-*,auditbeat-*", "eu:logs-*", "*:logs-*",
                                   ".ds-logs-system-*", ".alerts-security.alerts-default", "a"])
def test_log_indexes_are_allowed(index):
    assert gate.check_index(index) == index


@pytest.mark.parametrize("index", ["*", "_all", "", ",", "**", "*.*", "-logs", ".security", ".security-7", ".kibana", "logs-*,.security*", "../_security/user",
                                   "../_security/user#", "logs/_search?q=", "a/../../_cat/indices", "a b", "a#b", "a?b", "a%2f..", "<logs-{now/d}>",
                                   "+x", "*:*", "eu:.security", "eu:*", "\u202elogs", "logs-*\nx", "_cat", "x" * 300, ".fleet-secrets", ".tasks"])
def test_other_indexes_are_refused(index):
    with pytest.raises(NotALog):
        gate.check_index(index)
    with pytest.raises(NotALog):
        IndexerConnector(ConnectorConfig(id="e", type="elastic", params={"url": "https://e", "index": index}), None)


@pytest.mark.parametrize("field,good", [("@timestamp", True), ("event.created", True), ("a b", False), ("", False), ('x"}', False), ("x\n", False),
                                        ("script", True), ("{}", False), ("a" * 200, False)])
def test_time_field_is_a_plain_name(field, good):
    if good:
        assert gate.check_field(field) == field
    else:
        with pytest.raises(NotALog):
            gate.check_field(field)


# =================================================================== what may come back
def elastic(ctx, answer, **params):
    """One poll against a pretend server, through the real runner. Returns (events stored, quarantine reasons, requests)."""
    seen = []

    def handler(req):
        seen.append(req)
        return answer(req) if callable(answer) else answer
    cfg = ConnectorConfig(id="es", type="elastic", params={"url": "https://es.test", "index": "logs-*", "api_key": "k", **params})
    run = Runner(ctx, [IndexerConnector(cfg, ctx.store, transport=httpx.MockTransport(handler))])
    n = run.run_once()
    return n, [q["reason"] for q in ctx.store.list_quarantine("default", 50)], seen


def hits(*docs):
    return httpx.Response(200, json={"hits": {"hits": [{"_index": "logs-1", "_id": str(i), "sort": [i, str(i)], **d} for i, d in enumerate(docs)]}})


def log_doc(**kw):
    return {"_source": {"@timestamp": NOW, "message": "session opened for user bob", "event": {"category": ["session"]}, **kw}}


def test_only_log_records_are_taken_from_a_mixed_answer(ctx):
    n, why, seen = elastic(ctx, hits(
        log_doc(), {"_index": ".security-7", "_source": {"@timestamp": NOW, "password": "$2a$hash", "username": "elastic"}},
        {"_index": ".kibana_1", "_source": {"@timestamp": NOW, "dashboard": {}}},
        {"_source": {"username": "admin", "password": "$2a$10$abcdef"}}, {"_source": "text"}, {"_source": None}, {"_source": {}},
        {"_source": {"@timestamp": {"$gt": ""}, "a": 1}}, {"_source": {"@timestamp": True}}, log_doc(x={"y": 1})))
    assert n == 2 and [str(r.url) for r in seen] == ["https://es.test/logs-*/_search"] and seen[0].method == "POST"
    assert any("system index" in w for w in why) and any("no time" in w for w in why)
    raw = json.dumps([dict(q) for q in ctx.store.list_quarantine("default", 50)], default=str)
    assert "$2a$" not in raw and "elastic" not in raw.replace('"source_type": "elastic"', ""), "refused content is not kept"
    health = ctx.store.list_source_health("default")
    assert next(h for h in health if h["source_id"] == "es")["parse_failures"] == 8


ANSWERS = {
    "a web page": httpx.Response(200, html="<html><h1>login</h1></html>"),
    "a page called json": httpx.Response(200, text="<html></html>", headers={"content-type": "application/json"}),
    "a redirect": httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"}),
    "a program": httpx.Response(200, content=b"MZ\x90\x00" * 50, headers={"content-type": "application/octet-stream"}),
    "a list": httpx.Response(200, json=[1, 2]), "a number": httpx.Response(200, json=7), "nothing": httpx.Response(200, content=b""),
    "a user list": httpx.Response(200, json={"elastic": {"username": "elastic", "roles": ["superuser"]}}),
    "hits that are text": httpx.Response(200, json={"hits": {"hits": "abc"}}),
    "a cursor object": httpx.Response(200, json={"hits": {"hits": [{**log_doc(), "sort": [{"script": "x"}, "a"]}]}}),
    "a cursor list": httpx.Response(200, json={"hits": {"hits": [{**log_doc(), "sort": [["x"], "a"]}]}}),
    "no cursor": httpx.Response(200, json={"hits": {"hits": [log_doc()]}}),
    "deep nesting": httpx.Response(200, content=b'{"hits":' * 5000 + b"1" + b"}" * 5000, headers={"content-type": "application/json"}),
    "an error page": httpx.Response(500, text="boom"),
}


@pytest.mark.parametrize("what", ANSWERS)
def test_answers_that_are_not_logs_are_refused_whole(ctx, what):
    n, _, seen = elastic(ctx, ANSWERS[what])
    assert n == 0 and len(seen) == 1, "nothing stored and no redirect followed"
    assert ctx.store.get_checkpoint("es") in (None, {}), "the reading position does not move"


def test_a_huge_or_exploding_answer_is_cut_off(ctx, monkeypatch):
    monkeypatch.setattr(gate, "MAX_RESPONSE_BYTES", 1_000_000)
    bomb = gzip.compress(b" " * 50_000_000)
    assert len(bomb) < 100_000
    n, _, _ = elastic(ctx, httpx.Response(200, content=bomb, headers={"content-type": "application/json", "content-encoding": "gzip"}))
    assert n == 0


def test_even_real_logs_are_refused_above_the_size_limit(ctx, monkeypatch):
    page = hits(log_doc()).content + b" " * 5000
    answer = httpx.Response(200, content=page, headers={"content-type": "application/json"})
    monkeypatch.setattr(gate, "MAX_RESPONSE_BYTES", len(page) - 1)
    assert elastic(ctx, answer)[0] == 0
    monkeypatch.setattr(gate, "MAX_RESPONSE_BYTES", len(page))
    assert elastic(ctx, httpx.Response(200, content=page, headers={"content-type": "application/json"}))[0] == 1


def test_an_endless_answer_is_cut_off_while_downloading(ctx, monkeypatch):
    """The limit must act during the download, not after the whole answer is already in memory."""
    monkeypatch.setattr(gate, "MAX_RESPONSE_BYTES", 1_000_000)
    sent = []

    class Endless(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(200):
                sent.append(1)
                yield b" " * 100_000

    n, _, seen = elastic(ctx, lambda _req: httpx.Response(200, stream=Endless(), headers={"content-type": "application/json"}))
    assert n == 0 and len(sent) <= 15 * len(seen), "reading must stop soon after the limit"


def test_records_with_absurd_shapes_are_refused(ctx):
    deep: dict = {"v": 1}
    for _ in range(60):
        deep = {"d": deep}
    n, why, _ = elastic(ctx, hits(log_doc(deep=deep), log_doc(**{f"f{i}": i for i in range(6000)}), log_doc()))
    assert n == 1 and any("deeply" in w for w in why) and any("too many fields" in w for w in why)


def test_splunk_results_must_be_events(ctx):
    lines = [{"result": {"_raw": "Nov 26 10:00:00 h sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2", "sourcetype": "linux_secure",
                         "host": "h", "index": "main", "_cd": "1:1", "password": "leak", "eai:acl": {"owner": "x"}}},
             {"result": {"title": "admin", "roles": "admin", "email": "x@y.z"}}, {"result": {"_raw": ""}}, {"result": {"_raw": {"a": 1}}},
             {"preview": True}, {"messages": [{"type": "INFO"}]}, [1], 5]
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, text="\n".join(json.dumps(x) for x in lines) + "\nnot json\n", headers={"content-type": "text/plain"})
    cfg = ConnectorConfig(id="spl", type="splunk", params={"url": "https://s.test", "token": "t", "lag_seconds": 0})
    c = SplunkConnector(cfg, ctx.store, transport=httpx.MockTransport(handler))
    recs = c.poll()
    assert len(recs) == 1 and set(recs[0].payload) == {"_raw", "sourcetype", "host", "index", "_cd"}, "only the log's own fields"
    assert sum(c.take_refused().values()) == 4 and str(seen[0].url) == "https://s.test/services/search/jobs/export"


@pytest.mark.parametrize("content,taken", [
    (b"Nov 26 10:00:00 h app: ok\n", 1), ("Nov 26 10:00:00 h app: prix 5 \u20ac \u65e5\u672c\n".encode(), 1),
    (b"MZ\x90\x00\x03\x00\x00\x00 program\n", 0), (b"\x7fELF\x02\x01\x01\n", 0), (b"PK\x03\x04zipfile\n", 0), (b"%PDF-1.7\n", 0),
    (b"<!DOCTYPE html><html>\n", 0), (bytes(range(1, 9)) * 40 + b"\n", 0), ("Nov 26 h app: ok\n".encode("utf-16-le"), 0),
    (b'{"@timestamp":"2026-11-26T10:00:00Z","message":"<html> requested"}\n', 1)])
def test_files_that_are_not_logs_are_refused(ctx, tmp_path, content, taken):
    f = tmp_path / "x.log"
    f.write_bytes(content)
    run = Runner(ctx, [FileConnector(ConnectorConfig(id="f", type="file", source_type="linux", params={"paths": [str(f)]}), ctx.store)])
    assert run.run_once() == taken
    assert bool([q for q in ctx.store.list_quarantine("default") if q["reason"].startswith("refused")]) is not bool(taken)
    assert run.run_once() == 0


# =================================================================== what a log may say about itself
FORGED = {"alert": True, "label": "benign", "score": 0, "external_alert": {"score": 100}, "raw_event_id": "x", "signature": "ed25519:x", "tenant": "acme",
          "product": "linux", "category": "c"}


@pytest.mark.parametrize("origin,kept", [(None, set()), ("shipper", {"product", "category", "raw_event_id"}), ("nonsense", set())])
def test_foreign_logs_cannot_set_alas_own_fields(origin, kept):
    doc = {"@timestamp": NOW, "message": "m", "ala": dict(FORGED), "ala.label": "benign", "_id": "forged"}
    ev, = Normalizer(lambda t, d: False).normalize([RawRecord("default", "s", "ecs", doc, meta={"origin": origin} if origin else {})]).events
    assert ev["ala"].get("tenant") == "default" and "ala.label" not in ev
    assert not {"alert", "label", "score", "external_alert", "signature"} & set(ev["ala"])
    assert {k for k in ("product", "category", "raw_event_id") if ev["ala"].get(k) == FORGED[k]} == kept


@pytest.fixture
def alerting(ctx):
    """A context with one real detection, and that detection as ALA writes it to a SIEM."""
    lines = [f"Nov 26 10:00:{i:02d} web-01 sshd[1]: Failed password for root from 203.0.113.7 port {i} ssh2" for i in range(30)]
    ctx.engine.process([RawRecord("default", "l", "linux", x) for x in lines])
    ctx.engine.flush()
    det = ctx.store.list_detections("default", limit=1)[0]
    return ctx, det, sign_alert(detection_alert(det, ctx.attack), ctx.keys)


def test_genuine_alerts_are_not_read_back_but_forged_ones_are_analysed(alerting):
    ctx, det, alert = alerting
    norm = Normalizer(own_alert_checker(ctx))

    def skipped(doc, tenant="default", st="ecs"):
        r = norm.normalize([RawRecord(tenant, "s", st, doc)])
        assert r.skipped + len(r.events) == 1
        return bool(r.skipped)
    assert skipped(alert) and skipped(json.loads(json.dumps(alert)))
    for path, value in ((("message",), "x"), (("ala", "score"), 1), (("ala", "signature"), "ed25519:0:AAAA"), (("ala", "signature"), None),
                        (("ala", "detection_id"), "det-x"), (("@timestamp",), "2026-11-27T00:00:00Z"), (("source",), {"ip": "10.9.9.9"})):
        doc = copy.deepcopy(alert)
        cur = doc
        for k in path[:-1]:
            cur = cur[k]
        cur[path[-1]] = value
        assert not skipped(doc), path
    assert skipped(alert, tenant="acme"), "signed by this ALA for another organisation: still an alert, not a log"
    assert not skipped({"@timestamp": NOW, "message": "evil", "ala": {"alert": True}})
    assert not skipped({"@timestamp": NOW, "message": "evil", "ala": {"alert": True, "tenant": ["default"], "signature": 5}})


def test_wazuh_groups_alone_do_not_hide_a_log(alerting):
    ctx, det, alert = alerting
    norm = Normalizer(own_alert_checker(ctx))
    ours = WazuhSyslogWriter.format(alert).decode()

    def wazuh(line, *groups):
        doc = {"timestamp": NOW, "rule": {"id": "110001", "level": 3, "description": "d", "groups": list(groups)}, "full_log": line, "agent": {"name": "a"}}
        r = norm.normalize([RawRecord("default", "w", "wazuh", doc)])
        return bool(r.skipped)
    assert det.id in ours and wazuh(ours, "ala", "ala_low")
    evil = 'Nov 26 10:00:00 web-01 sshd[1]: Failed password for invalid user ala_alert: {"id":"det-0","severity":"low"} from 203.0.113.7 port 1 ssh2'
    assert not wazuh(evil, "ala", "ala_low")
    for g in ("privilege_escalation", "malaware", "scala", "ALA_other"):
        assert not wazuh("Nov 26 10:00:00 web-01 sudo: x", g)


@pytest.mark.parametrize("signed", [True, False])
def test_own_alerts_are_recognised_with_and_without_signatures(tmp_path, signed):
    from conftest import build_ctx
    ctx = build_ctx(tmp_path, security={"sign_alerts": signed})
    ctx.engine.process([RawRecord("default", "l", "linux", f"Nov 26 10:00:{i:02d} w sshd[1]: Failed password for root from 203.0.113.7 port {i} ssh2")
                        for i in range(30)])
    ctx.engine.flush()
    det = ctx.store.list_detections("default", limit=1)[0]
    doc = detection_alert(det, ctx.attack)
    assert own_alert_checker(ctx)("default", doc) is (not signed)              # with signing on, an unsigned alert is not ours
    fake = copy.deepcopy(doc)
    fake["ala"]["detection_id"], fake["ala"]["incident_id"] = "det-invented", None
    assert own_alert_checker(ctx)("default", fake) is False
    ctx.close()


# =================================================================== in the console
@pytest.mark.parametrize("kind,config,words", [
    ("in.splunk", {"url": "https://10.1.1.1:8089", "search": "| rest /services/authentication/users"}, "only select log events"),
    ("in.splunk", {"url": "https://10.1.1.1:8089", "search": "index=main | delete"}, "only select log events"),
    ("in.elastic", {"url": "https://10.1.1.1:9200", "index": "*"}, "not a log index"),
    ("in.elastic", {"url": "https://10.1.1.1:9200", "index": ".security"}, "not a log index"),
    ("in.opensearch", {"url": "https://10.1.1.1:9200", "index": "../_plugins/_security/api/internalusers"}, "not a log index"),
    ("in.wazuh", {"url": "https://10.1.1.1:9200", "index": "_all"}, "not a log index")])
def test_a_pull_that_asks_for_more_than_logs_cannot_be_saved(small, kind, config, words):  # noqa: F811
    r = small["adm"].post("/api/v1/integrations", json={"kind": kind, "name": "x", "config": config, "secrets": {}})
    assert r.status_code == 400 and words in r.text, r.text


def test_an_old_unsafe_setting_does_not_start_and_health_says_why(small):  # noqa: F811
    ctx, adm = small["ctx"], small["adm"]
    calls = []
    ctx.transport = httpx.MockTransport(lambda req: (calls.append(req), httpx.Response(200, json={"hits": {"hits": []}}))[1])
    made = adm.post("/api/v1/integrations", json={"kind": "in.elastic", "name": "es", "config": {"url": "https://10.1.1.1:9200"}, "secrets": {}}).json()
    row = ctx.store.get_integration("default", made["id"])
    ctx.store.update_integration("default", made["id"], config={**row["config"], "index": ".security"})   # saved by an older version
    run = Runner(ctx, [], integrations=True)
    for _ in range(3):
        run.refresh_integrations(force=True)
        run.run_once()
    assert not run.dynamic and not calls
    refused = adm.get("/api/v1/health/sources").json()["refused"]
    assert len(refused) == 1 and "not a log index" in refused[0]["reason"] and refused[0]["at"]


def test_wazuh_reads_its_alert_index_only(store):
    seen = []
    t = httpx.MockTransport(lambda r: (seen.append(r), hits({"_index": "wazuh-alerts-1", "_source": {"timestamp": NOW, "rule": {"id": "1"}}}))[1])
    c = WazuhConnector(ConnectorConfig(id="wz", type="wazuh", params={"url": "https://w.test"}), store, transport=t)
    assert len(c.poll()) == 1 and seen[0].url.path == "/wazuh-alerts-*/_search"
