"""Why an alert was raised, in words: the strongest rule names the alert and its reason, and of a long list only what was
found is said."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import numpy as np
import pytest
import yaml
from conftest import build_ctx

from ala.detect.ml import ModelSet
from ala.detect.patterns import save_custom_rule
from ala.detect.sigma.rule import build_rule
from ala.explain.builder import (MEASURES, build_explanation, describe_condition, describe_correlation, incident_explanation,
                                 merge_explanations, rule_reason, span, strength)
from ala.explain.features_text import AT_ZERO, FEATURES, TRUE_FROM, phrase
from ala.parsers.base import RawRecord

NODE = shutil.which("node")
SRC = Path(__file__).resolve().parents[1] / "src/ala"
APP = SRC / "ui/app.js"


def conditions(detection: str, ev: dict) -> list[dict]:
    return build_rule(yaml.safe_load(f"title: x\nid: x\nlogsource: {{product: x}}\ndetection: {detection}")).explain(ev)


@pytest.mark.parametrize("detection,ev,found,text", [
    ("{s: {user_agent.original|contains: [Nikto/, sqlmap/, Nmap]}, condition: s}", {"user_agent": {"original": "Mozilla (Nmap engine)"}},
     ["Nmap"], "user_agent.original contains Nmap (saw Mozilla (Nmap engine))"),
    ("{s: ['.git/', '.svn/', 'or 1=1'], condition: s}", {"message": "GET /.git/config"}, [".git/"], "the line contains .git/"),
    ("{s: [a1, b2, c3], condition: s}", {"message": "a1 and c3"}, ["a1", "c3"], "the line contains [a1, c3]"),
    ("{s: ['only one'], condition: s}", {"message": "only one"}, None, "the line contains only one"),
    ("{s: {process.name|endswith: [.scr, .pif]}, condition: s}", {"process": {"name": "X.PIF"}}, [".pif"], "process.name ends with .pif (saw X.PIF)"),
    ("{s: {process.command_line|contains|all: [' -enc ', bypass]}, condition: s}", {"process": {"command_line": "p -enc x bypass"}},
     None, "process.command_line contains all [ -enc , bypass] (saw p -enc x bypass)"),
    ("{s: {url.path|re: ['^/b', '^/(admin|manage)']}, condition: s}", {"url": {"path": "/admin/users"}}, ["^/(admin|manage)"], "url.path is /admin/users"),
    ("{s: {source.ip|cidr: [10.0.0.0/8, 203.0.113.0/24]}, condition: s}", {"source": {"ip": "203.0.113.7"}},
     ["203.0.113.0/24"], "source.ip is in 203.0.113.0/24 (saw 203.0.113.7)"),
    ("{s: {http.response.status_code: [401, 403]}, condition: s}", {"http": {"response": {"status_code": 403}}}, [403], "http.response.status_code is 403"),
    ("{s: {source.port|gte: 1024}, condition: s}", {"source": {"port": 5000}}, None, "source.port >= 1024 (saw 5000)"),
])
def test_a_condition_says_what_was_found(detection, ev, found, text):
    (c,) = conditions(detection, ev)
    assert c.get("found") == found and describe_condition(c) == text


def test_the_short_names_of_web_logs_are_written_out():
    ev = {"url": {"path": "/admin/users"}, "http": {"request": {"method": "GET"}, "response": {"status_code": 200}}}
    rule = build_rule(yaml.safe_load("title: List read\nid: x\nlogsource: {category: webserver}\n"
                                     "detection: {s: {cs-method: GET, sc-status: 200, cs-uri-stem|re: '^/admin'}, condition: s}"))
    r = rule_reason({"title": "List read", "conditions": rule.explain(ev)})
    assert r["text"] == "List read: request method is GET; status code is 200; page is /admin/users"
    assert [c["field"] for c in r["conditions"]] == ["cs-method", "sc-status", "cs-uri-stem"], "the rule's own names stay in the alert"
    assert "label" not in rule_reason({"title": "x", "conditions": [{"field": "CommandLine", "op": "equals", "actual": "x"}]})["conditions"][0]


def measured(field, op, expected, actual):
    return {"selection": "analytic", "field": field, "op": op, "expected": expected, "actual": actual}


@pytest.mark.parametrize("condition,text", [
    (measured("failed_logins_src_5m", ">=", 5, 16), "failed sign-ins from this address in 5 minutes: 16 (limit 5)"),
    (measured("beacon_score", ">=", 0.85, 0.99), "regularity of the connections (1 = like a clock): 0.99 (limit 0.85)"),
    (measured("bytes_out_to_dst_1h", ">=", 104857600, 262144000), "data sent there in 1 hour: 250.0 MB (limit 100.0 MB)"),
    (measured("travel_speed_kmh", ">=", 900.0, 9480), "speed needed between the two places in km/h: 9480 (limit 900)"),
    (measured("event.outcome", "equals", "success", "success"), "event.outcome is success"),
    (measured("countries", "changed", "IN", "RU"), "country changed from IN to RU"),
    (measured("source.geo.country_iso_code", "not in baseline", ["IN", "US"], "RU"), "country RU is new (known: [IN, US])"),
    (measured("source.geo.country_iso_code", "not in baseline", [], "RU"), "country RU is new"),
    (measured("ttl_anomaly", "equals", 1, 1), "unusually short lifetime of the answer"),
    (measured("ttl_anomaly", "equals", 1, 0), "the answer has a normal lifetime"),
    (measured("process.command_line", "observed", None, "whoami /all"), "process.command_line: whoami /all"),
    (measured("destination.ip", "in threat intel", "abuse-ch", "198.51.100.23"), "destination.ip 198.51.100.23 is on a threat-intelligence list (abuse-ch)"),
    (measured("destination.port", "not standard for ssh", [22], 2222), "destination.port 2222 is not standard for ssh (usual: 22)")])
def test_what_a_behaviour_rule_measured_is_said_in_words(condition, text):
    assert describe_condition(condition) == text
    assert rule_reason({"title": "x", "conditions": [condition]})["conditions"][0]["text"] == text       # the console shows this one


def test_of_a_long_value_only_the_part_around_the_find_is_shown():
    record = {"Id": "7", "Padding": "x" * 900, "Subject": "Your Invoice 4711", "More": "y" * 900}
    c = rule_reason({"title": "t", "conditions": [{"field": "ala.native", "op": "contains", "expected": ["payment", "invoice"], "actual": record}]})
    seen = c["conditions"][0]["actual"]
    assert "Your Invoice 4711" in seen and seen.startswith("…") and seen.endswith("…") and len(seen) == 202 and seen in c["text"]
    long = "powershell -enc " + "A" * 3000
    seen = rule_reason({"title": "t", "conditions": [{"field": "CommandLine", "op": "contains", "expected": "-enc", "actual": long}]})["conditions"][0]["actual"]
    assert seen == long[:200] + "…"
    for short in ("whoami", 4625, ["a", "b"], None, {"a": 1}, True):
        kept = rule_reason({"title": "t", "conditions": [{"field": "f", "op": "equals", "expected": short, "actual": short}]})
        assert kept["conditions"][0]["actual"] == short


def test_no_behaviour_rule_shows_an_internal_name():
    used = set(re.findall(r'_cond\("([^"]+)"', (SRC / "features/families.py").read_text(encoding="utf-8")))
    assert len(used) > 20
    plain = {"protocol", "connections"}                    # names from the log (user.name) have a dot
    assert {f for f in used if "." not in f} <= set(MEASURES) | plain


@pytest.mark.parametrize("name", [n for n, f in FEATURES.items() if "{v:.0f}" in f[1]])
def test_one_and_many(name):
    ctx = {"src_ip": "a", "user": "b", "client": "c", "domain": "d", "dst": "e", "port": 1, "identity": "f"}
    one, many = phrase(name, 1.0, True, ctx), phrase(name, 3.0, True, ctx)
    assert "1 different" not in one and not re.search(r"\b1 (?:failed |logon |non-existent |NXDOMAIN |DNS |API )*[a-z]*[^s]s\b", one), one
    assert re.search(r"\b3 (?:different |failed |logon |non-existent |NXDOMAIN |DNS |API )*[a-z]+s\b", many), many
    assert "?" not in one + many and "{" not in one + many


CTX = {n: n for n in ("src_ip", "user", "country", "host", "logon_type", "parent", "child", "chain", "domain", "qname", "client",
                      "dst", "dst_name", "protocol", "identity", "api", "region", "dormant_days")} | {"port": 4444, "bytes_out_1h": 5000}


VERB = re.compile(r"\b(is|are|was|were|has|had|came|got|made|used|sits|ran|runs|started|starts|tried|targeted|looked|logged|logs|contacted|"
                  r"failed|succeeded|happened|imply|points|never|repeat|show|shows|sent|went|changes|does|did|downloads|looks?|differs?)\b")


@pytest.mark.parametrize("name", FEATURES)
def test_a_sentence_says_what_the_value_says(name):
    """The effect on the score used to choose the sentence. A remote logon that spoke against an alert then read "it was not a
    remote interactive logon", and a host that had sent nothing "sent a lot of data"."""
    _, high, low, kind = FEATURES[name]
    if name in TRUE_FROM or kind == "flag":
        limit = TRUE_FROM.get(name, 0.5)
        above, below = ({phrase(name, v, raises, CTX) for v in (limit, limit * 1.9) for raises in (True, False)},
                        {phrase(name, v, raises, CTX) for v in (limit * 0.02, limit * 0.98) for raises in (True, False)})
        if name == "source_is_known_vpn_range":             # its first sentence describes a no
            above, below = below, above
        assert not above & below and len(below) == 1 and len(above) == (2 if "{v" in high else 1)
        assert below == {low.format_map(CTX)}
        nothing = {phrase(name, 0.0, raises, CTX) for raises in (True, False)}
        assert nothing == ({AT_ZERO[name].format_map(CTX)} if name in AT_ZERO else {high} if name == "source_is_known_vpn_range" else below)
        texts = above | below | nothing
    else:                                                   # these say the number, so they are true either way
        few, many = (0.3, 0.8) if kind == "ratio" else (2.0, 40.0)
        shown = {v: f"{v * 100:.0f}%" if kind == "ratio" else f"{v:.0f}" for v in (few, many)}
        texts = {phrase(name, v, raises, CTX) for v in (few, many) for raises in (True, False)}
        assert all(shown[v] in phrase(name, v, raises, CTX) for v in (few, many) for raises in (True, False))
        assert "only" in phrase(name, few, False, CTX) and "only" not in phrase(name, few, True, CTX)
        assert "only" not in phrase(name, many, False, CTX)
        nothing = {phrase(name, 0.0, raises, CTX) for raises in (True, False)}
        assert len(nothing) == 1 and not re.search(r"only|\b0\b", *nothing), nothing
        texts |= nothing
    assert not [t for t in texts if "?" in t or "{" in t]
    assert not [t for t in texts if not VERB.search(t)], "it follows the word because, so it needs a verb"


def sure_of_everything(family: str, seen: list) -> ModelSet:
    """A model that is certain at the very first event, as a trained one often is."""
    class Sure:
        kind = "classifier"

        def predict_proba(self, X):
            return np.full(len(X), 0.99)

        def explain(self, x):
            seen.append(tuple(x))
            return {"feature_names": self.feature_names, "values": [5.0], "space": "log_odds", "output": 12.0}

    model, models = Sure(), ModelSet()
    model.family = family
    model.feature_names = {"dns_host": ["distinct_nx_domains_host_5m"], "network": ["non_standard_port"]}[family]
    models.set(model, {"model_id": "sure"})
    return models


def zeek(kind: str, i: int, **values) -> RawRecord:
    return RawRecord("default", "sensor", f"zeek_{kind}", json.dumps({
        "ts": 1795000000.0 + i, "uid": f"C{i}", "id.orig_h": "10.0.0.17", "id.orig_p": 5353, "id.resp_h": "10.0.0.53",
        "id.resp_p": 53, "proto": "udp"} | values))


def test_the_reasons_show_the_numbers_of_the_rule(tmp_path, monkeypatch):
    """The alert said "domains that do not exist: 25 (limit 25)" and right after it "looked up 1 non-existent domain"."""
    ctx = build_ctx(tmp_path)
    explained: list[tuple] = []
    models = sure_of_everything("dns_host", explained)
    monkeypatch.setattr(ctx, "models_for", lambda tenant: models)
    ctx.engine.process([zeek("dns", i, query=f"q{i}x{i * 7919 % 9973}k.com", rcode_name="NXDOMAIN") for i in range(40)])
    (det,) = [d for d in ctx.store.list_detections("default", limit=99) if d.title.startswith("Burst of failed lookups")]
    assert "that do not exist: 25 (limit 25)" in det.explanation["summary"]
    assert "10.0.0.17 looked up 25 non-existent domains" in det.explanation["summary"]
    assert len(explained) == 2, "at the first event and when the rule had counted enough, not 40 times"
    ctx.store.close()


def test_a_scan_cannot_ask_for_an_explanation_at_every_step(tmp_path, monkeypatch):
    """Some behaviour rules fire once per destination. Explaining takes time, so it happens at most every five minutes."""
    ctx = build_ctx(tmp_path)
    explained: list[tuple] = []
    models = sure_of_everything("network", explained)
    monkeypatch.setattr(ctx, "models_for", lambda tenant: models)
    ctx.engine.process([zeek("conn", i, **{"id.resp_h": f"198.51.100.{i % 200 + 1}", "id.resp_p": 3000 + i, "proto": "tcp", "service": "ssh",
                                           "conn_state": "SF", "orig_bytes": 100 + i, "resp_bytes": 100}) for i in range(650)])
    (det,) = [d for d in ctx.store.list_detections("default", limit=99) if "ala-an-nonstandard-port" in d.rule_ids]
    assert det.count == 650
    assert len(explained) == 3, "at the start, after 5 and after 10 minutes"
    ctx.store.close()


def test_of_two_equally_sure_results_the_later_one_is_explained():
    """The model was sure at the first failed lookup. The alert said "looked up 1 non-existent domains" beside "saw 25"."""
    def result(output, seen):
        ml = {"explanation": {"feature_names": ["distinct_nx_domains_host_5m"], "values": [5.0], "space": "log_odds", "output": output},
              "features": {"distinct_nx_domains_host_5m": float(seen)}}
        return build_explanation([], ml, ["e"], {"client": "10.0.0.17"})
    assert "looked up 25 non-existent domains" in merge_explanations(result(12.7, 1), result(11.9, 25))["summary"]
    assert "looked up 1 non-existent domain." in merge_explanations(result(3.0, 1), result(-1.0, 25))["summary"], "clearly less sure"
    assert merge_explanations(result(-900.0, 1), result(900.0, 2))["shap"]["output"] == 900.0


def test_an_incident_is_named_after_the_alert_its_text_is_about(tmp_path):
    """Two alerts with the same score: the title took the later one, the text the earlier one."""
    ctx = build_ctx(tmp_path)
    for name, technique in (("first", "t1190"), ("second", "t1083")):
        save_custom_rule(ctx, "default", "adm", f"title: The {name} step\nid: r-{name}\nlogsource: {{product: generic}}\n"
                         f"tags: [attack.{technique}]\ndetection: {{s: [{name}-word], condition: s}}\nlevel: high\n", "enabled")
    line = '{{"@timestamp":"2026-12-25T09:{}:00Z","ip":"203.0.113.66","msg":"{}-word"}}'
    ctx.engine.process([RawRecord("default", "app", "generic", line.format(m, w)) for m, w in (("00", "first"), ("40", "second"))])
    (inc,) = ctx.store.list_incidents("default", limit=9)
    dets = {d.id: d for d in ctx.store.list_detections("default", limit=9)}
    assert sorted(d.title for d in dets.values()) == ["The first step", "The second step"] and len({d.score for d in dets.values()}) == 1
    assert inc.title == "The second step (+1 related detection)"
    assert "Most significant step: The second step on 203.0.113.66" in inc.summary
    assert dets[inc.explanation["top_contributing_detection"]].title == "The second step"
    assert incident_explanation([], [], {})["summary"] == ""
    ctx.store.close()


@pytest.mark.parametrize("counted,text", [
    ({"kind": "event_count", "metric": 10, "window_seconds": 300, "group": {"c-ip": "203.0.113.9"}, "steps": [{"title": "Sign-in refused", "times": 1}]},
     '"Sign-in refused" 10 times within 5 minutes, address 203.0.113.9'),
    ({"kind": "value_count", "metric": 8, "window_seconds": 3600, "group": {"IpAddress": "203.0.113.9"}, "distinct_field": "TargetUserName",
      "steps": [{"title": "A", "times": 1}, {"title": "B", "times": 1}]}, '8 different users in "A" or "B" within 1 hour, address 203.0.113.9'),
    ({"kind": "value_count", "metric": 3, "window_seconds": 90, "group": {}, "distinct_field": "x.y", "steps": [{"title": "A", "times": 1}]},
     '3 different values of x.y in "A" within 90 seconds'),
    ({"kind": "temporal", "metric": 2, "window_seconds": 86400, "group": {"user.name": "eve", "x.y": "1"},
      "steps": [{"title": "A", "times": 1}, {"title": "B", "times": 1}]}, '"A" and "B" within 1 day, user eve, x.y 1'),
    ({"kind": "temporal_ordered", "metric": 11, "window_seconds": 900, "group": {"c-ip": "203.0.113.9", "cs-uri-stem": "/admin"},
      "steps": [{"title": "Refused", "times": 10}, {"title": "Accepted", "times": 1}]},
     '"Refused" 10 times, then "Accepted" within 15 minutes, address 203.0.113.9, page /admin'),
])
def test_a_correlation_says_what_it_counted(counted, text):
    assert describe_correlation(counted) == text


def test_spans():
    assert [span(s) for s in (1, 45, 60, 90, 3600, 5400, 86400, 172800)] == [
        "1 second", "45 seconds", "1 minute", "90 seconds", "1 hour", "90 minutes", "1 day", "2 days"]


def hit(rule_id: str, level: str, score: int | None = None) -> dict:
    return {"rule_id": rule_id, "title": rule_id, "level": level, "conditions": [], "score": score}


def test_the_strongest_rule_comes_first():
    assert [strength(hit("x", lv)) for lv in ("low", "medium", "high", "critical")] == [25, 45, 70, 90]
    assert strength(hit("x", "low", 80)) == 80
    ex = build_explanation([hit("weak", "low"), hit("first", "high"), hit("second", "high"), hit("own score", "low", 60)], None, ["e1"])
    assert [r["title"] for r in ex["rule_reasons"]] == ["first", "second", "own score", "weak"]
    assert ex["summary"] == "Matched first (and 3 more rules)."
    later = merge_explanations(ex, build_explanation([hit("worst", "critical")], None, ["e2"]))
    assert later["summary"] == "Matched worst (and 4 more rules)." and later["evidence_event_ids"] == ["e1", "e2"]
    assert merge_explanations(later, build_explanation([hit("weak", "low")], None, []))["rule_reasons"][0]["title"] == "worst"


@pytest.mark.parametrize("order", [("medium", "high"), ("high", "medium")])
def test_title_and_reason_of_an_alert_name_the_same_rule(tmp_path, order):
    """They did not: the first rule named the alert, whatever its level, and a later one could not take over."""
    ctx = build_ctx(tmp_path)
    for level in order:
        save_custom_rule(ctx, "default", "adm", f"title: Suspicious {level} thing\nid: r-{level}\nlogsource: {{product: generic}}\n"
                         f"detection: {{s: [{level}-word], condition: s}}\nlevel: {level}\n", "enabled")
    line = '{{"@timestamp":"2026-12-25T09:00:{:02d}Z","ip":"203.0.113.66","msg":"{}"}}'
    ctx.engine.process([RawRecord("default", "app", "generic", line.format(i, f"{w}-word")) for i, w in enumerate(order)])
    (d,) = ctx.store.list_detections("default", limit=9)
    assert (d.title, d.severity, d.count) == ("Suspicious high thing", "high", 2)
    assert d.explanation["summary"] == "Matched Suspicious high thing: the line contains high-word (and 1 more rule)."
    both = ctx.store.list_detections("default", limit=9)[0].explanation["rule_reasons"]
    assert [r["level"] for r in both] == ["high", "medium"]
    ctx.store.close()


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_the_console_uses_the_same_words():
    """The part of app.js that words a reason, run on what the server sends."""
    part = re.search(r"  const OPS = \{ startswith.*?\n  function detectionBlock", APP.read_text(encoding="utf-8"), re.S)[0].rsplit("\n", 1)[0]
    m = {"kind": "event_count"}
    corr = [{"selection": "correlation", "field": "event_count(events)", "op": ">=", "expected": 10, "actual": 12},
            {"selection": "correlation", "field": "group-by", "op": "equals", "expected": "c-ip=1", "actual": "c-ip=1"},
            {"selection": "correlation", "field": "timespan", "op": "within", "expected": "300s", "actual": None}]
    long_list = [f"t{i}" for i in range(40)]
    cases = [
        ({"conditions": corr, "measured": m}, "the rule asks for 10 or more events within 5 minutes, and ALA counted 12"),
        ({"conditions": corr, "measured": {"kind": "temporal_ordered"}}, "the rule asks for 10 steps in this order within 5 minutes, and ALA counted 12"),
        ({"conditions": corr}, "the rule asks for 10 or more matches within 5 minutes, and ALA counted 12"),
        ({"conditions": [{"field": "keywords", "op": "equals", "expected": long_list, "found": ["t7"], "actual": None}]}, 'the line contains "t7"'),
        ({"conditions": [{"field": "a", "op": "contains", "expected": long_list, "actual": "x t1"}]},
         'a contains "t0", "t1", "t2", "t3", "t4", "t5" and 34 more (saw "x t1")'),
        ({"conditions": [{"field": "a", "op": "equals", "expected": [401, 403], "found": [403], "actual": 403},
                         {"field": "b", "op": "contains|all", "expected": ["x", "y"], "actual": "x y"},
                         {"field": "c", "op": "observed", "expected": None, "actual": "z"}]}, 'a is 403; b contains all "x", "y" (saw "x y"); c observed "z"'),
        ({"conditions": [{"field": "cs-uri-stem", "label": "page", "op": "re", "expected": "(?i)/\\w*admin", "actual": "/x/admin"},
                         {"field": "Image", "op": "endswith", "expected": "\\cmd.exe", "actual": "C:\\Windows\\cmd.exe"}]},
         'page is "/x/admin"; Image ends with "\\cmd.exe" (saw "C:\\Windows\\cmd.exe")'),
        ({"conditions": [{**measured("failed_logins_src_5m", ">=", 5, 16), "text": "failed sign-ins: 16 (limit 5)"}]}, "failed sign-ins: 16 (limit 5)"),
        ({}, ""),
    ]
    script = f"{part}\nconsole.log(JSON.stringify({json.dumps([c for c, _ in cases])}.map(reasonText)))"
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [t for _, t in cases]
