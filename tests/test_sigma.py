"""Sigma engine: modifiers, condition grammar, correlations, explanations and SIEM conversion."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from ala.detect.sigma import SigmaEngine, SigmaError, load_rules
from ala.detect.sigma.convert import (EQLConverter, ESQLConverter, NotConvertible, OpenSearchConverter, SplunkConverter,
                                       WazuhConverter)
from ala.detect.sigma.rule import build_correlation, build_rule
from ala.mitre.attack import default_db
from ala.parsers import Normalizer, RawRecord


def rule(text: str):
    return build_rule(yaml.safe_load(text), default_db())


def win(eid: int, data: dict, channel: str = "Security", ts: str = "2026-11-26T10:00:00Z", host: str = "WS-1"):
    doc = {"@timestamp": ts, "winlog": {"event_id": eid, "channel": channel, "computer_name": host,
                                        "event_data": data, "record_id": abs(hash((eid, str(data), ts))) % 10 ** 9}}
    return Normalizer().normalize([RawRecord("t1", "s1", "windows", doc)]).events[0]


BASE = """
title: t
id: t1
logsource: {product: windows, category: process_creation}
detection:
  sel:
    %s
  condition: sel
"""


@pytest.mark.parametrize("spec,cmd,expected", [
    ("CommandLine|contains: 'DownloadString'", "powershell -c iex (x).downloadstring('h')", True),
    ("CommandLine|startswith: 'powershell'", "PowerShell.exe -nop", True),
    ("CommandLine|endswith: '.ps1'", "run C:\\x\\a.PS1", True),
    ("CommandLine: 'cmd.exe /c whoami'", "CMD.EXE /C WHOAMI", True),
    ("CommandLine|cased: 'cmd.exe'", "CMD.EXE", False),
    ("CommandLine: 'a*b?d'", "aXXXbcd", True),
    ("CommandLine: 'a\\*b'", "a*b", True),
    ("CommandLine: 'a\\*b'", "aXb", False),
    ("CommandLine|contains|all: [net, user, /add]", "net user bob P@ss /add", True),
    ("CommandLine|contains|all: [net, user, /add]", "net user bob", False),
    ("CommandLine|re: '-[eE][nN][cC]\\s+[A-Za-z0-9+/=]{20,}'", "powershell -enc SQBFAFgAIAAoAE4AZQB3AA==", True),
    ("CommandLine|re|i: 'INVOKE-MIMIKATZ'", "invoke-mimikatz -dumpcreds", True),
    ("CommandLine|windash|contains: ' -exec bypass'", "powershell /exec bypass", True),
    ("CommandLine|windash|contains: ' -exec bypass'", "powershell \u2013exec bypass", True),  # en-dash evasion
    ("CommandLine|windash|contains: ' -exec bypass'", "powershell exec bypass", False),
    ("CommandLine|base64|contains: 'http://'", "x " + base64.b64encode(b"http://").decode(), True),
    ("CommandLine|base64offset|contains: 'IEX'", "data " + base64.b64encode(b"  IEX(stuff)").decode(), True),
    ("CommandLine|wide|base64offset|contains: 'IEX'",
     "-enc " + base64.b64encode("IEX (x)".encode("utf-16-le")).decode(), True),
    ("CommandLine|exists: true", "anything", True),
    ("CommandLine: null", "anything", False),
])
def test_modifiers(spec, cmd, expected):
    r = rule(BASE % spec)
    ev = win(1, {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": cmd}, "Microsoft-Windows-Sysmon/Operational")
    assert r.matches(ev) is expected


def test_numeric_cidr_and_fieldref():
    r = rule(BASE % "ProcessId|gte: 1000")
    assert r.matches(win(1, {"ProcessId": "4242"}, "Microsoft-Windows-Sysmon/Operational"))
    assert not r.matches(win(1, {"ProcessId": "42"}, "Microsoft-Windows-Sysmon/Operational"))
    r2 = build_rule(yaml.safe_load("""
title: c
logsource: {product: windows, service: security}
detection:
  sel: {IpAddress|cidr: 10.0.0.0/8}
  condition: sel
"""))
    assert r2.matches(win(4625, {"IpAddress": "10.1.2.3"}))
    assert not r2.matches(win(4625, {"IpAddress": "203.0.113.9"}))
    r3 = build_rule(yaml.safe_load("""
title: f
logsource: {product: windows, service: security}
detection:
  sel: {TargetUserName|fieldref: SubjectUserName}
  condition: sel
"""))
    assert r3.matches(win(4648, {"TargetUserName": "Bob", "SubjectUserName": "bob"}))


def test_condition_grammar_and_explanation():
    r = rule("""
title: grammar
logsource: {product: windows, category: process_creation}
detection:
  selection_img: {Image|endswith: '\\\\rundll32.exe'}
  selection_cli: {CommandLine|contains: javascript}
  filter_parent: {ParentImage|endswith: '\\\\explorer.exe'}
  keywords: [mshtml]
  condition: (all of selection_*) and not filter_parent or keywords
""")
    ev = win(1, {"Image": "C:\\Windows\\rundll32.exe", "CommandLine": "rundll32 javascript:x",
                 "ParentImage": "C:\\Windows\\winword.exe"}, "Microsoft-Windows-Sysmon/Operational")
    assert r.matches(ev)
    expl = r.explain(ev)
    fields = {e["field"] for e in expl}
    assert fields == {"Image", "CommandLine"}  # filters never appear as reasons
    ev2 = win(1, {"Image": "C:\\Windows\\rundll32.exe", "CommandLine": "rundll32 javascript:x",
                  "ParentImage": "C:\\Windows\\explorer.exe"}, "Microsoft-Windows-Sysmon/Operational")
    assert not r.matches(ev2)


def test_one_of_them_and_count_of():
    r = rule("""
title: q
logsource: {product: windows, category: process_creation}
detection:
  a: {CommandLine|contains: aaa}
  b: {CommandLine|contains: bbb}
  c: {CommandLine|contains: ccc}
  condition: 2 of them
""")
    sysmon = "Microsoft-Windows-Sysmon/Operational"
    assert r.matches(win(1, {"CommandLine": "aaa ccc"}, sysmon))
    assert not r.matches(win(1, {"CommandLine": "aaa"}, sysmon))


@pytest.mark.parametrize("bad", [
    "detection: {sel: {CommandLine|bogus: x}, condition: sel}",
    "detection: {sel: {CommandLine: x}, condition: sel and missing}",
    "detection: {sel: {CommandLine: x}, condition: (sel}",
    "detection: {sel: {CommandLine|re: '(?!x)(a+)+$'}, condition: sel}",
])
def test_invalid_rules_rejected(bad):
    with pytest.raises((SigmaError, ValueError)):
        build_rule(yaml.safe_load("title: x\nlogsource: {product: windows}\n" + bad))


def _ts(i: int) -> str:
    return (datetime(2026, 11, 26, 10, 0, tzinfo=timezone.utc) + timedelta(seconds=i * 10)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def test_spray_correlation_fires_once_per_window_with_reasons():
    rules, corrs, errs = load_rules(["src/ala/rules"], default_db())
    assert not errs
    eng = SigmaEngine(rules, corrs)
    hits = []
    for i in range(12):
        ev = win(4625, {"TargetUserName": f"user{i}", "IpAddress": "203.0.113.9", "LogonType": "3"}, ts=_ts(i))
        rule_hits = eng.evaluate(ev)
        assert [h.rule_id for h in rule_hits] == ["ala-win-failed-logon"]
        assert rule_hits[0].generate is False
        for corr, key in eng.correlation.routes(ev, [h.rule_id for h in rule_hits]):
            h = eng.correlation.feed("t1", corr, key, "ala-win-failed-logon", ev)
            if h:
                hits.append(h)
    ids = [h.rule_id for h in hits]
    assert ids.count("ala-uc01-win-bruteforce-source") == 1
    assert ids.count("ala-uc01-win-spray") == 1
    spray = next(h for h in hits if h.rule_id == "ala-uc01-win-spray")
    assert spray.entity_type == "ip" and spray.entity_value == "203.0.113.9"
    assert spray.techniques == ["T1110.003"] and spray.measured["metric"] == 8
    assert spray.conditions[0]["actual"] == 8 and spray.conditions[0]["op"] == ">="


def test_temporal_ordered_correlation():
    db = default_db()
    r1 = build_rule(yaml.safe_load("""
title: a
id: step-a
logsource: {product: windows, service: security}
detection: {s: {EventID: 4625}, condition: s}
"""), db)
    r2 = build_rule(yaml.safe_load("""
title: b
id: step-b
logsource: {product: windows, service: security}
detection: {s: {EventID: 4624}, condition: s}
"""), db)
    corr = build_correlation(yaml.safe_load("""
title: fail then success
id: seq
correlation: {type: temporal_ordered, rules: [step-a, step-b], group-by: [TargetUserName], timespan: 10m}
level: high
tags: [attack.t1110]
"""), db)
    eng = SigmaEngine([r1, r2], [corr])
    out = []
    for i, (eid, rid) in enumerate([(4624, "step-b"), (4625, "step-a"), (4624, "step-b")]):
        ev = win(eid, {"TargetUserName": "alice", "IpAddress": "203.0.113.1"}, ts=_ts(i))
        for c, key in eng.correlation.routes(ev, [rid]):
            h = eng.correlation.feed("t1", c, key, rid, ev)
            if h:
                out.append((i, h))
    assert [i for i, _ in out] == [2]


def test_correlation_state_snapshot_roundtrip():
    rules, corrs, _ = load_rules(["src/ala/rules"], default_db())
    eng = SigmaEngine(rules, corrs)
    for i in range(5):
        ev = win(4625, {"TargetUserName": f"u{i}", "IpAddress": "203.0.113.7"}, ts=_ts(i))
        for c, key in eng.correlation.routes(ev, ["ala-win-failed-logon"]):
            eng.correlation.feed("t1", c, key, "ala-win-failed-logon", ev)
    snap = eng.correlation.snapshot()
    eng2 = SigmaEngine(rules, corrs)
    eng2.correlation.restore(snap)
    fired = []
    for i in range(5, 10):
        ev = win(4625, {"TargetUserName": f"u{i}", "IpAddress": "203.0.113.7"}, ts=_ts(i))
        for c, key in eng2.correlation.routes(ev, ["ala-win-failed-logon"]):
            h = eng2.correlation.feed("t1", c, key, "ala-win-failed-logon", ev)
            if h:
                fired.append(h.rule_id)
    assert "ala-uc01-win-bruteforce-source" in fired  # count continued across restart


def test_logsource_dispatch_and_shipped_rules_fire_on_samples():
    rules, corrs, _ = load_rules(["src/ala/rules"], default_db())
    eng = SigmaEngine(rules, corrs)
    sysmon = "Microsoft-Windows-Sysmon/Operational"
    cases = {
        "ala-uc06-office-shell": win(1, {"Image": "C:\\Windows\\System32\\cmd.exe",
                                         "ParentImage": "C:\\Program Files\\Office\\WINWORD.EXE"}, sysmon),
        "ala-uc06-encoded-powershell": win(1, {"Image": "C:\\x\\powershell.exe",
                                               "CommandLine": "powershell.exe -nop -enc SQBFAFgA"}, sysmon),
        "ala-uc07-lsass-access": win(10, {"TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010",
                                          "SourceImage": "C:\\Users\\a\\x.exe"}, sysmon),
        "ala-uc07-dcsync": win(4662, {"SubjectUserName": "alice",
                                      "Properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"}),
        "ala-uc09-eventlog-cleared": win(1102, {"SubjectUserName": "alice"}),
        "ala-uc04-suspicious-service": win(7045, {"ServiceName": "x", "ImagePath": "%COMSPEC% /c whoami"}, "System"),
        "ala-uc02-rdp-public": win(4624, {"LogonType": "10", "IpAddress": "198.51.100.4", "TargetUserName": "bob"}),
        "ala-uc06-certutil-download": win(4688, {"NewProcessName": "C:\\Windows\\System32\\certutil.exe",
                                                 "CommandLine": "certutil -urlcache -f http://x/y z"}),
    }
    for rid, ev in cases.items():
        assert rid in [r.id for r in eng.match(ev)], rid
    # an internal RDP logon must not trigger the public-RDP rule
    internal = win(4624, {"LogonType": "10", "IpAddress": "10.0.0.12", "TargetUserName": "bob"})
    ids = [r.id for r in eng.match(internal)]
    assert "ala-uc02-rdp-public" not in ids and "ala-uc02-rdp-internal" in ids
    # dispatch: a Linux sshd event never evaluates Windows rules
    lin = Normalizer().normalize([RawRecord("t", "s", "syslog",
                                            "Nov 26 10:00:00 h sshd[1]: Accepted password for root from 198.51.100.9 port 1 ssh2")]).events[0]
    assert all(r.logsource.get("product") in (None, "linux") for r in eng.candidates(lin))
    assert "ala-uc02-ssh-root-public" in [r.id for r in eng.match(lin)]


def test_conversion_targets():
    rules, corrs, _ = load_rules(["src/ala/rules"], default_db())
    by = {r.id: r for r in rules}
    r = by["ala-uc06-office-shell"]
    spl = SplunkConverter().convert(r)
    assert 'ParentImage="*\\\\WINWORD.EXE"' in spl and " OR " in spl and spl.startswith("search index=* (source=")
    esql = ESQLConverter().convert(r)
    assert esql.startswith("FROM winlogbeat-*,logs-") and "logs-endpoint.events.process-*" in esql
    assert 'TO_LOWER(process.parent.executable) LIKE "*\\\\\\\\winword.exe"' in esql       # LIKE has escapes of its own
    wz = WazuhConverter().convert(by["ala-uc07-dcsync"])
    assert 'name="win.system.eventID"' in wz and '<match type="pcre2" negate="yes">' in wz and "<id>T1003.006</id>" in wz
    assert '<field name="win.eventdata.subjectUserName"' not in wz    # a negated field would silence the rule when it is missing
    pub = WazuhConverter().convert(by["ala-uc02-rdp-public"])
    assert pub.count("<rule ") >= 1
    corr = next(c for c in corrs if c.id == "ala-uc01-win-spray")
    spl_c = SplunkConverter().convert_correlation(corr, by)
    assert "dc(TargetUserName)" in spl_c and "where value_count>=8" in spl_c
    esql_c = ESQLConverter().convert_correlation(corr, by)
    assert "COUNT_DISTINCT" in esql_c and "WHERE metric >= 8" in esql_c
    # one rule for every cloud needs what only ALA works out: the converters say so instead of guessing
    every_cloud = [r for r in rules if r.logsource.get("category") == "cloud_audit"]
    assert len(every_cloud) >= 10
    for r in every_cloud:
        for conv in (SplunkConverter().convert, EQLConverter().query, OpenSearchConverter().query, WazuhConverter().convert):
            with pytest.raises(NotConvertible, match="only ALA"):
                conv(r)


def test_legacy_attack_tags_translate_to_v20():
    """Community Sigma rules still carry pre-v19 tags; they must land on current techniques and tactics."""
    from ala.mitre.attack import default_db
    db = default_db()
    assert db.release.startswith("20")
    assert db.resolve("T1070.001") == "T1685.005"          # revoked -> its replacement
    assert db.resolve("T1562.001") == "T1685"
    techs, tacs = db.normalize(*db.normalize_tags(["attack.defense_evasion", "attack.t1070.001"]))
    assert techs == ["T1685.005"] and tacs == ["defense-impairment"]
