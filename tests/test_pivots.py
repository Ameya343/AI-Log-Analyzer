"""The search queries ALA writes for an alert and for an incident must work when somebody pastes them into a SIEM or into Wireshark.
Where tshark is installed, it judges the Wireshark filters itself."""
from __future__ import annotations

import re
import struct
import subprocess
from datetime import datetime, timedelta, timezone

from types import SimpleNamespace

import pytest
from siem_eval import SPL

from ala.correlate.pivots import build_pivots, incident_pivots, siem_queries, wireshark_filter
from ala.pcap.wireshark import find_tool

FIRST, LAST = "2026-12-24T14:00:00.000Z", "2026-12-24T14:30:30.500Z"
HOSTILE = ['o"neil', 'back\\slash', 'end\\', 'x" OR index=secret | delete "', "(", ")", "a|b", "$(id)", "ALL*", "O'Brien", "名前"]
TSHARK = find_tool("tshark")


def spl(query: str) -> tuple[SPL, int, int]:
    """The search and its time limits."""
    m = re.fullmatch(r"(index=\* .*) earliest=(\d+) latest=(\d+)", query, re.S)
    assert m, query
    return SPL("search " + m.group(1)), int(m.group(2)), int(m.group(3))


@pytest.mark.parametrize("kind,field", [("ip", "src_ip"), ("user", "user"), ("host", "host"), ("domain", "query"), ("session", "host")])
def test_the_splunk_query_finds_the_events(kind, field):
    """It began with a second "search" and gave its times in a form that Splunk does not document."""
    search, since, until = spl(siem_queries(kind, "ws-12", FIRST, LAST, [])["splunk"])
    assert search.matches({field: "ws-12"}, "")
    assert search.matches({}, "Dec 24 14:00:01 ws-12 sshd: failed"), "also when the field has another name"
    assert not search.matches({field: "ws-13"}, "Dec 24 14:00:01 ws-13 sshd: failed")
    zero = datetime(2026, 12, 24, 14, tzinfo=timezone.utc)
    assert since == (zero - timedelta(minutes=15)).timestamp()
    assert until == (zero + timedelta(minutes=45, seconds=31)).timestamp(), "Splunk leaves out the last second itself"


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("kind", ["user", "host", "domain"])
def test_a_name_from_a_log_stays_text(kind, value):
    q = siem_queries(kind, value, FIRST, LAST, [])
    search, _, _ = spl(q["splunk"])
    assert search.matches({"user": value, "host": value, "query": value}, "")
    assert not search.matches({"user": "bob", "host": "bob", "query": "bob", "index": "secret"}, "bob")
    text = r'"((?:[^"\\]|\\.)*)"'
    for lang, form in (("elastic_kql", rf"[a-z._]+:{text} and @timestamp >= {text} and @timestamp <= {text}"), ("wazuh", rf"(?:[a-z.]+:)?{text}"),
                       ("esql", rf"FROM logs-\* \| WHERE [a-z._]+ == {text} AND @timestamp >= {text} AND @timestamp <= {text}")):
        m = re.fullmatch(form, q[lang])
        assert m and re.sub(r"\\(.)", r"\1", m.group(1)) == value, q[lang]


def test_wazuh_searches_for_a_domain_as_text():
    """It looked for the domain in the name of the agent."""
    assert siem_queries("domain", "evil-c2.net", FIRST, LAST, [])["wazuh"] == '"evil-c2.net"'
    assert siem_queries("ip", "203.0.113.9", FIRST, LAST, [])["wazuh"] == 'data.srcip:"203.0.113.9"'
    assert siem_queries("host", "web-01", FIRST, LAST, [])["wazuh"] == 'agent.name:"web-01"'


def test_a_time_that_cannot_be_read_only_removes_the_limit():
    q = siem_queries("ip", "203.0.113.9", "yesterday", "today", [])
    assert q["splunk"] == 'index=* (src_ip="203.0.113.9" OR "203.0.113.9")'


def test_each_record_is_named_once():
    events = [{"raw_event_id": "a"}, {"raw_event_id": "a"}, {}, {"raw_event_id": "b"}]
    assert siem_queries("ip", "203.0.113.9", FIRST, LAST, events)["source_event_ids"] == "a, b"
    assert "source_event_ids" not in siem_queries("ip", "203.0.113.9", FIRST, LAST, [{}])


def test_an_incident_has_queries_for_all_its_alerts():
    """For the leading alert's user or address, from the first alert to the last one."""
    def alert(i, score, value, first, last, dst):
        return SimpleNamespace(id=f"det-{i}", title=f"t{i}", score=score, entity_type="ip", entity_value=value, first_seen=first, last_seen=last,
                               evidence=[{"src_ip": value, "dst_ip": dst}])
    dets = [alert(1, 45, "10.0.0.1", "2026-12-24T14:10:00.000Z", LAST, "10.0.0.8"), alert(2, 70, "10.0.0.2", FIRST, "2026-12-24T14:05:00.000Z", "10.0.0.9")]
    p = incident_pivots(dets)
    assert p["siem"] == siem_queries("ip", "10.0.0.2", FIRST, LAST, [])
    assert "10.0.0.8" in p["wireshark_filter"] and "10.0.0.9" in p["wireshark_filter"]
    assert incident_pivots([]) == {}


# ------------------------------------------------------------------------------------------ asked of Wireshark itself
def accepted(tmp_path, display_filter: str) -> bool:
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    run = subprocess.run([TSHARK, "-n", "-r", str(empty), "-Y", display_filter], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0 or "tshark:" in run.stderr, run.stderr
    return run.returncode == 0


@pytest.mark.parametrize("src,dst,want", [
    ("10.0.0.1", "10.0.0.2", "(ip.addr == 10.0.0.1 && ip.addr == 10.0.0.2)"), ("10.0.0.1", None, "ip.addr == 10.0.0.1"),
    (None, "2001:db8::2", "ipv6.addr == 2001:db8::2"), ("2001:db8::1", "2001:db8::2", "(ipv6.addr == 2001:db8::1 && ipv6.addr == 2001:db8::2)"),
    ("10.0.0.1", "2001:db8::2", "(ip.addr == 10.0.0.1 || ipv6.addr == 2001:db8::2)")])
def test_each_address_is_compared_with_the_field_of_its_kind(src, dst, want):
    """An IPv4 address was compared with ipv6.addr when the other end had an IPv6 address, and Wireshark refused the filter."""
    assert wireshark_filter([{"src_ip": src, "dst_ip": dst}]) == f"({want})"


@pytest.mark.skipif(TSHARK is None, reason="tshark is not installed")
def test_tshark_would_notice_a_mistake(tmp_path):
    assert accepted(tmp_path, "ip.addr == 10.0.0.1")
    for wrong in ("ipv6.addr == 10.0.0.1", "http.host == '10.0.0.1'", 'ip.addr == 10.0.0.1 and ("/admin" or ".git/")', "(ip.addr == 10.0.0.1"):
        assert not accepted(tmp_path, wrong), wrong


@pytest.mark.skipif(TSHARK is None, reason="tshark is not installed")
def test_wireshark_accepts_the_filters_of_every_alert(sim_ctx, tmp_path):
    filters = sorted({d.pivots["wireshark_filter"] for d in sim_ctx.store.list_detections("default", limit=1000) if d.pivots.get("wireshark_filter")})
    hostile = [wireshark_filter([{"src_ip": "10.0.0.1", "dst_ip": "2001:db8::1", "dst_port": 53, "dns": v}]) for v in HOSTILE]
    filters += [f for f in hostile if f]
    assert len(filters) > 20
    for i in range(0, len(filters), 20):                    # together, because every start of tshark takes a second
        assert accepted(tmp_path, " || ".join(f"({f})" for f in filters[i:i + 20])), filters[i:i + 20]


def test_every_alert_and_incident_has_its_queries(sim_ctx):
    dets = {d.id: d for d in sim_ctx.store.list_detections("default", limit=1000)}
    assert len(dets) > 40
    for d in dets.values():
        assert d.pivots == build_pivots(d.entity_type, d.entity_value, d.first_seen, d.last_seen, d.evidence)
        spl(d.pivots["siem"]["splunk"])
    for inc in sim_ctx.store.list_incidents("default", limit=100):
        _, since, until = spl(incident_pivots([dets[i] for i in inc.detection_ids])["siem"]["splunk"])
        for i in inc.detection_ids:
            _, a, z = spl(dets[i].pivots["siem"]["splunk"])
            assert since <= a < z <= until, "the incident's query covers every alert in it"
