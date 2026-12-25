"""Wireshark integration: pcap/pcapng parsing, protocol decoding, packet-level attack detection, robustness
against malformed captures, safe tshark/dumpcap invocation and a cross-check against real tshark."""
from __future__ import annotations

import io
import json
import random
import struct

import pytest

from ala.pcap import PcapAnalyzer
from ala.pcap import wireshark
from ala.pcap.decode import parse_client_hello, parse_dns, parse_http_request
from ala.pcap.reader import PcapError, PcapWriter, iter_packets
from ala.sim.pcapgen import write_scenario


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    return write_scenario(tmp_path_factory.mktemp("pcap") / "scenario.pcap")


@pytest.fixture(scope="module")
def events(capture):
    a = PcapAnalyzer("test-sensor")
    return a, a.analyze_file(capture)


def test_capture_decodes_cleanly(events):
    a, evs = events
    assert a.stats["packets"] == a.stats["decoded"] > 200 and a.stats["malformed"] == 0
    assert all(e["@timestamp"].endswith("Z") for e in evs)


def test_packet_level_attacks_are_detected(events):
    _, evs = events
    alerts = {e["rule"]["id"] for e in evs if e["event"]["kind"] == "alert"}
    assert {"arp-ip-mac-change", "dns-spoof-race"} <= alerts


def test_tls_sni_ja3_and_cleartext_credentials(events):
    _, evs = events
    snis = {((e.get("tls") or {}).get("client") or {}).get("server_name") for e in evs}
    assert {"cdn.evil-c2.net", "www.google.com"} <= snis
    ja3 = {((e.get("tls") or {}).get("client") or {}).get("ja3") for e in evs} - {None}
    assert all(len(j) == 32 for j in ja3)
    creds = [e["ala"]["cleartext_credentials"] for e in evs if (e.get("ala") or {}).get("cleartext_credentials")]
    assert creds and creds[0]["username"] == "carol"
    assert "password" not in json.dumps(creds).lower() or all("password" not in c for c in creds)


def test_pcap_events_flow_into_the_pipeline(ctx, capture):
    a = PcapAnalyzer("lab")
    res = ctx.engine.process(a.records(a.analyze_file(capture), "default", "pcap:lab"))
    ctx.engine.flush()
    assert res.failures == 0 and res.events > 50
    titles = [d.title for d in ctx.store.list_detections("default", status=None, limit=500)]
    assert any("ARP" in t or "poison" in t.lower() for t in titles)


def test_pcapng_and_writer_roundtrip(tmp_path):
    path = tmp_path / "x.pcap"
    w = PcapWriter(path)
    w.write(1_700_000_000.5, b"\x00" * 60)
    w.close()
    pkts = list(iter_packets(path))
    assert len(pkts) == 1 and abs(pkts[0].ts - 1_700_000_000.5) < 1e-3


@pytest.mark.parametrize("blob", [b"", b"\x00" * 3, b"not a pcap file at all", b"\xd4\xc3\xb2\xa1" + b"\x00" * 10])
def test_bad_files_are_rejected_cleanly(blob):
    with pytest.raises(PcapError):
        list(iter_packets(io.BytesIO(blob)))


def test_fuzzed_captures_never_crash(capture):
    data = capture.read_bytes()
    rng = random.Random(1234)
    for _ in range(150):
        buf = bytearray(data)
        for _ in range(rng.randint(1, 40)):
            buf[rng.randrange(24, len(buf))] = rng.randrange(256)
        if rng.random() < 0.3:
            buf = buf[: rng.randrange(24, len(buf))]
        a = PcapAnalyzer()
        try:
            a.analyze_file(io.BytesIO(bytes(buf)))
        except PcapError:
            pass  # structural damage is reported, never an unhandled exception


def test_huge_record_length_is_refused():
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    rec = struct.pack("<IIII", 0, 0, 0x7FFFFFFF, 0x7FFFFFFF)
    with pytest.raises(PcapError):
        list(iter_packets(io.BytesIO(hdr + rec)))


def test_protocol_parsers_handle_garbage():
    rng = random.Random(7)
    for _ in range(300):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        for fn in (parse_dns, parse_http_request, parse_client_hello):
            try:
                fn(blob)
            except ValueError:
                pass
    # DNS compression loop must terminate
    loop = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\xc0\x0c"
    try:
        parse_dns(loop)
    except ValueError:
        pass


@pytest.mark.parametrize("bad", ["-i eth0", "eth0; rm -rf /", "$(whoami)", "eth0 && calc", "`id`", "a|b"])
def test_capture_arguments_are_validated(bad):
    with pytest.raises(ValueError):
        wireshark.validate_interface(bad)


@pytest.mark.parametrize("bad", ["-w /etc/passwd", "ip.addr==1.1.1.1; rm x", "$(id)", "`x`"])
def test_filters_are_validated(bad):
    with pytest.raises(ValueError):
        wireshark.validate_filter(bad)


def test_coloring_rules_export(sim_ctx):
    incs = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=50) if i.status != "merged"]
    text = wireshark.coloring_rules(incs)
    assert text.startswith("# ALA coloring rules") and "ip.addr ==" in text


@pytest.mark.skipif(wireshark.find_tool("tshark") is None, reason="tshark not installed")
def test_matches_real_tshark(capture, events):
    _, evs = events
    rows = wireshark.tshark_fields(capture, ["tls.handshake.extensions_server_name", "tls.handshake.ja3"],
                                   "tls.handshake.type == 1")
    ts_sni = {r[0] for r in rows if r and r[0]}
    ts_ja3 = {r[1] for r in rows if len(r) > 1 and r[1]}
    ours_sni = {((e.get("tls") or {}).get("client") or {}).get("server_name") for e in evs} - {None}
    ours_ja3 = {((e.get("tls") or {}).get("client") or {}).get("ja3") for e in evs} - {None}
    assert ts_sni == ours_sni
    if ts_ja3:
        assert ts_ja3 == ours_ja3
    ts_dns = {r[0] for r in wireshark.tshark_fields(capture, ["dns.qry.name"], "dns") if r and r[0]}
    ours_dns = {((e.get("dns") or {}).get("question") or {}).get("name") for e in evs} - {None}
    assert ts_dns and ts_dns == ours_dns
