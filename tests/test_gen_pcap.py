"""Generated packet-capture tests (Wireshark integration).

* Every packet of the simulated capture is mutated three ways (bit flips weighted to headers, truncation,
  header-length/field splices). Decoding may reject a packet only with the errors the analyzer counts as
  "malformed"; the analyzer itself must never raise, and every event it emits must normalise to a
  well-formed ECS event.
* Every packet is re-framed in another link layer (Linux SLL/SLL2, raw IP, BSD null/loop, 802.1Q/Q-in-Q) and
  must decode to the same addresses, ports and payload as the Ethernet original.
* Random and IP-shaped bytes go through every supported link type.
* pcapng containers (both byte orders, several timestamp resolutions) read the same as pcap; mutated pcapng
  files fail closed with PcapError and never crash the analyzer.
* The DNS, HTTP and TLS ClientHello parsers get structured mutations of valid messages.
"""
from __future__ import annotations

import copy
import io
import ipaddress
import random
import struct
import tempfile
from functools import lru_cache
from pathlib import Path

import pytest
from _genlib import well_formed

from ala.parsers import Normalizer, RawRecord
from ala.pcap import PcapAnalyzer
from ala.pcap.decode import decode, parse_client_hello, parse_dns, parse_http_request
from ala.pcap.reader import PcapError, iter_packets
from ala.sim.pcapgen import client_hello, dns_msg, eth, ipv4, tcp, udp, write_scenario

DECODE_ERRORS = (ValueError, struct.error, IndexError)   # what PcapAnalyzer.iter_events counts as malformed


@lru_cache(maxsize=1)
def packets() -> tuple:
    with tempfile.TemporaryDirectory() as d:
        return tuple(iter_packets(write_scenario(Path(d) / "s.pcap")))


@lru_cache(maxsize=1)
def capture_bytes() -> bytes:
    with tempfile.TemporaryDirectory() as d:
        return write_scenario(Path(d) / "s.pcap").read_bytes()


N_PACKETS = len(packets())


@pytest.fixture(scope="module")
def warm_analyzer():
    """An analyzer that has already seen the whole capture (flows, ARP table, DNS state populated)."""
    a = PcapAnalyzer("gen")
    list(a.iter_events(iter(packets())))
    return a


def _check_packet(p) -> None:
    for port in (p.sport, p.dport):
        assert port is None or (isinstance(port, int) and 0 <= port <= 65535), port
    for ip in (p.src, p.dst):
        assert ip is None or ipaddress.ip_address(ip)
    assert isinstance(p.proto, int) and 0 <= p.proto <= 255


def _analyse(analyzer: PcapAnalyzer, p) -> None:
    events = analyzer.packet(p) + analyzer.flush()
    res = Normalizer().normalize([RawRecord("t", "pcap", "pcap", ev) for ev in events])
    assert not res.failures, res.failures[:1]
    for ev in res.events:
        problems = well_formed(ev)
        assert not problems, problems


def _mutate(data: bytes, rng: random.Random, kind: str) -> bytes:
    buf = bytearray(data)
    if kind == "flip":
        for _ in range(rng.randint(1, 8)):
            if not buf:
                break
            hi = min(len(buf), 64) if rng.random() < 0.7 else len(buf)
            buf[rng.randrange(hi)] ^= 1 << rng.randrange(8)
        return bytes(buf)
    if kind == "truncate":
        return bytes(buf[: rng.randrange(len(buf) + 1)])
    # splice: corrupt the length-ish fields of each layer, or duplicate/insert a slice
    choice = rng.random()
    if choice < 0.6 and len(buf) > 40:
        for off in rng.sample([14, 16, 17, 23, 24, 25, 26, 34, 36, 38, 39, 46, 47, 52, 53, 54, 55], 3):
            if off < len(buf):
                buf[off] = rng.choice([0, 1, 0x0F, 0x45, 0x4F, 0x5F, 0x60, 0x7F, 0x80, 0xF0, 0xFF])
    elif choice < 0.8:
        i = rng.randrange(len(buf) + 1)
        buf[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 40)))
    else:
        i = rng.randrange(len(buf) + 1)
        buf[i:i] = buf[: rng.randint(1, 30)]
    return bytes(buf)


@pytest.mark.parametrize("kind", ["flip", "truncate", "splice"])
@pytest.mark.parametrize("idx", range(N_PACKETS))
def test_mutated_packet_is_rejected_or_analysed_safely(idx, kind, warm_analyzer):
    raw = packets()[idx]
    rng = random.Random(f"pkt:{idx}:{kind}")
    data = _mutate(raw.data, rng, kind)
    try:
        p = decode(raw.ts, raw.linktype, data)
    except DECODE_ERRORS:
        return
    if p is None:
        return
    _check_packet(p)
    analyzer = copy.deepcopy(warm_analyzer) if idx % 2 else PcapAnalyzer("gen")
    _analyse(analyzer, p)


# ------------------------------------------------------------------ link layers must agree
def _reframe(frame: bytes, linktype: int, rng: random.Random) -> bytes | None:
    etype = struct.unpack("!H", frame[12:14])[0]
    payload = frame[14:]
    if linktype == 1:      # 802.1Q, sometimes Q-in-Q
        tags = b"".join(struct.pack("!HH", 0x88A8 if i == 0 and rng.random() < 0.5 else 0x8100, rng.randrange(4096))
                        for i in range(rng.randint(1, 2)))
        return frame[:12] + tags + frame[12:]
    if linktype == 113:
        return struct.pack("!HHH", 0, 1, 6) + frame[6:12] + b"\0\0" + struct.pack("!H", etype) + payload
    if linktype == 276:
        return struct.pack("!HHIHBB", etype, 0, 2, 1, 0, 6) + frame[6:12] + b"\0\0" + payload
    if etype not in (0x0800, 0x86DD):
        return None        # raw/null link types carry IP only
    v6 = etype == 0x86DD
    if linktype in (101, 228, 229, 12, 14):
        return payload
    if linktype == 0:
        return struct.pack("<I", 30 if v6 else 2) + payload
    if linktype == 108:
        return struct.pack("!I", 30 if v6 else 2) + payload
    raise AssertionError(linktype)


LINKTYPES = [1, 113, 276, 101, 228, 12, 0, 108]


@pytest.mark.parametrize("idx", range(N_PACKETS))
def test_every_link_layer_decodes_to_the_same_packet(idx):
    raw = packets()[idx]
    rng = random.Random(f"link:{idx}")
    ref = decode(raw.ts, raw.linktype, raw.data)
    linktype = LINKTYPES[idx % len(LINKTYPES)]
    framed = _reframe(raw.data, linktype, rng)
    if framed is None or ref is None:
        return
    got = decode(raw.ts, linktype, framed)
    assert got is not None, linktype
    for attr in ("ip_version", "src", "dst", "proto", "sport", "dport", "tcp_flags", "payload", "arp", "fragment"):
        assert getattr(got, attr) == getattr(ref, attr), (linktype, attr)


# ------------------------------------------------------------------ random and IP-shaped bytes per link type
def _ip_shaped(rng: random.Random) -> bytes:
    proto = rng.choice([1, 6, 17, 58, 47, 50, 0, 255])
    body = bytes(rng.randrange(256) for _ in range(rng.randint(0, 120)))
    if proto == 17 and rng.random() < 0.5:
        body = udp(rng.choice([53, 5353, 12345]), rng.choice([53, 123]), dns_msg(rng.randrange(65536), "a.example.com",
                                                                                 response=rng.random() < .5,
                                                                                 answers=["192.0.2.1"]))
    elif proto == 6 and rng.random() < 0.5:
        body = tcp(rng.randrange(65536), rng.choice([80, 443, 21, 23, 110]), rng.randrange(256),
                   rng.choice([b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", client_hello("x.example"), b"USER a\r\nPASS b\r\n",
                               bytes(rng.randrange(256) for _ in range(30))]))
    if rng.random() < 0.7:
        pkt = ipv4(f"10.0.0.{rng.randint(1, 254)}", f"198.51.100.{rng.randint(1, 254)}", proto, body)
        return _mutate(pkt, rng, "flip") if rng.random() < 0.5 else pkt
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(body), proto, 64, ipaddress.IPv6Address("2001:db8::1").packed,
                      ipaddress.IPv6Address("2001:db8::2").packed)
    return hdr + body


@pytest.mark.parametrize("linktype", [0, 1, 12, 14, 101, 108, 113, 228, 229, 276, 147, 65535])
@pytest.mark.parametrize("seed", range(25))
def test_random_bytes_on_every_link_type(linktype, seed):
    rng = random.Random(f"lt:{linktype}:{seed}")
    if seed % 2:
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 200)))
    else:
        ip = _ip_shaped(rng)
        data = (_reframe(eth("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800 if ip[0] >> 4 == 4 else 0x86DD, ip),
                         linktype, rng) if linktype in LINKTYPES else ip) or ip
    try:
        p = decode(1795690000.0 + seed, linktype, data)
    except DECODE_ERRORS:
        return
    if p is not None:
        _check_packet(p)
        _analyse(PcapAnalyzer("gen"), p)


# ------------------------------------------------------------------ pcapng containers
def _pcapng(pkts, endian: str, tsresol: int | None, linktype: int = 1) -> bytes:
    def block(btype: int, body: bytes) -> bytes:
        body += b"\0" * (-len(body) % 4)
        n = 12 + len(body)
        return struct.pack(endian + "II", btype, n) + body + struct.pack(endian + "I", n)
    shb = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    opts = b""
    if tsresol is not None:
        opts = struct.pack(endian + "HH", 9, 1) + bytes([tsresol]) + b"\0\0\0" + struct.pack(endian + "HH", 0, 0)
    idb = struct.pack(endian + "HHI", linktype, 0, 65535) + opts
    res = 1e-6 if tsresol is None else (2.0 ** -(tsresol & 0x7F) if tsresol & 0x80 else 10.0 ** -tsresol)
    out = block(0x0A0D0D0A, shb) + block(1, idb)
    for p in pkts:
        units = int(round(p.ts / res))
        out += block(6, struct.pack(endian + "IIIII", 0, units >> 32, units & 0xFFFFFFFF, len(p.data), len(p.data)) + p.data)
    return out


@pytest.mark.parametrize("seed", range(24))
def test_pcapng_reads_the_same_packets_as_pcap(seed):
    rng = random.Random(f"ng:{seed}")
    pkts = list(packets())[rng.randrange(N_PACKETS // 2):][: rng.randint(1, 60)]
    endian = "<" if seed % 2 else ">"
    tsresol = [None, 6, 9, 3, 0x80 | 20, 0x80 | 30][seed % 6]
    got = list(iter_packets(io.BytesIO(_pcapng(pkts, endian, tsresol))))
    assert [g.data for g in got] == [p.data for p in pkts]
    tol = 1e-3 if tsresol == 3 else 2e-6
    assert all(abs(g.ts - p.ts) <= tol for g, p in zip(got, pkts))
    assert all(g.linktype == 1 for g in got)
    evs = PcapAnalyzer("ng").analyze_file(io.BytesIO(_pcapng(pkts, endian, tsresol)))
    assert isinstance(evs, list)


@pytest.mark.parametrize("seed", range(150))
def test_mutated_pcapng_fails_closed(seed):
    rng = random.Random(f"ngbad:{seed}")
    pkts = list(packets())[: rng.randint(1, 20)]
    blob = bytearray(_pcapng(pkts, "<" if seed % 2 else ">", rng.choice([None, 6, 9, 0x80 | 10, 0, 0x80 | 0])))
    op = seed % 4
    if op == 0:
        for _ in range(rng.randint(1, 10)):
            blob[rng.randrange(len(blob))] = rng.randrange(256)
    elif op == 1:
        blob = blob[: rng.randrange(4, len(blob))]
    elif op == 2:   # length fields and timestamps of a random block
        i = rng.randrange(0, len(blob) - 8, 4)
        blob[i:i + 4] = struct.pack("<I", rng.choice([0, 1, 11, 12, 13, 2 ** 31, 2 ** 32 - 1, 65536, 16 * 2 ** 20]))
    else:           # absurd timestamps
        i = rng.randrange(0, len(blob) - 8, 4)
        blob[i:i + 4] = b"\xff\xff\xff\xff"
    a = PcapAnalyzer("ng")
    try:
        evs = a.analyze_file(io.BytesIO(bytes(blob)))
    except PcapError:
        return
    res = Normalizer().normalize([RawRecord("t", "pcap", "pcap", ev) for ev in evs])
    for ev in res.events:
        assert not well_formed(ev)


@pytest.mark.parametrize("seed", range(60))
def test_mutated_classic_pcap_fails_closed(seed):
    rng = random.Random(f"pcapbad:{seed}")
    blob = bytearray(capture_bytes()[: rng.randint(24, 6000)])
    for _ in range(rng.randint(1, 12)):
        i = rng.randrange(len(blob))
        blob[i] = rng.choice([0, 0xFF, rng.randrange(256)])
    if seed % 3 == 0:   # timestamps of the first records far in the future or negative-looking
        blob[24:28] = b"\xff\xff\xff\xff"
    try:
        evs = PcapAnalyzer("p").analyze_file(io.BytesIO(bytes(blob)))
    except PcapError:
        return
    res = Normalizer().normalize([RawRecord("t", "pcap", "pcap", ev) for ev in evs])
    for ev in res.events:
        assert not well_formed(ev)


# ------------------------------------------------------------------ application-layer parsers
@pytest.mark.parametrize("seed", range(80))
def test_protocol_parsers_on_mutated_valid_messages(seed):
    rng = random.Random(f"proto:{seed}")
    msgs = [
        (parse_dns, dns_msg(rng.randrange(65536), rng.choice(["a.b", "x" * 63 + ".com", "deep." * 20 + "io"]),
                            qtype=rng.choice([1, 28, 16, 255]), answers=["192.0.2.%d" % rng.randint(1, 254)] *
                            rng.randint(0, 3), response=rng.random() < 0.5)),
        (parse_http_request, rng.choice([b"GET /a?b=c HTTP/1.1\r\nHost: h\r\nUser-Agent: x\r\n\r\n",
                                         b"POST /login HTTP/1.0\r\nContent-Length: 5\r\n\r\nu=a&p=b",
                                         b"CONNECT h:443 HTTP/1.1\r\n\r\n"])),
        (parse_client_hello, client_hello(rng.choice(["a.example", "x" * 200, "\u00e9.example".encode("idna").decode()]))),
    ]
    for fn, msg in msgs:
        for kind in ("flip", "truncate", "splice"):
            m = _mutate(msg, rng, kind)
            try:
                out = fn(m)
            except DECODE_ERRORS:
                continue
            assert out is None or isinstance(out, dict)


@pytest.mark.parametrize("cut", range(0, 96))
def test_every_truncation_of_the_container_header_fails_closed(cut):
    for blob in (_pcapng(list(packets())[:2], "<", None), _pcapng(list(packets())[:2], ">", 9), capture_bytes()):
        try:
            evs = PcapAnalyzer("cut").analyze_file(io.BytesIO(blob[:cut]))
        except PcapError:
            continue
        assert isinstance(evs, list)
