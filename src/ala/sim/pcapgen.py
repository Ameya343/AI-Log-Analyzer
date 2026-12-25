"""Craft packets and write attack-scenario pcaps (for tests, demos and Wireshark training)."""
from __future__ import annotations

import ipaddress
import random
import struct
from pathlib import Path

from ..pcap.reader import PcapWriter

MAC = {"gw": "00:11:22:33:44:01", "ws": "00:11:22:33:44:15", "dns": "00:11:22:33:44:35",
       "srv": "00:11:22:33:44:20", "evil": "de:ad:be:ef:00:66"}


def _mac(s: str) -> bytes:
    return bytes(int(x, 16) for x in s.split(":"))


def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def eth(src: str, dst: str, etype: int, payload: bytes) -> bytes:
    return _mac(dst) + _mac(src) + struct.pack("!H", etype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, 64, proto, 0,
                      ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(sport: int, dport: int, flags: int, payload: bytes = b"", seq: int = 1000, ack: int = 0) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(l)]) + l.encode() for l in name.split(".") if l) + b"\0"


def dns_msg(tid: int, name: str, qtype: int = 1, answers: list[str] | None = None, response: bool = False,
            rcode: int = 0, ttl: int = 300) -> bytes:
    flags = (0x8180 | rcode) if response else 0x0100
    answers = answers or []
    body = struct.pack("!HHHHHH", tid, flags, 1, len(answers), 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)
    for a in answers:
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + ipaddress.IPv4Address(a).packed
    return body


def arp_reply(sender_mac: str, sender_ip: str, target_mac: str, target_ip: str) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + _mac(sender_mac) + ipaddress.IPv4Address(sender_ip).packed + \
        _mac(target_mac) + ipaddress.IPv4Address(target_ip).packed
    return eth(sender_mac, target_mac, 0x0806, body)


def client_hello(sni: str) -> bytes:
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    groups = struct.pack("!HHH", 10, 6, 4) + struct.pack("!HH", 29, 23)
    ecpf = struct.pack("!HHB", 11, 2, 1) + b"\x00"
    exts = sni_ext + groups + ecpf
    ciphers = struct.pack("!HHHH", 0x0A0A, 0x1301, 0x1302, 0xC02F)
    body = struct.pack("!H", 0x0303) + bytes(32) + b"\x00" + struct.pack("!H", len(ciphers)) + ciphers + \
        b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def write_scenario(path: str | Path, seed: int = 3, t0: float = 1795690000.0) -> Path:
    rng = random.Random(seed)
    ws, dns_srv, srv, gw = "10.0.0.15", "10.0.0.53", "10.0.5.20", "10.0.0.1"
    out = Path(path)
    with PcapWriter(out) as w:
        t = t0
        # normal TLS session with SNI
        w.write(t, eth(MAC["ws"], MAC["gw"], 0x0800, ipv4(ws, "142.250.0.10", 6, tcp(50000, 443, 0x02))))
        w.write(t + 0.01, eth(MAC["gw"], MAC["ws"], 0x0800, ipv4("142.250.0.10", ws, 6, tcp(443, 50000, 0x12))))
        w.write(t + 0.02, eth(MAC["ws"], MAC["gw"], 0x0800, ipv4(ws, "142.250.0.10", 6, tcp(50000, 443, 0x18,
                                                                                            client_hello("www.google.com")))))
        w.write(t + 0.5, eth(MAC["ws"], MAC["gw"], 0x0800, ipv4(ws, "142.250.0.10", 6, tcp(50000, 443, 0x11))))
        # legitimate ARP for the gateway, then a poisoning reply
        w.write(t + 1, arp_reply(MAC["gw"], gw, MAC["ws"], ws))
        w.write(t + 5, arp_reply(MAC["evil"], gw, MAC["ws"], ws))
        # DNS query with two conflicting answers (spoofing race)
        w.write(t + 6, eth(MAC["ws"], MAC["dns"], 0x0800, ipv4(ws, dns_srv, 17, udp(53000, 53, dns_msg(
            4242, "portal.corpbank.com")))))
        w.write(t + 6.001, eth(MAC["evil"], MAC["ws"], 0x0800, ipv4(dns_srv, ws, 17, udp(53, 53000, dns_msg(
            4242, "portal.corpbank.com", answers=["203.0.113.66"], response=True, ttl=30)))))
        w.write(t + 6.02, eth(MAC["dns"], MAC["ws"], 0x0800, ipv4(dns_srv, ws, 17, udp(53, 53000, dns_msg(
            4242, "portal.corpbank.com", answers=["198.51.100.80"], response=True, ttl=3600)))))
        # HTTP Basic authentication in cleartext
        req = (b"GET /admin HTTP/1.1\r\nHost: legacy-crm.example\r\nUser-Agent: curl/8.5\r\n"
               b"Authorization: Basic Y2Fyb2w6V2ludGVyMjAyNiE=\r\n\r\n")
        w.write(t + 7, eth(MAC["ws"], MAC["gw"], 0x0800, ipv4(ws, "198.51.100.120", 6, tcp(50100, 80, 0x02))))
        w.write(t + 7.01, eth(MAC["gw"], MAC["ws"], 0x0800, ipv4("198.51.100.120", ws, 6, tcp(80, 50100, 0x12))))
        w.write(t + 7.02, eth(MAC["ws"], MAC["gw"], 0x0800, ipv4(ws, "198.51.100.120", 6, tcp(50100, 80, 0x18, req))))
        # beaconing every 60 s to a C2 address
        for i in range(12):
            bt = t + 10 + 60 * i + rng.uniform(-1, 1)
            sp = 51000 + i
            w.write(bt, eth(MAC["ws"], MAC["gw"], 0x0800, ipv4(ws, "198.51.100.23", 6, tcp(sp, 443, 0x02))))
            w.write(bt + 0.02, eth(MAC["gw"], MAC["ws"], 0x0800, ipv4("198.51.100.23", ws, 6, tcp(443, sp, 0x12))))
            w.write(bt + 0.04, eth(MAC["ws"], MAC["gw"], 0x0800, ipv4(ws, "198.51.100.23", 6, tcp(
                sp, 443, 0x18, client_hello("cdn.evil-c2.net") + bytes(300)))))
        # port scan of a server: SYNs answered by RSTs
        for i, port in enumerate(range(1, 121)):
            st = t + 800 + i * 0.01
            w.write(st, eth(MAC["evil"], MAC["srv"], 0x0800, ipv4("10.0.0.66", srv, 6, tcp(40000 + i, port, 0x02))))
            w.write(st + 0.001, eth(MAC["srv"], MAC["evil"], 0x0800, ipv4(srv, "10.0.0.66", 6, tcp(port, 40000 + i,
                                                                                                    0x14))))
    return out
