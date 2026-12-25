"""Protocol decoding: link layers, IPv4/IPv6, TCP/UDP/ICMP, ARP, DNS, HTTP, TLS ClientHello (SNI, JA3),
and cleartext login detection. Every parser checks bounds; malformed input raises ValueError."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import struct
from dataclasses import dataclass, field
from typing import Any

ETH_IPV4, ETH_IPV6, ETH_ARP, ETH_VLAN, ETH_QINQ = 0x0800, 0x86DD, 0x0806, 0x8100, 0x88A8
IPV6_EXT = {0, 43, 44, 60, 51, 135}


@dataclass
class Packet:
    ts: float
    src_mac: str | None = None
    dst_mac: str | None = None
    ip_version: int = 0
    src: str | None = None
    dst: str | None = None
    proto: int = 0
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int = 0
    payload: bytes = b""
    length: int = 0
    arp: dict[str, Any] | None = None
    fragment: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def decode(ts: float, linktype: int, data: bytes) -> Packet | None:
    p = Packet(ts=ts, length=len(data))
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            return None
        p.dst_mac, p.src_mac = _mac(data[0:6]), _mac(data[6:12])
        etype = struct.unpack("!H", data[12:14])[0]
        off = 14
        while etype in (ETH_VLAN, ETH_QINQ) and len(data) >= off + 4:
            etype = struct.unpack("!H", data[off + 2:off + 4])[0]
            off += 4
        body = data[off:]
    elif linktype == 113:  # Linux cooked SLL
        if len(data) < 16:
            return None
        etype = struct.unpack("!H", data[14:16])[0]
        body = data[16:]
    elif linktype == 276:  # SLL2
        if len(data) < 20:
            return None
        etype = struct.unpack("!H", data[0:2])[0]
        body = data[20:]
    elif linktype in (101, 228, 229, 12, 14):  # raw IP
        if not data:
            return None
        etype = ETH_IPV4 if data[0] >> 4 == 4 else ETH_IPV6
        body = data
    elif linktype in (0, 108):  # BSD loopback / null
        if len(data) < 4:
            return None
        fam = struct.unpack("<I", data[:4])[0] if linktype == 0 else struct.unpack("!I", data[:4])[0]
        etype = ETH_IPV4 if fam == 2 else ETH_IPV6
        body = data[4:]
    else:
        return None
    if etype == ETH_ARP:
        if len(body) < 28:
            return None
        htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", body[:8])
        if ptype != 0x0800 or hlen != 6 or plen != 4:
            return None
        p.arp = {"op": op, "sender_mac": _mac(body[8:14]), "sender_ip": str(ipaddress.IPv4Address(body[14:18])),
                 "target_mac": _mac(body[18:24]), "target_ip": str(ipaddress.IPv4Address(body[24:28]))}
        return p
    if etype == ETH_IPV4:
        if len(body) < 20:
            return None
        ihl = (body[0] & 0x0F) * 4
        total = struct.unpack("!H", body[2:4])[0]
        if ihl < 20 or len(body) < ihl:
            return None
        frag = struct.unpack("!H", body[6:8])[0]
        p.ip_version = 4
        p.proto = body[9]
        p.src = str(ipaddress.IPv4Address(body[12:16]))
        p.dst = str(ipaddress.IPv4Address(body[16:20]))
        if frag & 0x1FFF:
            p.fragment = True
            return p
        l4 = body[ihl:max(ihl, min(total, len(body)))] if total else body[ihl:]
    elif etype == ETH_IPV6:
        if len(body) < 40:
            return None
        p.ip_version = 6
        nxt = body[6]
        p.src = str(ipaddress.IPv6Address(body[8:24]))
        p.dst = str(ipaddress.IPv6Address(body[24:40]))
        off = 40
        hops = 0
        while nxt in IPV6_EXT and hops < 8:
            if len(body) < off + 8:
                return p
            if nxt == 44:
                p.fragment = struct.unpack("!H", body[off + 2:off + 4])[0] >> 3 != 0
                nxt, off = body[off], off + 8
            else:
                nxt, off = body[off], off + (body[off + 1] + 1) * 8
            hops += 1
        p.proto = nxt
        l4 = body[off:]
        if p.fragment:
            return p
    else:
        return None
    if p.proto == 6 and len(l4) >= 20:
        p.sport, p.dport = struct.unpack("!HH", l4[:4])
        doff = (l4[12] >> 4) * 4
        p.tcp_flags = l4[13] | ((l4[12] & 1) << 8)
        p.payload = l4[doff:] if doff >= 20 else b""
    elif p.proto == 17 and len(l4) >= 8:
        p.sport, p.dport = struct.unpack("!HH", l4[:4])
        p.payload = l4[8:]
    elif p.proto in (1, 58):
        p.payload = l4[4:] if len(l4) >= 4 else b""
        if l4:
            p.meta["icmp_type"] = l4[0]
    return p


# ------------------------------------------------------------------------- DNS
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 10: "NULL",
         255: "ANY", 65: "HTTPS"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _name(msg: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    jumps = 0
    end = None
    total = 0
    while True:
        if off >= len(msg):
            raise ValueError("DNS name out of bounds")
        ln = msg[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise ValueError("bad DNS pointer")
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if end is None:
                end = off + 2
            jumps += 1
            if jumps > 20 or ptr >= len(msg):
                raise ValueError("DNS compression loop")
            off = ptr
            continue
        if ln & 0xC0:
            raise ValueError("bad DNS label")
        off += 1
        if off + ln > len(msg):
            raise ValueError("DNS label out of bounds")
        labels.append(msg[off:off + ln].decode("ascii", errors="replace"))
        total += ln + 1
        if total > 255:
            raise ValueError("DNS name too long")
        off += ln
    return ".".join(labels), (end if end is not None else off)


def parse_dns(msg: bytes) -> dict[str, Any]:
    if len(msg) < 12:
        raise ValueError("short DNS message")
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", msg[:12])
    if qd > 16 or an > 256:
        raise ValueError("implausible DNS counts")
    off = 12
    questions = []
    for _ in range(qd):
        name, off = _name(msg, off)
        if off + 4 > len(msg):
            raise ValueError("truncated question")
        qtype, _qc = struct.unpack("!HH", msg[off:off + 4])
        off += 4
        questions.append({"name": name, "type": TYPES.get(qtype, str(qtype))})
    answers = []
    for _ in range(an):
        name, off = _name(msg, off)
        if off + 10 > len(msg):
            raise ValueError("truncated answer")
        rtype, _rc, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        if len(rdata) != rdlen:
            raise ValueError("truncated rdata")
        if rtype == 1 and rdlen == 4:
            data: str = str(ipaddress.IPv4Address(rdata))
        elif rtype == 28 and rdlen == 16:
            data = str(ipaddress.IPv6Address(rdata))
        elif rtype in (2, 5, 12):
            data = _name(msg, off)[0]
        elif rtype == 16:
            parts, i = [], 0
            while i < len(rdata):
                ln = rdata[i]
                parts.append(rdata[i + 1:i + 1 + ln].decode("utf-8", errors="replace"))
                i += 1 + ln
            data = "".join(parts)
        else:
            data = rdata.hex()[:200]
        answers.append({"name": name, "type": TYPES.get(rtype, str(rtype)), "ttl": ttl, "data": data})
        off += rdlen
    return {"id": tid, "qr": bool(flags & 0x8000), "rcode": RCODES.get(flags & 0x0F, str(flags & 0x0F)),
            "questions": questions, "answers": answers, "aa": bool(flags & 0x0400)}


# ------------------------------------------------------------------------ HTTP
_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def parse_http_request(payload: bytes) -> dict[str, Any] | None:
    if not payload.startswith(_METHODS):
        return None
    head = payload[:8192].split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    req: dict[str, Any] = {"method": parts[0], "uri": parts[1][:2048], "headers": {}}
    for line in lines[1:60]:
        if ":" in line:
            k, v = line.split(":", 1)
            req["headers"][k.strip().lower()] = v.strip()[:1024]
    auth = req["headers"].pop("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            user = base64.b64decode(auth[6:].strip() + "==").decode("utf-8", "replace").split(":", 1)[0]
        except (ValueError, UnicodeDecodeError):
            user = "?"
        req["basic_auth_user"] = user  # the password is never kept
    return req


_LOGIN = re.compile(rb"^(?:USER\s+(?P<user>\S+)|PASS\s+\S+|\S+\s+LOGIN\s+(?P<iuser>\S+)\s+\S+)", re.I)


def cleartext_login(dport: int | None, payload: bytes) -> str | None:
    """FTP/POP3/IMAP/Telnet-style logins; returns the username (or '?') without keeping the password."""
    if dport not in (21, 23, 110, 143) or not payload:
        return None
    m = _LOGIN.match(payload[:512])
    if not m:
        return None
    user = m.group("user") or m.group("iuser")
    return user.decode("utf-8", "replace")[:100] if user else "?"


# ------------------------------------------------------------------------- TLS
def _grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A


def parse_client_hello(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        off = 9
        version = struct.unpack("!H", payload[off:off + 2])[0]
        off += 2 + 32
        sid = payload[off]
        off += 1 + sid
        cs_len = struct.unpack("!H", payload[off:off + 2])[0]
        off += 2
        ciphers = [struct.unpack("!H", payload[off + i:off + i + 2])[0] for i in range(0, cs_len, 2)]
        off += cs_len
        comp = payload[off]
        off += 1 + comp
        ext_total = struct.unpack("!H", payload[off:off + 2])[0] if off + 2 <= len(payload) else 0
        off += 2
        end = min(len(payload), off + ext_total)
        exts, groups, ecpf, sni = [], [], [], None
        while off + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[off:off + 4])
            data = payload[off + 4:off + 4 + elen]
            exts.append(etype)
            if etype == 0 and len(data) >= 5:
                nlen = struct.unpack("!H", data[3:5])[0]
                sni = data[5:5 + nlen].decode("ascii", "replace")
            elif etype == 10 and len(data) >= 2:
                glen = struct.unpack("!H", data[:2])[0]
                groups = [struct.unpack("!H", data[2 + i:4 + i])[0] for i in range(0, min(glen, len(data) - 2), 2)]
            elif etype == 11 and data:
                ecpf = list(data[1:1 + data[0]])
            off += 4 + elen
    except (struct.error, IndexError):
        return None
    fields_ = [str(version), "-".join(str(c) for c in ciphers if not _grease(c)),
               "-".join(str(e) for e in exts if not _grease(e)), "-".join(str(g) for g in groups if not _grease(g)),
               "-".join(str(p) for p in ecpf)]
    ja3_str = ",".join(fields_)
    return {"sni": sni, "version": version, "ja3": hashlib.md5(ja3_str.encode(), usedforsecurity=False).hexdigest(),
            "ja3_string": ja3_str}
