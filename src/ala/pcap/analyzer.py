"""Turns packets into ECS events for the pipeline (flows, DNS, HTTP, TLS) plus packet-level alerts
that logs cannot show: ARP cache poisoning, DNS spoofing races and unsolicited answers, and non-DNS
traffic on port 53."""
from __future__ import annotations

import struct
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from ..parsers.base import RawRecord
from ..util.timeutil import MAX_EPOCH, MIN_EPOCH, to_iso
from .decode import Packet, cleartext_login, decode, parse_client_hello, parse_dns, parse_http_request
from .reader import iter_packets

IDLE_TIMEOUT = 60.0
ACTIVE_TIMEOUT = 300.0
SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04


@dataclass
class Flow:
    proto: int
    a: str
    ap: int | None
    b: str
    bp: int | None
    first: float
    last: float
    a_pkts: int = 0
    a_bytes: int = 0
    b_pkts: int = 0
    b_bytes: int = 0
    syn: bool = False
    synack: bool = False
    fin: bool = False
    rst_from_b: bool = False
    app: dict[str, Any] = field(default_factory=dict)


def _ts(t: float) -> str:
    return to_iso(datetime.fromtimestamp(t, timezone.utc))


def _ev(t: float, action: str, **fields: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {"@timestamp": _ts(t), "event": {"kind": "event", "category": ["network"],
                                                          "type": ["connection"], "action": action,
                                                          "module": "pcap", "dataset": f"pcap.{action}"},
                          "ala": {"product": "pcap", "service": action.split("-")[0],
                                  "category": "network_connection"}}
    for path, v in fields.items():
        if v is None:
            continue
        cur = ev
        parts = path.split(".")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = v
    return ev


class PcapAnalyzer:
    def __init__(self, sensor: str = "pcap") -> None:
        self.sensor = sensor
        self.flows: dict[tuple, Flow] = {}
        self.arp: dict[str, tuple[str, float]] = {}
        self.arp_replies: dict[str, deque] = {}
        self.dns_q: dict[tuple, dict[str, Any]] = {}
        self.dns_clients: set[str] = set()
        self.stats = {"packets": 0, "decoded": 0, "malformed": 0, "events": 0, "alerts": 0}
        self._fired: set[tuple] = set()

    # ------------------------------------------------------------------ entry
    def analyze_file(self, path: str | Path | BinaryIO) -> list[dict[str, Any]]:
        out = list(self.iter_events(iter_packets(path)))
        out.extend(self.flush())
        return out

    def iter_events(self, packets: Iterator[Any]) -> Iterator[dict[str, Any]]:
        for raw in packets:
            self.stats["packets"] += 1
            if not (MIN_EPOCH <= raw.ts <= MAX_EPOCH):
                self.stats["malformed"] += 1     # corrupt or absurd capture timestamp (cannot be a datetime)
                continue
            try:
                p = decode(raw.ts, raw.linktype, raw.data)
            except (ValueError, struct.error, IndexError):
                self.stats["malformed"] += 1
                continue
            if p is None:
                continue
            self.stats["decoded"] += 1
            for ev in self.packet(p):
                self.stats["events"] += 1
                yield ev

    def records(self, events: list[dict[str, Any]], tenant: str, source_id: str) -> list[RawRecord]:
        return [RawRecord(tenant, source_id, "pcap", ev, meta={"origin": "internal"}) for ev in events]

    # ---------------------------------------------------------------- packets
    def packet(self, p: Packet) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        out.extend(self._expire(p.ts))
        if p.arp:
            out.extend(self._arp(p))
            return out
        if not p.src or p.fragment:
            return out
        if p.proto in (6, 17) and 53 in (p.sport, p.dport):
            out.extend(self._dns(p))
        self._flow(p, out)
        return out

    def _alert(self, t: float, sig: str, name: str, score: int, techniques: list[str], src: str | None,
               dst: str | None, labels: list[str] | None = None, **extra: Any) -> dict[str, Any]:
        self.stats["alerts"] += 1
        ev = _ev(t, "pcap-alert", **{"source.ip": src, "destination.ip": dst, "observer.name": self.sensor,
                                     "observer.type": "sensor", "rule.id": sig, "rule.name": name})
        ev["event"]["kind"] = "alert"
        ev["ala"]["external_alert"] = {"source": "pcap", "id": sig, "name": name, "score": score,
                                       "techniques": techniques, "tactics": [], "category": "packet-analysis"}
        ev["ala"]["pcap"] = extra
        if labels:
            ev["tags"] = labels
        return ev

    def _arp(self, p: Packet) -> list[dict[str, Any]]:
        a = p.arp or {}
        out = []
        ip, mac = a["sender_ip"], a["sender_mac"]
        if ip == "0.0.0.0":  # nosec B104 - ARP probe address, not a bind
            return out
        known = self.arp.get(ip)
        if a["op"] == 2:
            q = self.arp_replies.setdefault(mac, deque(maxlen=200))
            q.append(p.ts)
            while q and q[0] < p.ts - 10:
                q.popleft()
            if len(q) > 30 and ("flood", mac) not in self._fired:
                self._fired.add(("flood", mac))
                out.append(self._alert(p.ts, "arp-reply-flood", f"ARP reply flood from {mac}", 70, ["T1557.002"],
                                       ip, None, ["arp-spoofing"], mac=mac, replies_10s=len(q)))
        if known and known[0] != mac and ("arp", ip, mac) not in self._fired:
            self._fired.add(("arp", ip, mac))
            out.append(self._alert(p.ts, "arp-ip-mac-change", f"{ip} moved from MAC {known[0]} to {mac} "
                                   "(possible ARP cache poisoning)", 75, ["T1557.002"], ip, None, ["arp-spoofing"],
                                   old_mac=known[0], new_mac=mac))
        if not known or known[0] == mac:
            self.arp[ip] = (mac, p.ts)
        return out

    def _dns(self, p: Packet) -> list[dict[str, Any]]:
        payload = p.payload[2:] if p.proto == 6 and len(p.payload) > 2 else p.payload
        try:
            msg = parse_dns(payload)
        except (ValueError, struct.error, UnicodeDecodeError):
            if p.dport == 53 and len(p.payload) > 30 and ("non-dns", p.src) not in self._fired:
                self._fired.add(("non-dns", p.src))
                return [self._alert(p.ts, "non-dns-on-53", "Non-DNS traffic to port 53 (possible tunnel)", 50,
                                    ["T1572"], p.src, p.dst, bytes=len(p.payload))]
            return []
        if not msg["questions"]:
            return []
        q = msg["questions"][0]
        out: list[dict[str, Any]] = []
        if not msg["qr"]:
            self.dns_clients.add(p.src)
            self.dns_q[(p.src, p.sport, msg["id"], q["name"].lower())] = {"server": p.dst, "ts": p.ts, "answers": None}
            if len(self.dns_q) > 50_000:
                for k in list(self.dns_q)[:10_000]:
                    del self.dns_q[k]
            client, server, ctype = p.src, p.dst, "query"
        else:
            client, server, ctype = p.dst, p.src, "answer"
            key = (p.dst, p.dport, msg["id"], q["name"].lower())
            pending = self.dns_q.get(key)
            answers = sorted(a["data"] for a in msg["answers"] if a["type"] in ("A", "AAAA"))
            if pending is None:
                if p.dst in self.dns_clients and ("unsolicited", key) not in self._fired:
                    self._fired.add(("unsolicited", key))
                    out.append(self._alert(p.ts, "dns-unsolicited-response", f"Unsolicited DNS answer for {q['name']}",
                                           60, ["T1557"], p.src, p.dst, ["dns-spoofing"], answers=answers))
            else:
                if pending["answers"] is not None and pending["answers"] != answers and p.ts - pending["ts"] < 5:
                    out.append(self._alert(p.ts, "dns-spoof-race", f"Conflicting DNS answers for {q['name']} "
                                           "(spoofing race)", 85, ["T1557"], p.src, p.dst, ["dns-spoofing"],
                                           first=pending["answers"], second=answers))
                elif pending["server"] != p.src:
                    out.append(self._alert(p.ts, "dns-wrong-server", f"DNS answer for {q['name']} came from "
                                           f"{p.src}, query went to {pending['server']}", 70, ["T1557"], p.src, p.dst,
                                           ["dns-spoofing"]))
                pending["answers"] = answers
        ev = _ev(p.ts, f"dns-{ctype}", **{"source.ip": client, "destination.ip": server,
                                          "source.port": p.sport if ctype == "query" else p.dport,
                                          "destination.port": 53, "network.protocol": "dns",
                                          "network.transport": "tcp" if p.proto == 6 else "udp",
                                          "dns.id": str(msg["id"]), "dns.type": ctype,
                                          "dns.question.name": q["name"].lower().rstrip("."),
                                          "dns.question.type": q["type"],
                                          "dns.response_code": msg["rcode"] if ctype == "answer" else None,
                                          "observer.name": self.sensor})
        ev["ala"]["category"] = "dns"
        if ctype == "answer":
            ev["dns"]["answers"] = msg["answers"][:20]
            ips = [a["data"] for a in msg["answers"] if a["type"] in ("A", "AAAA")]
            if ips:
                ev["dns"]["resolved_ip"] = ips
        from ..util.text import base_domain, subdomain
        name = ev["dns"]["question"]["name"]
        ev["dns"]["question"]["registered_domain"] = base_domain(name)
        if subdomain(name):
            ev["dns"]["question"]["subdomain"] = subdomain(name)
        out.append(ev)
        return out

    def _flow(self, p: Packet, out: list[dict[str, Any]]) -> None:
        k1 = (p.proto, p.src, p.sport, p.dst, p.dport)
        k2 = (p.proto, p.dst, p.dport, p.src, p.sport)
        f = self.flows.get(k1) or self.flows.get(k2)
        if f is None:
            if p.proto == 6 and p.tcp_flags & SYN and p.tcp_flags & ACK:  # first seen is the SYN-ACK
                f = Flow(p.proto, p.dst, p.dport, p.src, p.sport, p.ts, p.ts)
                self.flows[k2] = f
            else:
                f = Flow(p.proto, p.src, p.sport, p.dst, p.dport, p.ts, p.ts)
                self.flows[k1] = f
        from_a = p.src == f.a and p.sport == f.ap
        size = len(p.payload)
        if from_a:
            f.a_pkts += 1
            f.a_bytes += size
        else:
            f.b_pkts += 1
            f.b_bytes += size
        f.last = p.ts
        if p.proto == 6:
            if p.tcp_flags & SYN and not p.tcp_flags & ACK:
                f.syn = True
            if p.tcp_flags & SYN and p.tcp_flags & ACK:
                f.synack = True
            if p.tcp_flags & FIN:
                f.fin = True
            if p.tcp_flags & RST and not from_a:
                f.rst_from_b = True
        if p.payload and from_a and len(f.app) < 6:
            if "http" not in f.app:
                req = parse_http_request(p.payload)
                if req:
                    f.app["http"] = req
                    ev = _ev(p.ts, "http-request", **{
                        "source.ip": f.a, "source.port": f.ap, "destination.ip": f.b, "destination.port": f.bp,
                        "network.protocol": "http", "network.transport": "tcp", "http.request.method": req["method"],
                        "url.path": req["uri"], "url.domain": req["headers"].get("host"),
                        "user_agent.original": req["headers"].get("user-agent"), "observer.name": self.sensor})
                    if req.get("basic_auth_user"):
                        ev["ala"]["cleartext_credentials"] = {"protocol": "http-basic", "username":
                                                              req["basic_auth_user"]}
                    out.append(ev)
            if "tls" not in f.app:
                hello = parse_client_hello(p.payload)
                if hello:
                    f.app["tls"] = hello
            user = cleartext_login(f.bp, p.payload)
            if user is not None and "login" not in f.app:
                f.app["login"] = user
                proto = {21: "ftp", 23: "telnet", 110: "pop3", 143: "imap"}.get(f.bp or 0, "cleartext")
                ev = _ev(p.ts, f"{proto}-login", **{"source.ip": f.a, "source.port": f.ap, "destination.ip": f.b,
                                                    "destination.port": f.bp, "network.protocol": proto,
                                                    "network.transport": "tcp", "observer.name": self.sensor})
                ev["ala"]["cleartext_credentials"] = {"protocol": proto, "username": user}
                out.append(ev)
        if p.ts - f.first > ACTIVE_TIMEOUT:
            out.append(self._flow_event(f))
            self.flows.pop(k1, None)
            self.flows.pop(k2, None)

    def _flow_event(self, f: Flow) -> dict[str, Any]:
        if f.proto == 6:
            state = "SF" if f.syn and f.synack and (f.fin or f.b_bytes or f.a_bytes) else (
                "REJ" if f.syn and f.rst_from_b else "S0" if f.syn and not f.synack else "OTH")
        else:
            state = "SF" if f.b_pkts else "S0"
        transport = {6: "tcp", 17: "udp", 1: "icmp", 58: "ipv6-icmp"}.get(f.proto, str(f.proto))
        tls = f.app.get("tls") or {}
        http = f.app.get("http") or {}
        proto = "tls" if tls else "http" if http else ("dns" if 53 in (f.ap, f.bp) else None)
        denied = state in ("REJ", "S0")
        ev = _ev(f.first, "network-flow", **{
            "source.ip": f.a, "source.port": f.ap, "destination.ip": f.b, "destination.port": f.bp,
            "source.bytes": f.a_bytes, "destination.bytes": f.b_bytes, "source.packets": f.a_pkts,
            "destination.packets": f.b_pkts, "network.bytes": f.a_bytes + f.b_bytes,
            "network.packets": f.a_pkts + f.b_pkts, "network.transport": transport, "network.protocol": proto,
            "network.state": state, "event.duration": int((f.last - f.first) * 1e9),
            "tls.client.server_name": tls.get("sni"), "tls.client.ja3": tls.get("ja3"),
            "destination.domain": tls.get("sni") or (http.get("headers") or {}).get("host"),
            "observer.name": self.sensor})
        ev["event"]["outcome"] = "failure" if denied else "success"
        ev["event"]["type"] = ["connection", "denied" if denied else "allowed"]
        return ev

    def _expire(self, now: float) -> list[dict[str, Any]]:
        if len(self.flows) < 512 and int(now) % 5:
            return []
        out = []
        for k in [k for k, f in self.flows.items() if now - f.last > IDLE_TIMEOUT]:
            f = self.flows.pop(k)
            out.append(self._flow_event(f))
        return out

    def flush(self) -> list[dict[str, Any]]:
        out = [self._flow_event(f) for f in self.flows.values()]
        self.flows.clear()
        return out
