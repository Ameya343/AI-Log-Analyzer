"""DNS server logs: BIND query/response logs, Unbound, dnsmasq and the Windows DNS debug log."""
from __future__ import annotations

import re

from ..schema.event import Event, add_unique, set_if, set_path
from ..util.net import norm_ip
from ..util.text import base_domain, clean_domain, subdomain
from .base import ParseError, Parser, RawRecord
from .syslog_header import parse_header

_BIND_TS = re.compile(r"^(?P<ts>\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<rest>.*)$")
_BIND_QUERY = re.compile(r"client (?:@0x[0-9a-fA-F]+ )?(?P<ip>[0-9a-fA-F:.]+)#(?P<port>\d+)(?: \((?P<qn>[^)]*)\))?: "
                         r"(?:view \S+: )?query: (?P<q>\S+) (?P<cls>\S+) (?P<qt>\S+) (?P<flags>\S*)"
                         r"(?: \((?P<srv>[^)]+)\))?")
_BIND_RESP = re.compile(r"client (?:@0x[0-9a-fA-F]+ )?(?P<ip>[0-9a-fA-F:.]+)#(?P<port>\d+)(?: \([^)]*\))?: "
                        r"(?:view \S+: )?(?:query-)?response: (?P<q>\S+) (?P<cls>\S+) (?P<qt>\S+) (?P<rcode>[A-Z]+)"
                        r"(?: (?P<flags>\S+))?(?: (?P<answers>.*))?$")
_UNBOUND = re.compile(r"(?:info: )?(?P<ip>[0-9a-fA-F:.]+) (?P<q>\S+?)\.? (?P<qt>[A-Z0-9]+) (?P<cls>IN|CH|HS)"
                      r"(?: (?P<rcode>[A-Z]+) (?P<time>[\d.]+) (?P<cached>\d) (?P<size>\d+))?\s*$")
_UNBOUND_TS = re.compile(r"^\[(?P<ts>\d+)\] unbound\[\d+:\d+\] (?P<rest>.*)$")
_DNSMASQ_Q = re.compile(r"query\[(?P<qt>\w+)\] (?P<q>\S+) from (?P<ip>\S+)")
_DNSMASQ_R = re.compile(r"(?:reply|cached|config) (?P<q>\S+) is (?P<ans>\S+)")
_WINDNS = re.compile(r"^(?P<date>\d{1,2}/\d{1,2}/\d{4}) (?P<time>\d{1,2}:\d{2}:\d{2}(?: [AP]M)?) \S+ PACKET\s+\S+ "
                     r"(?P<proto>UDP|TCP)\s+(?P<dir>Rcv|Snd)\s+(?P<ip>\S+)\s+(?P<xid>[0-9a-fA-F]+)\s+(?:(?P<resp>R)\s+)?"
                     r"(?P<op>Q)\s+\[(?P<flags>[^\]]*)\]\s+(?P<qt>\S+)\s+(?P<q>\S+)")
_WIN_LABEL = re.compile(r"\((\d+)\)")


def _win_name(raw: str) -> str:
    parts = _WIN_LABEL.split(raw)
    labels = [parts[i] for i in range(2, len(parts), 2) if parts[i]]
    return ".".join(labels)


def dns_fields(ev: Event, qname: str, qtype: str | None = None, rcode: str | None = None,
               answers: list[dict] | None = None, client: str | None = None, server: str | None = None,
               client_port: int | None = None, dns_type: str = "query", txid: int | str | None = None) -> None:
    name = clean_domain(qname)
    set_path(ev, "dns.question.name", name)
    set_if(ev, "dns.question.type", qtype)
    set_if(ev, "dns.question.class", "IN")
    if name:
        set_path(ev, "dns.question.registered_domain", base_domain(name))
        sub = subdomain(name)
        if sub:
            set_path(ev, "dns.question.subdomain", sub)
    set_if(ev, "dns.response_code", rcode)
    set_path(ev, "dns.type", dns_type)
    if txid is not None:
        set_path(ev, "dns.id", str(txid))
    if answers:
        set_path(ev, "dns.answers", answers)
        for a in answers:
            ip = norm_ip(a.get("data"))
            if ip:
                add_unique(ev, "dns.resolved_ip", ip)
    c = norm_ip(client)
    if c:
        set_path(ev, "source.ip", c)
        if client_port:
            set_path(ev, "source.port", int(client_port))
    s = norm_ip(server)
    if s:
        set_path(ev, "destination.ip", s)
        set_path(ev, "destination.port", 53)
    set_path(ev, "network.protocol", "dns")
    ev["event"].update({"category": ["network"], "type": ["protocol", "info"],
                        "action": "dns-query" if dns_type == "query" else "dns-answer", "outcome": "success"})
    ev["ala"]["category"] = "dns"


def _bind_answers(text: str | None) -> list[dict]:
    out = []
    for part in (text or "").split(";"):
        bits = part.strip().split()
        if len(bits) >= 5 and bits[2] == "IN":
            out.append({"name": bits[0].rstrip("."), "ttl": int(bits[1]) if bits[1].isdigit() else None,
                        "type": bits[3], "data": bits[4].rstrip(".")})
    return out


class DNSParser(Parser):
    names = ("dns", "bind", "named", "unbound", "dnsmasq", "windows_dns", "dns_server")

    def parse(self, rec: RawRecord) -> list[Event]:
        line = rec.text().rstrip("\r\n")
        ts = None
        host = rec.meta.get("sender_host")
        msg = line
        product = rec.source_type
        hdr = parse_header(line)
        if hdr is not None:
            ts, msg, host, product = hdr.ts, hdr.msg, hdr.host or host, hdr.program.lower()
        else:
            m = _BIND_TS.match(line)
            if m:
                ts, msg, product = m["ts"], m["rest"], "named"
            m = _UNBOUND_TS.match(line)
            if m:
                ts, msg, product = int(m["ts"]), m["rest"], "unbound"
        m = _WINDNS.match(line)
        if m:
            ev = self.make(rec, f"{m['date']} {m['time']}", original=line, product="windows", service="dns-server")
            is_resp = bool(m["resp"])
            rcode = None
            fm = re.search(r"(NOERROR|NXDOMAIN|SERVFAIL|REFUSED|FORMERR|NOTIMP)", m["flags"])
            if fm:
                rcode = fm.group(1)
            dns_fields(ev, _win_name(m["q"]), m["qt"], rcode, client=m["ip"], dns_type="answer" if is_resp else "query",
                       txid=int(m["xid"], 16))
            return [self._host(ev, host)]
        for rx, kind in ((_BIND_RESP, "bind-resp"), (_BIND_QUERY, "bind"), (_DNSMASQ_Q, "dnsmasq"),
                         (_DNSMASQ_R, "dnsmasq-r"), (_UNBOUND, "unbound")):
            m = rx.search(msg)
            if not m:
                continue
            svc = "named" if kind.startswith("bind") else kind.split("-")[0]
            ev = self.make(rec, ts, original=line, product="linux" if svc != "unbound" or product else "linux",
                           service=svc)
            if kind == "bind":
                dns_fields(ev, m["q"], m["qt"], client=m["ip"], client_port=int(m["port"]), server=m["srv"])
                set_if(ev, "dns.header_flags", list(m["flags"]) if m["flags"] else None)
            elif kind == "bind-resp":
                dns_fields(ev, m["q"], m["qt"], m["rcode"], _bind_answers(m["answers"]), client=m["ip"],
                           client_port=int(m["port"]), dns_type="answer")
            elif kind == "unbound":
                dns_fields(ev, m["q"], m["qt"], m["rcode"], client=m["ip"], dns_type="answer" if m["rcode"] else
                           "query")
            elif kind == "dnsmasq":
                dns_fields(ev, m["q"], m["qt"], client=m["ip"])
            else:
                ans = m["ans"]
                if ans.upper() == "NXDOMAIN":
                    dns_fields(ev, m["q"], None, "NXDOMAIN", dns_type="answer")
                else:
                    dns_fields(ev, m["q"], None, "NOERROR", [{"data": ans.strip("<>")}], dns_type="answer")
            ev["event"].update({"module": "dns", "dataset": f"dns.{svc}"})
            return [self._host(ev, host)]
        raise ParseError("unrecognised DNS log line")

    @staticmethod
    def _host(ev: Event, host: str | None) -> Event:
        if host:
            ev["host"] = {"name": host, "hostname": host.split(".")[0]}
        return ev
