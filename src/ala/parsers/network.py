"""Network and IDS/IPS sources: firewalls (iptables, pfSense, Windows Firewall, CEF), Zeek,
Suricata EVE and Snort.

IDS alerts become ``event.kind = alert`` with ``ala.external_alert`` describing the
signature, severity and any ATT&CK IDs in the rule metadata, so the detection layer can
fold them into incidents next to ALA's own detections.
"""
from __future__ import annotations

import re
from typing import Any

from ..schema.event import Event, add_unique, get, set_if, set_path
from ..util.net import norm_ip
from .base import ParseError, Parser, RawRecord, SkipRecord, as_dict, as_text, to_float, to_int
from .dns import dns_fields
from .syslog_header import parse_header

_TRANSPORTS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "ipv6-icmp", "47": "gre", "50": "esp"}


def _port(v: Any) -> int | None:
    try:
        p = int(str(v).strip())
        return p if 0 <= p <= 65535 else None
    except (TypeError, ValueError):
        return None


def _int(v: Any) -> int | None:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def flow_fields(ev: Event, *, src: Any, sport: Any = None, dst: Any = None, dport: Any = None,
                transport: Any = None, app: str | None = None, bytes_out: Any = None, bytes_in: Any = None,
                pkts_out: Any = None, pkts_in: Any = None, duration_s: Any = None, allowed: bool | None = True,
                action: str = "network-flow", state: str | None = None) -> None:
    s, d = norm_ip(src), norm_ip(dst)
    if s:
        set_path(ev, "source.ip", s)
    if d:
        set_path(ev, "destination.ip", d)
    if _port(sport) is not None and s:
        set_path(ev, "source.port", _port(sport))
    if _port(dport) is not None and d:
        set_path(ev, "destination.port", _port(dport))
    t = str(transport).lower() if transport not in (None, "") else None
    if t:
        set_path(ev, "network.transport", _TRANSPORTS.get(t, t))
    set_if(ev, "network.protocol", app.lower() if isinstance(app, str) and app not in ("-", "") else None)
    bo, bi, po, pi = _int(bytes_out), _int(bytes_in), _int(pkts_out), _int(pkts_in)
    if bo is not None:
        set_path(ev, "source.bytes", bo)
    if bi is not None:
        set_path(ev, "destination.bytes", bi)
    if po is not None:
        set_path(ev, "source.packets", po)
    if pi is not None:
        set_path(ev, "destination.packets", pi)
    if bo is not None or bi is not None:
        set_path(ev, "network.bytes", (bo or 0) + (bi or 0))
    if po is not None or pi is not None:
        set_path(ev, "network.packets", (po or 0) + (pi or 0))
    dur = to_float(duration_s)
    if dur is not None and 0 <= dur < 1e9:
        set_path(ev, "event.duration", int(dur * 1e9))
    set_if(ev, "network.state", state)
    types = ["connection"]
    if allowed is True:
        types.append("allowed")
    elif allowed is False:
        types.append("denied")
    ev["event"].update({"category": ["network"], "type": types, "action": action,
                        "outcome": "failure" if allowed is False else "success"})
    ev["ala"].setdefault("category", "network_connection")


def external_alert(ev: Event, *, source: str, sig_id: str, name: str, severity: int, category: str | None = None,
                   techniques: list[str] | None = None, tactics: list[str] | None = None,
                   action: str | None = None) -> None:
    """``severity`` is a 0-100 score already mapped from the product's own scale.

    Values come straight from third-party alerts, so anything that is not text is coerced or dropped here.
    """
    sig_id = as_text(sig_id) or "unknown"
    name = as_text(name) or f"{source} alert"
    category = as_text(category)
    action = as_text(action)
    techniques = [t for t in techniques or [] if isinstance(t, str)]
    tactics = [t for t in tactics or [] if isinstance(t, str)]
    severity = max(0, min(100, to_int(severity, 50) or 0))
    ev["event"]["kind"] = "alert"
    ev["rule"] = {"id": sig_id, "name": name}
    if category:
        ev["rule"]["category"] = category
    ev["ala"]["external_alert"] = {"source": source, "id": sig_id, "name": name, "score": int(severity),
                                   "category": category, "techniques": techniques or [], "tactics": tactics or [],
                                   "action": action}
    ev["event"]["severity"] = int(severity)


# ----------------------------------------------------------------------------- firewalls
_IPT_KV = re.compile(r"\b([A-Z]+)=(\S*)")
_CEF_HDR = re.compile(r"CEF:(?P<ver>\d+)\|(?P<rest>.*)$", re.S)
_CEF_KV = re.compile(r"(?:^|\s)([A-Za-z0-9_.\-\[\]]+)=((?:[^=\\]|\\.)*?)(?=\s+[A-Za-z0-9_.\-\[\]]+=|\s*$)", re.S)
_WINFW = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<action>ALLOW|DROP|INFO-EVENTS-LOST)"
                    r" (?P<proto>\S+) (?P<src>\S+) (?P<dst>\S+) (?P<sport>\S+) (?P<dport>\S+) (?P<size>\S+)"
                    r"(?: (?P<rest>.*))?$")


def _split_cef_header(rest: str) -> list[str]:
    parts, cur, i = [], [], 0
    while i < len(rest) and len(parts) < 6:
        ch = rest[i]
        if ch == "\\" and i + 1 < len(rest):
            cur.append(rest[i + 1])
            i += 2
            continue
        if ch == "|":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    parts.append(rest[i:])
    return parts


class FirewallParser(Parser):
    names = ("firewall", "iptables", "netfilter", "ufw", "pfsense", "filterlog", "windows_firewall", "cef")

    def parse(self, rec: RawRecord) -> list[Event]:
        text = rec.text().rstrip("\r\n")
        if "CEF:" in text:
            return [self._cef(rec, text)]
        m = _WINFW.match(text)
        if m:
            return [self._winfw(rec, text, m)]
        hdr = parse_header(text)
        msg = hdr.msg if hdr else text
        ts = hdr.ts if hdr else None
        host = (hdr.host if hdr else None) or rec.meta.get("sender_host")
        if " SRC=" in f" {msg}" and " DST=" in msg:
            return [self._iptables(rec, text, msg, ts, host)]
        if (hdr and hdr.program.lower() == "filterlog") or re.match(r"^\d*,[^,]*,[^,]*,\d+,", msg):
            return [self._pfsense(rec, text, msg, ts, host)]
        raise ParseError("unrecognised firewall log")

    def _host(self, ev: Event, host: str | None) -> None:
        if host:
            ev["observer"] = {"name": host, "type": "firewall"}

    def _iptables(self, rec: RawRecord, text: str, msg: str, ts: Any, host: str | None) -> Event:
        kv = {k: v for k, v in _IPT_KV.findall(msg)}
        prefix = msg.split("IN=", 1)[0]
        denied = bool(re.search(r"(?i)drop|block|reject|deny", prefix))
        ev = self.make(rec, ts, original=text, product="linux", service="iptables", category="firewall")
        self._host(ev, host)
        flow_fields(ev, src=kv.get("SRC"), sport=kv.get("SPT"), dst=kv.get("DST"), dport=kv.get("DPT"),
                    transport=kv.get("PROTO"), allowed=not denied,
                    action="firewall-" + ("deny" if denied else "allow"))
        set_if(ev, "observer.ingress.interface.name", kv.get("IN"))
        set_if(ev, "observer.egress.interface.name", kv.get("OUT"))
        if " SYN " in f" {msg} " and " ACK " not in f" {msg} ":
            set_path(ev, "network.tcp_flags", ["SYN"])
        set_if(ev, "rule.name", prefix.strip().strip(":[] ") or None)
        return ev

    def _pfsense(self, rec: RawRecord, text: str, msg: str, ts: Any, host: str | None) -> Event:
        f = msg.split(",")
        if len(f) < 9:
            raise ParseError("short filterlog record")
        ev = self.make(rec, ts, original=text, product="pfsense", service="filterlog", category="firewall")
        self._host(ev, host)
        action, direction, ipver = f[6], f[7], f[8]
        try:
            if ipver == "4":
                proto, src, dst, rest = f[16].lower(), f[18], f[19], f[20:]
            else:
                proto, src, dst, rest = f[12].lower(), f[15], f[16], f[17:]
        except IndexError as exc:
            raise ParseError("malformed filterlog record") from exc
        sport = rest[0] if proto in ("tcp", "udp") and rest else None
        dport = rest[1] if proto in ("tcp", "udp") and len(rest) > 1 else None
        flow_fields(ev, src=src, sport=sport, dst=dst, dport=dport, transport=proto, allowed=action == "pass",
                    action=f"firewall-{'allow' if action == 'pass' else 'deny'}")
        set_path(ev, "network.direction", "inbound" if direction == "in" else "outbound")
        set_if(ev, "observer.ingress.interface.name", f[4])
        set_if(ev, "rule.id", f[0])
        if proto == "tcp" and len(rest) > 3 and rest[3] == "S":
            set_path(ev, "network.tcp_flags", ["SYN"])
        return ev

    def _winfw(self, rec: RawRecord, text: str, m: re.Match) -> Event:
        if m["action"] == "INFO-EVENTS-LOST":
            raise SkipRecord()
        ev = self.make(rec, f"{m['date']}T{m['time']}", original=text, product="windows",
                       service="windows-firewall", category="firewall")
        allowed = m["action"] == "ALLOW"
        flow_fields(ev, src=m["src"], sport=m["sport"], dst=m["dst"], dport=m["dport"], transport=m["proto"],
                    allowed=allowed, action=f"firewall-{'allow' if allowed else 'deny'}")
        rest = (m["rest"] or "").split()
        if rest and rest[-1] in ("SEND", "RECEIVE"):
            set_path(ev, "network.direction", "outbound" if rest[-1] == "SEND" else "inbound")
        return ev

    def _cef(self, rec: RawRecord, text: str) -> Event:
        idx = text.index("CEF:")
        prefix = text[:idx]
        m = _CEF_HDR.match(text[idx:])
        if not m:
            raise ParseError("bad CEF header")
        parts = _split_cef_header(m["rest"])
        if len(parts) < 7:
            raise ParseError("CEF header needs 7 fields")
        vendor, product, version, sig, name, sev, ext = parts[:7]
        kv = {k: v.replace("\\=", "=").replace("\\n", "\n").replace("\\\\", "\\").strip()
              for k, v in _CEF_KV.findall(ext)}
        hdr = parse_header(prefix + "x: y") if prefix.strip() else None
        ts = kv.get("rt") or kv.get("end") or (hdr.ts if hdr else None)
        ev = self.make(rec, ts, original=text, product=product.lower().replace(" ", "_") or "cef", service="cef")
        ev["observer"] = {"vendor": vendor, "product": product, "version": version}
        set_if(ev, "observer.hostname", kv.get("dvchost"))
        act = (kv.get("act") or "").lower()
        allowed = None if not act else not any(w in act for w in ("deny", "drop", "block", "reject"))
        flow_fields(ev, src=kv.get("src"), sport=kv.get("spt"), dst=kv.get("dst"), dport=kv.get("dpt"),
                    transport=kv.get("proto"), bytes_out=kv.get("out"), bytes_in=kv.get("in"), allowed=allowed,
                    action=f"cef-{act}" if act else "cef-event")
        set_if(ev, "user.name", kv.get("suser"))
        set_if(ev, "user.target.name", kv.get("duser"))
        set_if(ev, "source.domain", kv.get("shost"))
        set_if(ev, "destination.domain", kv.get("dhost"))
        set_if(ev, "url.original", kv.get("request"))
        set_if(ev, "message", kv.get("msg"))
        set_if(ev, "file.name", kv.get("fname"))
        labels = {kv[f"cs{i}Label"]: kv[f"cs{i}"] for i in range(1, 7) if f"cs{i}Label" in kv and f"cs{i}" in kv}
        if labels:
            ev["labels"] = labels
        try:
            sev_n = int(float(sev))
        except ValueError:
            sev_n = {"low": 3, "medium": 5, "high": 8, "very-high": 10}.get(sev.lower(), 0)
        ev["ala"]["native"] = dict(kv, deviceVendor=vendor, deviceProduct=product, signatureId=sig, name=name,
                                   severity=sev)
        if sev_n >= 7 or "alert" in (kv.get("cat", "") + name).lower():
            external_alert(ev, source=f"cef:{product}", sig_id=sig, name=name, severity=min(100, sev_n * 10),
                           category=kv.get("cat"))
        return ev


# ---------------------------------------------------------------------------------- Zeek
ZEEK_NOTICE_TECHNIQUES = {
    "Scan::Port_Scan": ["T1046"], "Scan::Address_Scan": ["T1046"], "SSH::Password_Guessing": ["T1110.001"],
    "SSH::Login_By_Password_Guesser": ["T1110.001", "T1078"], "DNS::External_Name": [],
    "HTTP::SQL_Injection_Attacker": ["T1190"], "HTTP::SQL_Injection_Victim": ["T1190"],
    "FTP::Bruteforcing": ["T1110"], "SSL::Invalid_Server_Cert": [], "Heartbleed::SSL_Heartbeat_Attack": ["T1190"],
}


class ZeekParser(Parser):
    names = ("zeek", "bro", "zeek_conn", "zeek_dns", "zeek_http", "zeek_ssl", "zeek_notice", "zeek_ssh")

    def __init__(self) -> None:
        self._fields: list[str] | None = None
        self._path: str | None = None
        self._sep = "\t"

    def parse(self, rec: RawRecord) -> list[Event]:
        p = rec.payload
        if isinstance(p, dict):
            doc = p
        else:
            line = rec.text().rstrip("\r\n")
            if line.startswith("#"):
                self._header(line)
                raise SkipRecord()
            if line.lstrip().startswith("{"):
                doc = rec.json()
            else:
                if not self._fields:
                    raise ParseError("Zeek TSV line before #fields header")
                vals = line.split(self._sep)
                doc = {k: (None if v in ("-", "(empty)") else v) for k, v in zip(self._fields, vals)}
                for k in ("answers", "TTLs"):
                    if isinstance(doc.get(k), str):
                        doc[k] = doc[k].split(",")
        path = doc.get("_path") or self._path or (rec.source_type.split("_", 1)[1] if "_" in rec.source_type
                                                  else None) or self._guess(doc)
        ev = self.make(rec, doc.get("ts"), original=rec.payload if isinstance(rec.payload, str) else doc,
                       raw_event_id=f"{doc.get('uid')}:{path}:{doc.get('trans_id') or doc.get('trans_depth') or ''}"
                       if doc.get("uid") else None, product="zeek", service=path)
        ev["ala"]["native"] = {k: v for k, v in doc.items() if not isinstance(v, (dict,))}
        ev["event"].update({"module": "zeek", "dataset": f"zeek.{path}"})
        set_if(ev, "zeek.session_id", doc.get("uid"))
        o_h, o_p, r_h, r_p = (doc.get("id.orig_h") or get(doc, "id.orig_h"), doc.get("id.orig_p") or
                              get(doc, "id.orig_p"), doc.get("id.resp_h") or get(doc, "id.resp_h"),
                              doc.get("id.resp_p") or get(doc, "id.resp_p"))
        if path == "conn":
            flow_fields(ev, src=o_h, sport=o_p, dst=r_h, dport=r_p, transport=doc.get("proto"),
                        app=doc.get("service"), bytes_out=doc.get("orig_bytes"), bytes_in=doc.get("resp_bytes"),
                        pkts_out=doc.get("orig_pkts"), pkts_in=doc.get("resp_pkts"), duration_s=doc.get("duration"),
                        state=doc.get("conn_state"), allowed=None)
            set_if(ev, "zeek.connection.history", doc.get("history"))
        elif path == "dns":
            answers = []
            ttls = doc.get("TTLs") if isinstance(doc.get("TTLs"), list) else []
            raw_answers = doc.get("answers")
            for i, a in enumerate(raw_answers if isinstance(raw_answers, list) else []):
                ans = {"data": a}
                if i < len(ttls):
                    try:
                        ans["ttl"] = int(float(ttls[i]))
                    except (TypeError, ValueError):
                        pass
                answers.append(ans)
            dns_fields(ev, doc.get("query") or "", doc.get("qtype_name"), doc.get("rcode_name"), answers,
                       client=o_h, server=r_h, client_port=_port(o_p),
                       dns_type="answer" if doc.get("rcode_name") else "query", txid=doc.get("trans_id"))
            set_if(ev, "network.transport", doc.get("proto"))
        elif path == "http":
            flow_fields(ev, src=o_h, sport=o_p, dst=r_h, dport=r_p, transport="tcp", app="http", allowed=None,
                        action="http-request")
            set_if(ev, "http.request.method", doc.get("method"))
            set_if(ev, "url.domain", doc.get("host"))
            set_if(ev, "url.path", doc.get("uri"))
            set_if(ev, "user_agent.original", doc.get("user_agent"))
            set_if(ev, "http.response.status_code", _int(doc.get("status_code")))
            set_if(ev, "http.request.body.bytes", _int(doc.get("request_body_len")))
            set_if(ev, "http.response.body.bytes", _int(doc.get("response_body_len")))
            if doc.get("password") not in (None, "-", ""):
                ev["ala"]["cleartext_credentials"] = {"protocol": "http", "username": doc.get("username")}
                ev["ala"]["native"].pop("password", None)
            ev["event"]["category"] = ["network", "web"]
        elif path == "ssl":
            flow_fields(ev, src=o_h, sport=o_p, dst=r_h, dport=r_p, transport="tcp", app="tls", allowed=None,
                        action="tls-session")
            set_if(ev, "tls.version", doc.get("version"))
            set_if(ev, "tls.cipher", doc.get("cipher"))
            set_if(ev, "tls.client.server_name", doc.get("server_name"))
            set_if(ev, "destination.domain", doc.get("server_name"))
            set_if(ev, "tls.client.ja3", doc.get("ja3"))
            set_if(ev, "tls.server.ja3s", doc.get("ja3s"))
            if doc.get("validation_status") not in (None, "ok"):
                set_path(ev, "tls.server.validation_status", doc.get("validation_status"))
        elif path == "ssh":
            flow_fields(ev, src=o_h, sport=o_p, dst=r_h, dport=r_p, transport="tcp", app="ssh", allowed=None,
                        action="ssh-session")
            ok = str(doc.get("auth_success")).lower() == "true"
            if doc.get("auth_success") is not None:
                ev["event"].update({"category": ["network", "authentication"],
                                    "action": "ssh-login" if ok else "ssh-login-failed",
                                    "outcome": "success" if ok else "failure"})
            set_if(ev, "ala.auth_attempts", _int(doc.get("auth_attempts")))
        elif path == "notice":
            note = doc.get("note") or "notice"
            src = doc.get("src") or o_h
            flow_fields(ev, src=src, dst=doc.get("dst") or r_h, dport=doc.get("p") or r_p, allowed=None,
                        action="zeek-notice")
            external_alert(ev, source="zeek", sig_id=note, name=doc.get("msg") or note, severity=55,
                           category=note.split("::")[0], techniques=ZEEK_NOTICE_TECHNIQUES.get(note, []))
        else:
            flow_fields(ev, src=o_h, sport=o_p, dst=r_h, dport=r_p, allowed=None, action=f"zeek-{path}")
        return [ev]

    def _header(self, line: str) -> None:
        if line.startswith("#separator"):
            sep = line.split(" ", 1)[1].strip() if " " in line else "\\x09"
            self._sep = bytes(sep, "utf-8").decode("unicode_escape") if sep.startswith("\\x") else sep
        elif line.startswith("#fields"):
            self._fields = line.split(self._sep)[1:]
        elif line.startswith("#path"):
            self._path = line.split(self._sep)[1].strip() if self._sep in line else line.split()[1]

    @staticmethod
    def _guess(doc: dict) -> str:
        if "conn_state" in doc or "orig_bytes" in doc:
            return "conn"
        if "query" in doc and ("qtype_name" in doc or "trans_id" in doc):
            return "dns"
        if "method" in doc and "uri" in doc:
            return "http"
        if "server_name" in doc or "cipher" in doc:
            return "ssl"
        if "note" in doc:
            return "notice"
        if "auth_success" in doc:
            return "ssh"
        return "unknown"


# ------------------------------------------------------------------------------ Suricata
SURICATA_SEVERITY = {1: 85, 2: 60, 3: 35, 4: 20}


class SuricataParser(Parser):
    names = ("suricata", "eve", "suricata_eve")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        if not isinstance(doc, dict):
            raise ParseError("EVE record must be a JSON object")
        etype = doc.get("event_type")
        if etype in ("stats", None):
            raise SkipRecord()
        flow_id = doc.get("flow_id")
        ev = self.make(rec, doc.get("timestamp"), original=rec.payload if isinstance(rec.payload, str) else doc,
                       raw_event_id=f"{flow_id}:{etype}:{doc.get('tx_id', '')}:{get(doc, 'alert.signature_id', '')}"
                       if flow_id else None, product="suricata", service=etype)
        ev["event"].update({"module": "suricata", "dataset": f"suricata.{etype}"})
        ev["observer"] = {"type": "ids", "vendor": "OISF", "product": "Suricata"}
        set_if(ev, "observer.hostname", doc.get("host"))
        set_if(ev, "observer.ingress.interface.name", doc.get("in_iface"))
        flow = as_dict(doc.get("flow"))
        app = doc.get("app_proto")
        flow_fields(ev, src=doc.get("src_ip"), sport=doc.get("src_port"), dst=doc.get("dest_ip"),
                    dport=doc.get("dest_port"), transport=doc.get("proto"), app=app if app != "failed" else None,
                    bytes_out=flow.get("bytes_toserver"), bytes_in=flow.get("bytes_toclient"),
                    pkts_out=flow.get("pkts_toserver"), pkts_in=flow.get("pkts_toclient"), allowed=None,
                    action=f"suricata-{etype}", state=flow.get("state"))
        set_if(ev, "suricata.flow_id", str(flow_id) if flow_id else None)
        if etype == "alert":
            a = as_dict(doc.get("alert"))
            meta = as_dict(a.get("metadata"))

            def _strs(v: Any) -> list[str]:
                return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
            techniques = _strs(meta.get("mitre_technique_id"))
            tactics = _strs(meta.get("mitre_tactic_id"))
            sev = SURICATA_SEVERITY.get(to_int(a.get("severity"), 3) or 3, 35)
            sig_sev = [s.lower() for s in _strs(meta.get("signature_severity"))]
            if "major" in sig_sev:
                sev = max(sev, 75)
            if "critical" in sig_sev:
                sev = max(sev, 90)
            external_alert(ev, source="suricata", sig_id=f"{a.get('gid', 1)}:{a.get('signature_id')}:{a.get('rev', 0)}",
                           name=a.get("signature", "suricata alert"), severity=sev, category=a.get("category"),
                           techniques=techniques, tactics=tactics, action=a.get("action"))
        dns = doc.get("dns")
        if isinstance(dns, dict):
            queries = dns.get("queries") if isinstance(dns.get("queries"), list) else []
            first = as_dict(queries[0]) if queries else {}
            query = as_text(dns.get("rrname")) or as_text(first.get("rrname"))
            qtype = as_text(dns.get("rrtype")) or as_text(first.get("rrtype"))
            raw_answers = dns.get("answers") if isinstance(dns.get("answers"), list) else []
            answers = [{"name": a.get("rrname"), "type": a.get("rrtype"), "ttl": a.get("ttl"), "data": a.get("rdata")}
                       for a in raw_answers if isinstance(a, dict)]
            dns_type = "answer" if dns.get("type") in ("answer", "response") or dns.get("rcode") else "query"
            dns_fields(ev, query or "", qtype, dns.get("rcode"), answers, client=doc.get("src_ip") if dns_type ==
                       "query" else doc.get("dest_ip"), server=doc.get("dest_ip") if dns_type == "query"
                       else doc.get("src_ip"), dns_type=dns_type, txid=dns.get("id"))
        http = doc.get("http")
        if isinstance(http, dict):
            set_if(ev, "url.domain", http.get("hostname"))
            set_if(ev, "url.path", http.get("url"))
            set_if(ev, "http.request.method", http.get("http_method"))
            set_if(ev, "user_agent.original", http.get("http_user_agent"))
            set_if(ev, "http.response.status_code", _int(http.get("status")))
            add_unique(ev, "event.category", "web")
        tls = doc.get("tls")
        if isinstance(tls, dict):
            set_if(ev, "tls.client.server_name", tls.get("sni"))
            set_if(ev, "destination.domain", tls.get("sni"))
            set_if(ev, "tls.version", tls.get("version"))
            set_if(ev, "tls.client.ja3", get(tls, "ja3.hash"))
            set_if(ev, "tls.server.ja3s", get(tls, "ja3s.hash"))
            set_if(ev, "tls.client.ja4", tls.get("ja4"))
            set_if(ev, "tls.server.subject", tls.get("subject"))
            set_if(ev, "tls.server.issuer", tls.get("issuerdn"))
        ev["ala"]["native"] = {k: v for k, v in doc.items() if k not in ("payload", "packet", "payload_printable")}
        return [ev]


# --------------------------------------------------------------------------------- Snort
_SNORT_FAST = re.compile(r"^(?P<ts>\S+)\s+\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+\"?(?P<msg>.*?)\"?\s+"
                         r"\[\*\*\]\s+(?:\[Classification: (?P<cls>[^\]]*)\]\s+)?\[Priority: (?P<prio>\d+)\]\s+"
                         r"\{(?P<proto>[^}]+)\}\s+(?P<src>\S+?)(?::(?P<sport>\d+))?\s+->\s+(?P<dst>\S+?)"
                         r"(?::(?P<dport>\d+))?\s*$")
SNORT_PRIORITY = {1: 85, 2: 60, 3: 35, 4: 20}


def _split_ap(ap: Any) -> tuple[str | None, str | None]:
    if not ap:
        return None, None
    s = str(ap)
    if s.count(":") > 1 and not s.startswith("["):  # IPv6 address with :port suffix
        host, _, port = s.rpartition(":")
        return host, port
    if ":" in s:
        host, port = s.rsplit(":", 1)
        return host.strip("[]"), port
    return s, None


class SnortParser(Parser):
    names = ("snort", "snort_fast", "snort_json")

    def parse(self, rec: RawRecord) -> list[Event]:
        p = rec.payload
        if isinstance(p, dict) or (isinstance(p, str) and p.lstrip().startswith("{")):
            doc = rec.json()
            src, sport = doc.get("src_addr"), doc.get("src_port")
            if not src:
                src, sport = _split_ap(doc.get("src_ap"))
            dst, dport = doc.get("dst_addr"), doc.get("dst_port")
            if not dst:
                dst, dport = _split_ap(doc.get("dst_ap"))
            rule = str(doc.get("rule") or f"{doc.get('gid', 1)}:{doc.get('sid')}:{doc.get('rev', 0)}")
            ts = doc.get("timestamp") or doc.get("seconds")
            ev = self.make(rec, ts, original=p if isinstance(p, str) else doc, product="snort", service="alert")
            flow_fields(ev, src=src, sport=sport, dst=dst, dport=dport, transport=doc.get("proto"),
                        app=doc.get("service"), allowed=None, action="snort-alert")
            prio = to_int(doc.get("priority"), 3) or 3
            external_alert(ev, source="snort", sig_id=rule, name=doc.get("msg") or "snort alert",
                           severity=SNORT_PRIORITY.get(prio, 35), category=doc.get("class"), action=doc.get("action"))
            ev["ala"]["native"] = {k: v for k, v in doc.items() if k != "b64_data"}
        else:
            line = rec.text().strip()
            m = _SNORT_FAST.match(line)
            if not m:
                raise ParseError("unrecognised Snort alert")
            ev = self.make(rec, m["ts"], original=line, product="snort", service="alert")
            flow_fields(ev, src=m["src"], sport=m["sport"], dst=m["dst"], dport=m["dport"], transport=m["proto"],
                        allowed=None, action="snort-alert")
            external_alert(ev, source="snort", sig_id=f"{m['gid']}:{m['sid']}:{m['rev']}", name=m["msg"],
                           severity=SNORT_PRIORITY.get(int(m["prio"]), 35), category=m["cls"])
        ev["observer"] = {"type": "ids", "product": "Snort"}
        ev["event"].update({"module": "snort", "dataset": "snort.alert"})
        return [ev]
