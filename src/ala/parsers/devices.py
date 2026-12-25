"""Network devices and hypervisors: Cisco IOS/ASA and VMware ESXi over syslog, FortiGate key=value logs."""
from __future__ import annotations

import re

from ..schema.event import Event, set_if, set_path
from ..util.net import norm_ip
from ..util.text import truncate
from .base import ParseError, Parser, RawRecord
from .network import flow_fields
from .syslog_header import SyslogHeader, parse_header

_CISCO = re.compile(r"%(?P<fac>[A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)??)-(?P<sev>[0-7])-(?P<code>[A-Z0-9_]+): (?P<text>.*)$", re.S)
_CISCO_CMD = re.compile(r"[Uu]ser:?\s?'?(?P<user>[^\s',]+)'?.{0,80}?(?:logged command:|executed the '|cmd ?=)\s?(?P<cmd>[^'\r\n]*)")
_ASA_CONN = re.compile(r"(?P<what>Built|Teardown|Deny) (?:\w+ )?(?P<proto>TCP|UDP|tcp|udp)\b.*?"
                       r"[\w.-]+:(?P<a>[0-9a-fA-F.:]+)/(?P<ap>\d+).*? (?:to|dst) [\w.-]+:(?P<b>[0-9a-fA-F.:]+)/(?P<bp>\d+)")
_ESXI = {"hostd", "vpxa", "vobd", "vmkernel", "vmkwarning", "vmauthd", "esxishell", "rhttpproxy", "esxcli", "vmsyslogd"}
_ESXI_CMD = re.compile(r"^\[(?P<user>[^\]]{1,64})\]: ?(?P<cmd>.+)$", re.S)
_FROM_IP = re.compile(r"(?:from|\[Source:|source|rip=|addr=) ?\(?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
_KV = re.compile(r'(\w[\w-]*)=(?:"((?:[^"\\]|\\.)*)"|(\S*))')


def is_device_message(hdr: SyslogHeader) -> str | None:
    """The Rust shipper (clients/rust, linux.rs) sends every line this could accept on unparsed; keep the two together."""
    if "%" in (hdr.msg[:1], hdr.program[:1]) and _CISCO.match(_cisco_text(hdr)):
        return "cisco"
    prog = hdr.program.lower()
    if prog in _ESXI or (prog == "shell" and _ESXI_CMD.match(hdr.msg)):
        return "esxi"
    return None


def _cisco_text(hdr: SyslogHeader) -> str:
    return hdr.msg if hdr.msg.startswith("%") else f"{hdr.program}: {hdr.msg}"


def cisco(ev: Event, hdr: SyslogHeader) -> None:
    m = _CISCO.match(_cisco_text(hdr))
    ev["ala"].update({"product": "cisco", "service": "syslog"})
    ev["host"]["os"] = {"type": "network", "family": "cisco"}
    ev.pop("process", None)
    if not m:
        return
    code = f"{m['fac']}-{m['sev']}-{m['code']}"
    ev["event"].update({"code": code, "category": ["configuration"], "type": ["info"], "action": code.lower(),
                        "module": "cisco"})
    c = _CISCO_CMD.search(m["text"])
    if c:                                                   # command accounting: who typed what on the device
        ev["ala"].update({"service": "aaa", "category": "network_device_command"})
        set_path(ev, "process.command_line", truncate(c["cmd"].strip(), 2048))
        set_path(ev, "user.name", c["user"])
        ev["event"].update({"type": ["change"], "action": "device-command"})
        return
    f = _ASA_CONN.search(m["text"])
    if f:
        flow_fields(ev, src=f["a"], sport=f["ap"], dst=f["b"], dport=f["bp"], transport=f["proto"],
                    allowed=f["what"] != "Deny", action="asa-" + f["what"].lower())
        ev["ala"]["category"] = "firewall"
        return
    ip = _FROM_IP.search(m["text"])
    if ip:
        set_if(ev, "source.ip", norm_ip(ip["ip"]))
    if m["code"] in ("LOGIN_FAILED", "LOGIN_SUCCESS"):
        u = re.search(r"\[user: ([^\]]{1,128})\]", m["text"])
        set_if(ev, "user.name", u[1] if u else None)
        ev["event"].update({"category": ["authentication"], "type": ["start"], "action": "device-login",
                            "outcome": "success" if m["code"] == "LOGIN_SUCCESS" else "failure"})


def esxi(ev: Event, hdr: SyslogHeader) -> None:
    ev["ala"].update({"product": "esxi", "service": hdr.program.lower()})
    ev["host"]["os"] = {"type": "esxi", "family": "esxi"}
    m = _ESXI_CMD.match(hdr.msg)
    if m:
        ev["ala"]["category"] = "process_creation"
        set_path(ev, "user.name", m["user"])
        cmd = truncate(m["cmd"].strip(), 2048)
        set_path(ev, "process.command_line", cmd)
        set_path(ev, "process.executable", cmd.split(" ")[0])
        ev["event"].update({"category": ["process"], "type": ["start"], "action": "exec", "module": "esxi"})
        return
    ip = _FROM_IP.search(hdr.msg)
    if ip:
        set_if(ev, "source.ip", norm_ip(ip["ip"]))
    ev["event"].update({"category": ["host"], "type": ["info"], "action": f"esxi-{hdr.program.lower()}", "module": "esxi"})


class FortiGateParser(Parser):
    names = ("fortigate", "fortios")

    def parse(self, rec: RawRecord) -> list[Event]:
        line = rec.text().strip()
        d = {m[1]: m[2] if m[2] is not None else m[3] for m in _KV.finditer(line)}
        if "logid" not in d or "type" not in d:
            raise ParseError("not a FortiGate log line")
        hdr = parse_header(line)
        ts = f"{d['date']}T{d['time']}{_zone(d.get('tz'))}" if "date" in d and "time" in d else hdr.ts if hdr else None
        kind = d["type"].lower()
        ev = self.make(rec, ts, original=line, product="fortigate", service=kind)
        if d.get("devname"):
            ev["host"] = {"name": d["devname"], "hostname": d["devname"]}
        if kind in ("traffic", "utm") and d.get("srcip"):
            allowed = d.get("action", "") not in ("deny", "blocked", "block", "dropped", "reset", "ip-conn")
            flow_fields(ev, src=d.get("srcip"), sport=d.get("srcport"), dst=d.get("dstip"), dport=d.get("dstport"),
                        transport=d.get("proto"), app=d.get("service"), bytes_out=d.get("sentbyte"),
                        bytes_in=d.get("rcvdbyte"), duration_s=d.get("duration"), allowed=allowed,
                        action="fortigate-" + d.get("action", "flow"))
            ev["ala"]["category"] = "firewall"
            set_if(ev, "destination.domain", d.get("hostname"))
        else:
            ev["event"].update({"category": ["authentication"] if "login" in d.get("logdesc", "").lower() else
                                ["configuration"], "type": ["change"], "action": d.get("logdesc") or d.get("action") or "event",
                                "outcome": "failure" if d.get("status") in ("failed", "failure") else "success"})
            ip = norm_ip(d.get("srcip") or d.get("remip"))
            if ip:
                set_path(ev, "source.ip", ip)
        set_if(ev, "user.name", d.get("user"))
        ev["message"] = truncate(d.get("msg") or line, 2048)
        ev["ala"]["native"] = {k: truncate(v, 1024) for k, v in list(d.items())[:120]}
        return [ev]


def _zone(v: str | None) -> str:
    m = re.fullmatch(r"([+-]\d{2}):?(\d{2})", v or "")
    return f"{m[1]}:{m[2]}" if m else "Z"
