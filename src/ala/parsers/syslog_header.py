"""RFC 3164 / RFC 5424 syslog header parsing shared by line-based parsers."""
from __future__ import annotations

import re
from dataclasses import dataclass

_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ver>\d{1,2})\s(?P<ts>\S+)\s(?P<host>\S+)\s(?P<app>\S+)\s(?P<procid>\S+)\s"
    r"(?P<msgid>\S+)\s(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+)\s?(?P<msg>.*)$", re.S)
_RFC3164 = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}(?:\.\d+)?|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$", re.S)
_NOHOST = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<prog>[^\s:\[]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$", re.S)

FACILITIES = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
              "ftp", "ntp", "security", "console", "solaris-cron", "local0", "local1", "local2", "local3",
              "local4", "local5", "local6", "local7"]
SEVERITIES = ["emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"]


@dataclass
class SyslogHeader:
    ts: str | None
    host: str | None
    program: str
    pid: int | None
    msg: str
    facility: str | None = None
    severity: str | None = None
    structured: str | None = None


def _pri(value: str | None) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    p = int(value)
    fac, sev = p // 8, p % 8
    return (FACILITIES[fac] if fac < len(FACILITIES) else str(fac)), SEVERITIES[sev]


def parse_header(line: str) -> SyslogHeader | None:
    m = _RFC5424.match(line)
    if m:
        fac, sev = _pri(m["pri"])
        app = m["app"] if m["app"] != "-" else ""
        pid = int(m["procid"]) if m["procid"].isdigit() else None
        msg = m["msg"]
        if msg.startswith("\ufeff"):
            msg = msg[1:]
        return SyslogHeader(m["ts"], None if m["host"] == "-" else m["host"], app, pid, msg, fac, sev,
                            None if m["sd"] == "-" else m["sd"])
    m = _RFC3164.match(line)
    if m:
        fac, sev = _pri(m["pri"])
        return SyslogHeader(m["ts"], m["host"], m["prog"], int(m["pid"]) if m["pid"] else None, m["msg"], fac, sev)
    m = _NOHOST.match(line)
    if m:
        fac, sev = _pri(m["pri"])
        return SyslogHeader(m["ts"], None, m["prog"], int(m["pid"]) if m["pid"] else None, m["msg"], fac, sev)
    return None
