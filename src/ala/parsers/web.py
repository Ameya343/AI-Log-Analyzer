"""Web access logs: Apache/nginx, IIS (W3C), Squid, and the load balancers and CDNs of the cloud vendors."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from ..schema.event import Event, set_if, set_path
from ..util.net import norm_ip
from ..util.text import truncate
from .base import ParseError, Parser, RawRecord, SkipRecord, as_text, to_int

_CLF = re.compile(r'^(?:(?P<vhost>[\w.-]+(?::\d+)?) )?(?P<ip>[0-9A-Fa-f.:]+) \S+ (?P<user>.{1,256}?) \[(?P<ts>[^\]]{10,40})\] '
                  r'"(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}|-) (?P<bytes>\d+|-)'
                  r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
_SQUID = re.compile(r"^(?P<ts>\d{9,11}\.\d{1,6})\s+(?P<ms>\d+) (?P<ip>\S+) (?P<res>[A-Z_]+)/(?P<status>\d{3}) (?P<bytes>\d+) "
                    r"(?P<method>[A-Z]+) (?P<url>\S+) (?P<user>\S+) (?P<hier>[A-Z_]+)/(?P<peer>\S+)(?: (?P<type>\S+))?$")


def web_event(ev: Event, *, client: Any, method: Any = None, url: Any = None, host: Any = None, status: Any = None,
              agent: Any = None, referrer: Any = None, user: Any = None, sent: Any = None, received: Any = None,
              server: Any = None, blocked: bool | None = None, content_type: Any = None) -> Event:
    """One web request in ECS. ``url`` may be a path or a complete address; Sigma names such as ``cs-uri-query``
    resolve to these fields."""
    ip = norm_ip(client)
    if ip:
        set_path(ev, "source.ip", ip)
    set_if(ev, "http.request.method", (as_text(method) or "").upper() or None)
    url = as_text(url)
    if url and url != "-":
        url = truncate(url, 8192)
        set_path(ev, "url.original", url)
        try:
            u = urlsplit(url if "://" in url or url.startswith("/") else "//" + url)
            set_if(ev, "url.path", u.path or None)
            set_if(ev, "url.query", u.query or None)
            host = _dash(host) or u.hostname
            last = u.path.rsplit("/", 1)[-1]
            if "." in last:
                set_if(ev, "url.extension", last.rsplit(".", 1)[-1][:16].lower())
        except ValueError:                             # a deliberately broken address stays readable in url.original
            pass
    host = as_text(host)
    set_if(ev, "url.domain", host.split(":")[0].lower() if host and host != "-" else None)
    code = to_int(status)
    set_if(ev, "http.response.status_code", code)
    set_if(ev, "http.request.referrer", _dash(referrer))
    set_if(ev, "http.response.mime_type", _dash(content_type))
    set_if(ev, "user_agent.original", _dash(agent))
    set_if(ev, "user.name", _dash(user))
    set_if(ev, "http.response.bytes", to_int(sent))
    set_if(ev, "http.request.bytes", to_int(received))
    dst = norm_ip(server)
    if dst:
        set_path(ev, "destination.ip", dst)
    failed = bool(blocked) or (code is not None and code >= 400)
    ev["event"].update({"category": ["web"], "type": ["access", "denied"] if blocked else ["access"],
                        "action": "web-request-blocked" if blocked else "web-request",
                        "outcome": "failure" if failed else "success"})
    if not ev["ala"].get("category"):
        ev["ala"]["category"] = "http"
    return ev


def _dash(value: Any) -> str | None:
    v = as_text(value)
    return None if v in (None, "", "-") else truncate(v, 4096)


def _unescape(v: str | None) -> str | None:
    return v.replace('\\"', '"') if v else v


class W3CReader:
    """Extended W3C log format (IIS, CloudFront): the ``#Fields`` line names the columns."""

    def __init__(self, default: str = "") -> None:
        self.fields = default.split()

    def row(self, line: str) -> dict[str, str]:
        if line.startswith("#"):
            if line.lower().startswith("#fields:"):
                self.fields = line[8:].split()
            raise SkipRecord()
        if not self.fields:
            raise ParseError("W3C log without a #Fields line")
        parts = line.split("\t") if "\t" in line else line.split(" ")
        if len(parts) < min(5, len(self.fields)):
            raise ParseError("short W3C log line")
        return {k.lower(): v for k, v in zip(self.fields, parts)}


def _plus(v: str | None) -> str | None:
    return v.replace("+", " ") if v else v


class WebAccessParser(Parser):
    """``web_access`` recognises the common formats; ``iis`` needs its #Fields line; ``squid`` is a forward proxy."""

    names = ("web_access", "apache", "nginx", "iis", "squid", "proxy")

    def __init__(self) -> None:
        self._w3c = W3CReader()

    def parse(self, rec: RawRecord) -> list[Event]:
        line = rec.text().strip("\r\n")
        if not line.strip():
            raise SkipRecord()
        m = _CLF.match(line)
        if m:
            service = rec.source_type.lower() if rec.source_type.lower() in ("apache", "nginx") else "access"
            ev = self.make(rec, _clf_time(m["ts"]), original=line, product="web", service=service, category="webserver")
            method, _, rest = (_unescape(m["req"]) or "").partition(" ")
            url = rest.rsplit(" HTTP/", 1)[0] if rest else method
            return [web_event(ev, client=m["ip"], method=method if rest else None, url=url, host=m["vhost"],
                              status=m["status"], agent=_unescape(m["ua"]), referrer=_unescape(m["ref"]),
                              user=m["user"], sent=m["bytes"])]
        m = _SQUID.match(line)
        if m:
            ev = self.make(rec, float(m["ts"]), original=line, product="squid", service="proxy", category="proxy")
            return [web_event(ev, client=m["ip"], method=m["method"], url=m["url"], status=m["status"], user=m["user"],
                              sent=m["bytes"], server=m["peer"], blocked="DENIED" in m["res"], content_type=m["type"])]
        d = self._w3c.row(line)
        ev = self.make(rec, f"{d.get('date', '')}T{d.get('time', '')}Z", original=line, product="windows", service="iis",
                       category="webserver")
        query = d.get("cs-uri-query", "-")
        url = d.get("cs-uri-stem", "-") + ("" if query in ("-", "") else "?" + query)
        return [web_event(ev, client=d.get("c-ip"), method=d.get("cs-method"), url=url, host=d.get("cs-host"),
                          status=d.get("sc-status"), agent=_plus(d.get("cs(user-agent)")),
                          referrer=_plus(d.get("cs(referer)")), user=d.get("cs-username"), sent=d.get("sc-bytes"),
                          received=d.get("cs-bytes"), server=d.get("s-ip"))]


_MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def _clf_time(v: str) -> str:
    """``10/Oct/2026:13:55:36 +0200`` as ISO 8601."""
    m = re.match(r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}:\d{2}:\d{2})(?: ([+-]\d{2})(\d{2}))?$", v)
    if not m or m[2] not in _MONTHS:
        raise ParseError(f"bad access log time {v[:40]!r}")
    return f"{m[3]}-{_MONTHS[m[2]]:02d}-{m[1]}T{m[4]}{m[5] or '+00'}:{m[6] or '00'}"


def quoted_fields(line: str) -> list[str]:
    """Splits a log line at spaces, keeping "quoted" and [bracketed] parts together."""
    out: list[str] = []
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"|\[([^\]]*)\]|(\S+)', line):
        out.append(next(g for g in m.groups() if g is not None))
    return out


