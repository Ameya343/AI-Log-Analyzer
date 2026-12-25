"""Dashboards (Simple XML) and alerts (saved searches) for Splunk Enterprise and Splunk Cloud, over the management API."""
from __future__ import annotations

import io
import re
import tarfile
from typing import Any, Callable
from xml.sax.saxutils import escape, quoteattr

import httpx

from ..detect.sigma.convert import SplunkConverter
from .base import Adapter, Choice, Door, Obj, Rendered, SiemError, digest, rows, seg, sub
from .content import (ALERT_RULES, COLUMN_NAMES, DASHBOARDS, LISTS, SEVERITIES, SEVERITY_COLORS, Dashboard, Panel, Where, mark,
                      read_mark)

# what ALA reads and writes of a saved search
FIELDS = ("search", "description", "is_scheduled", "cron_schedule", "dispatch.earliest_time", "dispatch.latest_time",
          "alert_type", "alert_comparator", "alert_threshold", "alert.severity", "alert.track", "alert.digest_mode",
          "alert.suppress", "alert.suppress.fields", "alert.suppress.period", "disabled")
_NAME = r"[A-Za-z0-9%._~()'!*-]{1,300}"
ALLOWED = (("GET", r"/services/server/info"),
           ("GET", rf"/servicesNS/nobody/{_NAME}/(?:saved/searches|data/ui/views)(?:/{_NAME})?"),
           ("POST", rf"/servicesNS/nobody/{_NAME}/(?:saved/searches|data/ui/views)(?:/(?:ALA%20|ala_){_NAME})?"),
           ("DELETE", rf"/servicesNS/nobody/{_NAME}/(?:saved/searches/ALA%20|data/ui/views/ala_){_NAME}"))
BY_HAND = ("ALA - High and critical incidents", "ALA - Critical detections")     # in integrations/splunk
SEVERITY = {"low": 2, "medium": 3, "high": 5, "critical": 6}
_QUOTE = SplunkConverter._q


def f(name: str) -> str:
    return name + "{}" if name in LISTS else name


def terms(where: Where) -> str:
    out = []
    for field, values in where:
        one = [f"{f(field)}=*" if v == "*" else f"{f(field)}={_QUOTE(v)}" for v in values]
        out.append(one[0] if len(one) == 1 else "(" + " OR ".join(one) + ")")
    return " ".join(out)


class Splunk(Adapter):
    product = "Splunk"

    def __init__(self, cfg: dict[str, Any], secrets: dict[str, str], tenant: str,
                 open_client: Callable[..., httpx.Client]) -> None:
        super().__init__(cfg, secrets, tenant, open_client)
        self.app = cfg.get("app") or "search"
        self.index = cfg.get("alert_index") or "ala"
        self.logs = cfg.get("log_index") or "*"
        self.prefix = f"ALA {self.slug}"
        self.http = Door(cfg["url"], ALLOWED, open_client(cfg, {"Authorization": f"Bearer {secrets.get('token', '')}"}),
                         self.product)

    # ------------------------------------------------------------------ talking to Splunk
    def _call(self, method: str, path: str, **kw: Any) -> Any:
        return self.http(method, path, params={"output_mode": "json", **kw.pop("params", {})}, **kw)

    def _path(self, key: str) -> tuple[str, str]:
        kind, _, name = key.partition("/")
        return f"/servicesNS/nobody/{seg(self.app)}/" + {"view": "data/ui/views", "search": "saved/searches"}[kind], name

    def check(self) -> tuple[str, dict[str, Any]]:
        info = self._call("GET", "/services/server/info", what="read the server information")
        content = _entry(info)
        if not content or "version" not in content:
            raise SiemError("this address does not answer like Splunk's management port (usually 8089)")
        self._call("GET", f"/servicesNS/nobody/{seg(self.app)}/saved/searches", params={"count": 1},
                   what=f"read saved searches in the app '{self.app}'")
        version = str(content["version"])[:20]
        return f"connected to Splunk {version}; app '{self.app}'", {"version": version}

    def fetch(self, key: str) -> dict[str, Any] | None:
        base, name = self._path(key)
        return self._state(key, _entry(self._call("GET", f"{base}/{seg(name)}", none=(404,), what="read ALA's objects")))

    @staticmethod
    def _state(key: str, content: dict[str, Any] | None) -> dict[str, Any] | None:
        if content is None:
            return None
        if key.startswith("view/"):
            return {"data": str(content.get("eai:data") or "")}
        return {k: _plain(content.get(k)) for k in FIELDS}

    def _list(self, kind: str) -> list[dict[str, Any]]:
        base, _ = self._path(f"{kind}/")
        name = f"{self.prefix} *" if kind == "search" else f"ala_{self.slug}_*"
        d = self._call("GET", base, params={"count": 0, "search": f'name="{name}"'}, what="list ALA's objects")
        return [e for e in rows(d, "entry") if isinstance(e.get("content"), dict)]

    def overlaps(self) -> list[str]:
        on = []
        for name in BY_HAND:
            try:
                c = _entry(self._call("GET", f"/servicesNS/nobody/ala/saved/searches/{seg(name)}", none=(404,), what="read alerts"))
            except SiemError:                          # no right to look into that app: nothing to say about it
                return []
            if c is not None and _plain(c.get("disabled")) != "1" and _plain(c.get("is_scheduled")) == "1":
                on.append(name)
        return [f"The Splunk app 'ala', installed by hand, already alerts on the same things ({', '.join(on)}). Switch those "
                "searches off, or leave the alerts out here, else each incident is reported twice."] if on else []

    def prefetch(self) -> None:
        for e in self._list("search"):
            key = f"search/{e.get('name')}"
            self._seen[key] = self._state(key, e["content"])

    def listed(self) -> list[str]:
        out = []
        for kind in ("search", "view"):
            for e in self._list(kind):
                key = f"{kind}/{e.get('name')}"
                self._seen[key] = self._state(key, e["content"])
                m = self.mark_of(key, self._seen[key] or {})
                if m and m[0] == self.slug:
                    out.append(key)
        return out

    def store(self, key: str, state: dict[str, Any] | None) -> None:
        base, name = self._path(key)
        what = "create dashboards" if key.startswith("view/") else "create alerts"
        if state is None:
            self._call("DELETE", f"{base}/{seg(name)}", none=(404,), what=what)
            return
        form = {"eai:data": state["data"]} if key.startswith("view/") else {k: state.get(k) or "" for k in FIELDS}
        exists = self._call("GET", f"{base}/{seg(name)}", none=(404,), what="read ALA's objects") is not None
        if exists:
            self._call("POST", f"{base}/{seg(name)}", data=form, what=what)
        else:
            self._call("POST", base, data={"name": name, **form}, what=what)

    def mark_of(self, key: str, state: dict[str, Any]) -> tuple[str, str] | None:
        return read_mark(state.get("data") if key.startswith("view/") else state.get("description"))

    # -------------------------------------------------------------------------- content
    def _base(self, where: Where) -> str:
        return f'index={self.index} sourcetype="ala:alert" ala.tenant={_QUOTE(self.tenant)} {terms(where)}'

    def _spl(self, p: Panel) -> str:
        q = f"{self._base(p.where)} | dedup ala.{p.unit}_id"           # an alert that grew worse was sent again
        if p.kind == "number":
            return f"{q} | stats " + (f"dc({f(p.by)}) AS n" if p.by else "count AS n")
        if p.kind == "time":
            order = " ".join(f'"{s}"' for s in SEVERITIES)
            return f"{q} | timechart count by {f(p.by)} | table _time {order}" if p.by == "ala.severity" else \
                f"{q} | timechart limit=8 count by {f(p.by)}"
        if p.kind == "bars":
            return f"{q} | stats count AS Alerts by {f(p.by)} | sort - Alerts | head {p.size}"
        names = " ".join(f"{f(c)} AS {_QUOTE(COLUMN_NAMES[c])}" for c in p.columns)
        return (f"{q} | head {p.size} | table _time {' '.join(f(c) for c in p.columns)} | rename {names}")

    def _panel(self, p: Panel) -> str:
        search = (f"<search><query>{escape(self._spl(p))}</query><earliest>$t.earliest$</earliest>"
                  "<latest>$t.latest$</latest></search>")
        colors = "{" + ", ".join(f'"{s}": 0x{SEVERITY_COLORS[s][1:].upper()}' for s in SEVERITIES) + "}"
        opt = lambda k, v: f"<option name={quoteattr(k)}>{escape(v)}</option>"        # noqa: E731
        if p.kind == "number":
            body = f'<single>{search}{opt("drilldown", "none")}{opt("numberPrecision", "0")}{opt("useThousandSeparators", "1")}</single>'
        elif p.kind == "table":
            palette = "{" + ", ".join(f'"{s}": {SEVERITY_COLORS[s].upper()}' for s in SEVERITIES) + "}"
            body = (f'<table>{search}{opt("count", "10")}{opt("drilldown", "none")}{opt("wrap", "true")}'
                    f'<format type="color" field="Severity"><colorPalette type="map">{escape(palette)}</colorPalette></format>'
                    "</table>")
        else:
            time = p.kind == "time"
            body = (f'<chart>{search}{opt("charting.chart", "column" if time else "bar")}'
                    + (opt("charting.chart.stackMode", "stacked") + opt("charting.fieldColors", colors) if time else "")
                    + opt("charting.legend.placement", "top" if time else "none")
                    + opt("charting.axisTitleX.visibility", "collapsed") + opt("charting.axisTitleY.visibility", "collapsed")
                    + opt("charting.drilldown", "none") + "</chart>")
        return f"<panel><title>{escape(p.title)}</title>{body}</panel>"

    def _view(self, d: Dashboard) -> str:
        rows, row, used = [], [], 0
        for p in d.panels:
            if used + p.width > 12:
                rows.append(row)
                row, used = [], 0
            row.append(p)
            used += p.width
        rows.append(row)
        body = "".join("\n  <row>" + "".join("\n    " + self._panel(p) for p in r) + "\n  </row>" for r in rows)
        return (f'<form version="1.1">\n  <label>{escape(f"ALA {self.tenant} - {d.title}")}</label>\n'
                f"  <description>{escape(d.description)} @MARK@</description>\n"
                '  <fieldset submitButton="false"><input type="time" token="t"><label>Time</label><default>'
                f"<earliest>-7d@d</earliest><latest>now</latest></default></input></fieldset>{body}\n</form>\n")

    def _search_obj(self, name: str, title: str, group: str, state: dict[str, str], detail: str = "") -> Obj:
        body = {k: str(state.get(k, "")) for k in FIELDS}
        h = digest(body)
        body["description"] = f"{body['description']} {mark(self.slug, h[:12])}".strip()
        return Obj(f"search/{name}", title, group, body, h[:12], detail)

    def render(self, choice: Choice, pick: Callable[..., Any]) -> Rendered:
        r = Rendered()
        for d in DASHBOARDS:
            if d.id in choice.dashboards:
                xml = self._view(d)
                h = digest(xml)[:12]
                r.objects.append(Obj(f"view/ala_{self.slug}_{d.id}", d.title, "dashboards",
                                     {"data": xml.replace("@MARK@", mark(self.slug, h))}, h, d.description))
        if choice.alerts:
            for a in ALERT_RULES:
                r.objects.append(self._search_obj(f"{self.prefix} - {a.title}", a.title, "alerts", {
                    # by arrival, not by event time: cloud logs can be many minutes old when they are read
                    "search": f"{self._base(a.where)} _index_earliest=-6m@m _index_latest=-1m@m | dedup ala.{a.unit}_id "
                              f"| table _time ala.{a.unit}_id ala.severity ala.score rule.name threat.technique.id{{}} "
                              "related.hosts{} related.user{} related.ip{} cloud.provider message",
                    "description": a.description, "is_scheduled": "1", "cron_schedule": "*/5 * * * *",
                    "dispatch.earliest_time": "-30d", "dispatch.latest_time": "now", "alert_type": "number of events",
                    "alert_comparator": "greater than", "alert_threshold": "0", "alert.severity": str(SEVERITY[a.severity]),
                    "alert.track": "1", "alert.digest_mode": "0", "alert.suppress": "1",
                    "alert.suppress.fields": f"ala.{a.unit}_id,ala.severity", "alert.suppress.period": "24h", "disabled": "0"},
                    a.description))
        if choice.rules:
            conv = SplunkConverter({k: f"({v})" for k, v in parse_sources(self.cfg.get("sources", "")).items()})
            chosen, r.skipped, total = pick(lambda rule: conv.convert(rule, self.logs))
            r.rules = [rule for rule, _ in chosen]
            for rule, spl in chosen:
                short = digest(rule.id)[:8]
                title = " ".join(re.sub(r"[^\w .,()'+&:-]", " ", rule.title).split())[:70].strip()
                minute = int(short, 16) % 15
                head, _, tail = spl.removeprefix("search ").partition(" | where ")
                r.objects.append(self._search_obj(f"{self.prefix} Sigma - {title} ({short})", rule.title, "rules", {
                    "search": f"{head} _index_earliest=-16m@m _index_latest=-1m@m"
                              + (f" | where {tail}" if tail else "") + " | head 100",
                    "description": " ".join(f"{rule.description[:300]} Sigma rule {rule.id}"
                                            f"{' by ' + rule.author[:200] if rule.author else ''}"
                                            f"{' (Detection Rule License 1.1)' if rule.pack else ''}. "
                                            f"{' '.join(rule.techniques)}".split()),
                    "is_scheduled": "1", "cron_schedule": ",".join(str(minute + 15 * i) for i in range(4)) + " * * * *",
                    "dispatch.earliest_time": "-1d", "dispatch.latest_time": "now", "alert_type": "number of events",
                    "alert_comparator": "greater than", "alert_threshold": "0",
                    "alert.severity": str(SEVERITY.get(rule.level, 3)), "alert.track": "1", "alert.digest_mode": "1",
                    "alert.suppress": "0", "disabled": "0"}, f"{rule.level}, {rule.id}"))
            r.notes.append(f"{total} rules fit your choice; {len(chosen)} are taken, the most severe first.")
        return r

    # ------------------------------------------------------------------- to install by hand
    def package(self, r: Rendered) -> dict[str, bytes]:
        app = f"ala_{self.slug}"
        conf = ["# Created by ALA. Alerts on ALA's own findings and converted Sigma rules."]
        files = {f"{app}/default/app.conf": "[install]\nis_configured = 1\n\n[ui]\nis_visible = 1\nlabel = "
                                            f"ALA {self.tenant}\n\n[launcher]\nauthor = ALA\nversion = 1.0.0\n"
                                            "description = Dashboards and alerts for ALA\n\n[package]\nid = " + app + "\n",
                 f"{app}/metadata/default.meta": "[]\naccess = read : [ * ], write : [ admin ]\nexport = none\n"}
        nav = []
        rename = {"is_scheduled": "enableSched", "alert_type": "counttype", "alert_comparator": "relation",
                  "alert_threshold": "quantity"}
        for o in r.objects:
            kind, _, name = o.key.partition("/")
            if kind == "view":
                files[f"{app}/default/data/ui/views/{name}.xml"] = o.state["data"]
                nav.append(f'  <view name="{name}" />')
            else:
                conf.append(f"[{name}]\n" + "\n".join(f"{rename.get(k, k)} = {' '.join(str(o.state[k]).splitlines())}"
                                                      for k in FIELDS if o.state[k] != ""))
        files[f"{app}/default/savedsearches.conf"] = "\n\n".join(conf) + "\n"
        files[f"{app}/default/data/ui/nav/default.xml"] = "<nav>\n" + "\n".join(nav + ['  <view name="search" />']) + "\n</nav>\n"
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz", format=tarfile.USTAR_FORMAT) as t:
            for path, text in files.items():
                info = tarfile.TarInfo(path)
                info.size, info.mode = len(text.encode()), 0o644
                t.addfile(info, io.BytesIO(text.encode()))
        return {f"{app}.tar.gz": out.getvalue(), "README.txt": (
            f"In Splunk: Apps > Manage Apps > Install app from file > {app}.tar.gz.\n"
            f'The dashboards and alerts read index={self.index} sourcetype="ala:alert".\n').encode()}


def _entry(d: Any) -> dict[str, Any] | None:
    first = rows(d, "entry")[:1]
    return sub(first[0], "content") or None if first else None


def _plain(v: Any) -> str:
    return "" if v is None else str(int(v)) if isinstance(v, bool) else str(v)


def parse_sources(text: str) -> dict[str, str]:
    """"aws/cloudtrail = ..." per line."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip().lower()] = v.strip()
    return out
