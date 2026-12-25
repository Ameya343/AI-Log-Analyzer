"""Dashboards and alerting monitors for OpenSearch, and the same plus manager rules for Wazuh (whose indexer and
dashboard are OpenSearch)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable
from xml.sax.saxutils import unescape

import httpx

from ..detect.sigma.convert import OpenSearchConverter, WazuhConverter
from .base import Choice, Door, Obj, Rendered, SiemError, digest, rows, seg, sub
from .content import ALERT_RULES, Where, mark, read_mark
from .kibana import DASHBOARD_CALLS, TEMPLATE_CALLS, DashboardStore, SavedObjects
from .splunk import parse_sources

_MON = "/_plugins/_alerting/monitors"
_MID = r"[A-Za-z0-9_-]{1,64}"
MONITOR_CALLS = (("POST", _MON), ("PUT", rf"{_MON}/{_MID}"), ("DELETE", rf"{_MON}/{_MID}"), ("GET", rf"{_MON}/_search"))
SEVERITY = {"critical": "1", "high": "2", "medium": "3", "low": "4", "informational": "5"}
PACK = Path(__file__).parents[1] / "data" / "siem" / "wazuh"


def dsl(where: Where) -> list[dict[str, Any]]:
    return [{"exists": {"field": f}} if v == ("*",) else {"terms": {f: list(v)}} for f, v in where]


class OpenSearch(SavedObjects):
    product = "OpenSearch Dashboards"
    header = "osd-xsrf"

    def __init__(self, cfg: dict[str, Any], secrets: dict[str, str], tenant: str,
                 open_client: Callable[..., httpx.Client]) -> None:
        super().__init__(cfg, secrets, tenant, open_client)
        auth = (cfg["username"], secrets.get("password", "")) if cfg.get("username") else None
        headers = {"securitytenant": cfg["dashboards_tenant"]} if cfg.get("dashboards_tenant") else {}
        self.http = Door(cfg["url"], DASHBOARD_CALLS, open_client(cfg, headers, auth), self.product)
        self.dash = DashboardStore(self.http, self.header, "", self)
        self.indexer = Door(cfg["indexer_url"], TEMPLATE_CALLS + MONITOR_CALLS, open_client(cfg, {}, auth),
                            "the Wazuh indexer" if self.product == "the Wazuh dashboard" else "OpenSearch")
        self.prefix = f"ALA {self.slug}"
        self._ids: dict[str, str] = {}
        self._listed_monitors = False

    def forget(self) -> None:
        super().forget()
        self._ids.clear()
        self._listed_monitors = False

    def check(self) -> tuple[str, dict[str, Any]]:
        d = self.dash.status()
        version = str((d.get("version") or {}).get("number") or "")[:20]
        info = self.indexer("GET", "/", what="read the version") if self.indexer else {}
        self._monitors()
        return (f"connected to {self.product} {version}",
                {"version": version, "indexer": str(sub(info, "version").get("number") or "")[:20]})

    # ---- monitors: OpenSearch chooses their IDs, so ALA finds its own by name and mark
    def _monitors(self) -> None:
        if self._listed_monitors:
            return
        assert self.indexer is not None
        self._ids.clear()
        for k in [k for k in self._seen if k.startswith("monitor/")]:
            del self._seen[k]
        d = self.indexer("GET", f"{_MON}/_search", none=(404,), what="read alerting monitors", json={
            "size": 1000, "query": {"prefix": {"monitor.name.keyword": f"{self.prefix} "}}})
        for h in rows(d, "hits", "hits"):
            m = sub(h, "_source", "monitor") or sub(h, "_source")
            if str(m.get("name", "")).startswith(f"{self.prefix} "):
                key = f"monitor/{m['name']}"
                self._ids[key] = str(h.get("_id"))
                self._seen[key] = self._clean(m)
        self._listed_monitors = True

    @staticmethod
    def _clean(m: dict[str, Any]) -> dict[str, Any]:
        out = {k: m[k] for k in ("type", "monitor_type", "name", "enabled", "schedule", "inputs") if k in m}
        triggers = []
        for t in rows(m, "triggers"):
            t = sub(t, "query_level_trigger") or t
            triggers.append({k: t[k] for k in ("name", "severity", "condition", "actions") if k in t})
        return {**out, "triggers": triggers}

    def prefetch(self) -> None:
        self._monitors()

    def listed(self) -> list[str]:
        self._monitors()
        return self.dash.listed() + [k for k in self._ids if (self.mark_of(k, self._seen.get(k) or {}) or ("",))[0] == self.slug]

    def fetch(self, key: str) -> dict[str, Any] | None:
        if not key.startswith("monitor/"):
            return super().fetch(key)
        self._listed_monitors = False
        self._monitors()
        return self._seen.get(key)

    def read(self, key: str) -> dict[str, Any] | None:
        if key.startswith("monitor/"):
            self._monitors()                           # one list for all of them, asked again after every write
            return self._seen.get(key)
        return super().read(key)

    def store(self, key: str, state: dict[str, Any] | None) -> None:
        if not key.startswith("monitor/"):
            super().store(key, state)
            return
        assert self.indexer is not None
        if not key.startswith(f"monitor/{self.prefix} "):
            raise SiemError("refused: not one of ALA's monitors")
        old = self.fetch(key)
        mid = self._ids.get(key)
        if state is None:
            if old is not None and mid:
                self.indexer("DELETE", f"{_MON}/{seg(mid)}", none=(404,), what="delete alerting monitors")
            self._listed_monitors = False
            return
        if mid:
            self.indexer("PUT", f"{_MON}/{seg(mid)}", json=state, params={"refresh": "true"}, what="change alerting monitors")
        else:
            d = self.indexer("POST", _MON, json=state, params={"refresh": "true"}, what="create alerting monitors")
            mid = str(d.get("_id") or "") if isinstance(d, dict) else ""
        self._ids[key] = mid
        self._listed_monitors = False

    def merged(self, key: str, new: dict[str, Any], old: dict[str, Any] | None) -> dict[str, Any]:
        if not old or not key.startswith("monitor/"):
            return new
        actions = (old.get("triggers") or [{}])[0].get("actions") or []     # who gets told is the analysts' setting
        return {**new, "enabled": old.get("enabled", True),
                "triggers": [{**t, "actions": actions} for t in new["triggers"]]}

    def mark_of(self, key: str, state: dict[str, Any]) -> tuple[str, str] | None:
        if not key.startswith("monitor/"):
            return super().mark_of(key, state)
        return next((m for m in (read_mark(t.get("name")) for t in state.get("triggers") or []) if m), None)

    def _monitor(self, name: str, title: str, group: str, level: str, minutes: int, indices: list[str],
                 query: dict[str, Any], detail: str, source: str = "") -> Obj:
        body = {"type": "monitor", "monitor_type": "query_level_monitor", "name": f"{self.prefix} - {name}", "enabled": True,
                "schedule": {"period": {"interval": minutes, "unit": "MINUTES"}},
                "inputs": [{"search": {"indices": indices, "query": {"size": 10, "query": query}}}],
                "triggers": [{"name": title[:120], "severity": SEVERITY.get(level, "3"), "condition": {"script": {
                    # a monitor has no description, so where the rule comes from stands in a comment (one line, plain text)
                    "source": "ctx.results[0].hits.total.value > 0"
                              + (" // " + " ".join(re.sub(r"[^\w .,()'@&+:-]", " ", source).split()) if source else ""),
                    "lang": "painless"}}, "actions": []}]}
        h = digest(body)[:12]
        body["triggers"][0]["name"] += " " + mark(self.slug, h)        # a monitor has no description
        return Obj(f"monitor/{body['name']}", title, group, body, h, detail)

    def render_alerts(self, choice: Choice, r: Rendered) -> None:
        if choice.alerts:
            for a in ALERT_RULES:
                r.objects.append(self._monitor(a.title, a.title, "alerts", a.severity, 5, [self.pattern()], {"bool": {"filter": [
                    {"term": {"ala.tenant": self.tenant}}, *dsl(a.where), {"range": {"event.ingested": {"gte": "now-10m"}}}]}},
                    a.description))
            r.notes.append("Monitors show their alerts under Alerting. To be told by mail or chat, add a notification to a "
                           "monitor there; ALA keeps it when it updates the monitor.")

    def render(self, choice: Choice, pick: Callable[..., Any]) -> Rendered:
        r = Rendered()
        self.render_shared(choice, r)
        self.render_alerts(choice, r)
        if choice.rules:
            conv = OpenSearchConverter(parse_sources(self.cfg.get("sources", "")))
            chosen, r.skipped, total = pick(conv.query)
            r.rules = [rule for rule, _ in chosen]
            for rule, (query, index) in chosen:
                query = {"bool": {"filter": [*query["bool"]["filter"], {"range": {"@timestamp": {"gte": "now-20m"}}}]}}
                name = " ".join(re.sub(r"[^\w .,()'+&:-]", " ", rule.title).split())[:100]
                r.objects.append(self._monitor(f"Sigma - {name} ({digest(rule.id)[:8]})", rule.title, "rules", rule.level, 15,
                                               index, query, f"{rule.level}, {rule.id}"
                                               + (f", by {rule.author[:200]} (Detection Rule License 1.1)" if rule.pack else ""),
                                               f"Sigma rule {rule.id}" + (f" by {rule.author[:200]}" if rule.author else "")
                                               + (" (Detection Rule License 1.1)" if rule.pack else "")))
            r.notes.append(f"{total} rules fit your choice; {len(chosen)} are taken, the most severe first.")
        return r

    def package(self, r: Rendered) -> dict[str, bytes]:
        out = self.package_shared(r)
        monitors = [o.state for o in r.objects if o.key.startswith("monitor/")]
        out["monitors.json"] = json.dumps(monitors, indent=1).encode()
        out["README.txt"] = (
            "1. PUT _index_template/ala-alerts with index-template.json (before ALA writes its first alert).\n"
            "2. Dashboards Management > Saved objects > Import: dashboards.ndjson.\n"
            f"3. For each entry of monitors.json: POST {_MON}.\n").encode()
        return out


# ======================================================================================================== Wazuh
MANAGER_CALLS = (
    ("POST", "/security/user/authenticate"), ("GET", "/"), ("GET", "/rules"),
    ("GET", r"/(?:rules|decoders)/files/ala_[a-z0-9_]{1,80}\.xml"), ("PUT", r"/(?:rules|decoders)/files/ala_[a-z0-9_]{1,80}\.xml"),
    ("DELETE", r"/(?:rules|decoders)/files/ala_[a-z0-9_]{1,80}\.xml"), ("GET", "/manager/configuration/validation"),
    ("PUT", "/manager/restart"))
LAST_RULE_ID = 120000
OWN_FILES = ("ala_decoders.xml", "ala_rules.xml")


class Wazuh(OpenSearch):
    """Dashboards and monitors go to the dashboard and the indexer. Rules go to the manager, as files: Wazuh 4 reads them
    after a restart, which ALA only asks for when the user ticks it."""
    product = "the Wazuh dashboard"

    def __init__(self, cfg: dict[str, Any], secrets: dict[str, str], tenant: str,
                 open_client: Callable[..., httpx.Client]) -> None:
        super().__init__(cfg, secrets, tenant, open_client)
        self.manager: Door | None = None
        self._login = (cfg.get("manager_username") or "", secrets.get("manager_password") or "")
        self._token = ""
        self.version = ""
        if cfg.get("manager_url"):
            self.manager = Door(cfg["manager_url"], MANAGER_CALLS, open_client(cfg, {}, None), "the Wazuh manager")
        self.first_id = int(cfg.get("first_rule_id") or 111000)

    def _call(self, method: str, path: str, **kw: Any) -> Any:
        if self.manager is None:
            raise SiemError("enter the address of the Wazuh manager's API to use rules")
        if not self._token:
            t = self.manager("POST", "/security/user/authenticate", params={"raw": "true"}, auth=self._login,
                             what="sign in to the Wazuh API")
            if not isinstance(t, str) or not re.fullmatch(r"[A-Za-z0-9_.=-]{20,8192}", t.strip()):
                raise SiemError("the Wazuh manager gave no token")
            self._token = t.strip()
            d = self.manager("GET", "/", headers={"Authorization": f"Bearer {self._token}"}, what="read the version")
            self.version = str(sub(d, "data").get("api_version") or "").lstrip("v")[:20]
            if not self.version:
                raise SiemError("the manager's address does not answer like the Wazuh API (usually port 55000)")
        return self.manager(method, path, headers={"Authorization": f"Bearer {self._token}", **kw.pop("headers", {})}, **kw)

    def forget(self) -> None:
        super().forget()
        self._token = ""                               # they last 15 minutes

    @property
    def takes_rules(self) -> bool:
        """Wazuh 5 replaced rule files by Sigma rules that are managed in its dashboard."""
        if self.manager is None:
            return False
        if not self.version:
            self._call("GET", "/rules", params={"limit": 1}, what="read rules")
        return self.version.split(".")[0] == "4"

    def check(self) -> tuple[str, dict[str, Any]]:
        msg, details = super().check()
        if self.manager is None:
            return msg + "; no manager API set, so rules can only be downloaded", details
        files = self.takes_rules
        return (f"{msg}, manager {self.version}" + ("" if files else " (Wazuh 5 takes Sigma rules in its dashboard, not rule "
                                                                     "files: use the download)"), {**details, "manager": self.version})

    # ---- files
    @staticmethod
    def _file(key: str) -> str:
        kind, _, name = key.partition("/")
        return {"rule-file": "/rules/files/", "decoder-file": "/decoders/files/"}[kind] + seg(name)

    def fetch(self, key: str) -> dict[str, Any] | None:
        if not key.startswith(("rule-file/", "decoder-file/")):
            return super().fetch(key)
        d = self._call("GET", self._file(key), params={"raw": "true"}, none=(404,), what="read rule files")
        if d is None or isinstance(d, dict):           # "not found" can also come as HTTP 200 with a list of failures
            return None
        return {"xml": d}

    def store(self, key: str, state: dict[str, Any] | None) -> None:
        if not key.startswith(("rule-file/", "decoder-file/")):
            super().store(key, state)
            return
        if state is None:
            self._ok(self._call("DELETE", self._file(key), none=(404,), what="delete rule files"), "delete the file")
        else:
            self._ok(self._call("PUT", self._file(key), params={"overwrite": "true"}, content=state["xml"].encode(),
                                headers={"Content-Type": "application/octet-stream"}, what="write rule files"), "accept the file")

    @staticmethod
    def _ok(d: Any, what: str) -> None:
        if isinstance(d, dict) and d.get("error"):
            failed = (rows(d, "data", "failed_items") or [{}])[0]
            why = str(sub(failed, "error").get("message") or d.get("message") or "")[:240]
            raise SiemError(f"the Wazuh manager did not {what}: {why}")

    def mark_of(self, key: str, state: dict[str, Any]) -> tuple[str, str] | None:
        if not key.startswith(("rule-file/", "decoder-file/")):
            return super().mark_of(key, state)
        m = read_mark(state.get("xml"))
        return (self.slug, m[1]) if m and m[0] in (self.slug, "all") else None

    def listed(self) -> list[str]:
        out = super().listed()
        if self.manager is not None and self.takes_rules:
            key = f"rule-file/ala_sigma_{self.slug}.xml"
            if self.mark_of(key, self.read(key) or {}):
                out.append(key)
        return out

    def fixed(self) -> list[str]:
        own = [("decoder-file/" if "decoders" in n else "rule-file/") + n for n in OWN_FILES]
        return super().fixed() + (own if self.manager is not None and self.takes_rules else [])

    def finish(self, restart: bool) -> list[str]:
        """Checks the manager's configuration after rule files changed; a restart makes them active."""
        d = self._call("GET", "/manager/configuration/validation", what="check the configuration")
        self._ok(d, "accept its configuration")
        said = rows(d, "data", "affected_items")
        bad = [i for i in said if str(i.get("status")).upper() != "OK"]
        if bad or not said:
            why = "; ".join(" ".join(str(i.get("details") or i.get("status")).split())[:240] for i in bad[:3]) or "it gave no result"
            raise SiemError(f"Wazuh finds a fault in the new rules: {why}")
        if not restart:
            return ["The change in the rule files takes effect after the next restart of the Wazuh manager."]
        self._call("PUT", "/manager/restart", ok=(200, 202), what="restart the manager")
        return ["The Wazuh manager is restarting; the change takes effect in a minute or so."]

    # ---- content
    def _own_file(self, name: str) -> Obj:
        xml = (PACK / name).read_text(encoding="utf-8").replace("\r\n", "\n")
        if self.cfg.get("alert_sender"):
            xml = xml.replace("<!-- <location>10.0.5.20</location> -->", f"<location>{self.cfg['alert_sender']}</location>")
        h = digest(xml)[:12]
        kind = "decoder-file" if "decoders" in name else "rule-file"
        return Obj(f"{kind}/{name}", {"ala_decoders.xml": "Decoder for ALA's alerts", "ala_rules.xml": "Rules for ALA's alerts"}[name],
                   "alerts", {"xml": f"<!-- Created by ALA {mark('all', h)} -->\n{xml}"}, h,
                   "Turns the lines ALA sends to the manager into Wazuh alerts, rules 110000 to 110005.")

    def _taken_ids(self) -> set[int]:
        """Rule IDs of others in the range ALA uses, so that nothing is given twice."""
        mine = {f"ala_sigma_{self.slug}.xml"}
        used, offset = set(), 0
        while True:
            d = self._call("GET", "/rules", what="read rules", params={
                "q": f"id>{self.first_id - 1};id<{LAST_RULE_ID + 1}", "select": "id,filename", "limit": 500, "offset": offset})
            items = rows(d, "data", "affected_items")
            used |= {int(i["id"]) for i in items if i.get("filename") not in mine and str(i.get("id", "")).isdigit()}
            offset += len(items)
            if len(items) < 500 or offset > 20000:
                return used

    def _present_ids(self) -> dict[tuple[str, int], int]:
        """The numbers in ALA's file as it is now. People refer to them, so a rule that stays keeps its number."""
        out: dict[tuple[str, int], int] = {}
        count: dict[str, int] = {}
        xml = (self.read(f"rule-file/ala_sigma_{self.slug}.xml") or {}).get("xml", "")
        for number, rid in re.findall(r'<rule id="(\d{1,9})"(?:(?!</rule>).)*?<info type="text">Sigma rule ([^<]*)</info>', xml, re.S):
            rid = unescape(rid)
            out[rid, count.get(rid, 0)] = int(number)
            count[rid] = count.get(rid, 0) + 1
        return out

    def _assign(self, wanted: list[tuple[str, int]], taken: set[int], present: dict[tuple[str, int], int] | None = None) \
            -> dict[tuple[str, int], int]:
        """The number of every rule: the one it has, else one that follows from its ID, else the next free one."""
        span = LAST_RULE_ID - self.first_id
        out = {k: i for k, i in (present or {}).items() if k in set(wanted) and i not in taken
               and self.first_id <= i < LAST_RULE_ID}
        used = set(taken) | set(out.values())
        for rule_id, n in sorted(set(wanted) - set(out)):
            i = int(digest([rule_id, n])[:12], 16) % span
            for _ in range(span):
                if self.first_id + i not in used:
                    break
                i = (i + 1) % span
            else:
                raise SiemError("there are no free rule numbers left between "
                                f"{self.first_id} and {LAST_RULE_ID}")
            out[rule_id, n] = self.first_id + i
            used.add(self.first_id + i)
        return out

    def sigma_xml(self, chosen: list[tuple[Any, Any]], taken: set[int], present: dict[tuple[str, int], int] | None = None) \
            -> tuple[str, int]:
        conv = WazuhConverter()
        ids = self._assign([(rule.id, n) for rule, (_, entries) in chosen for n in range(len(entries))], taken, present)
        body = "\n".join(conv.xml(rule, [ids[rule.id, n] for n in range(len(entries))], src, entries)
                         for rule, (src, entries) in chosen)
        return f'<group name="ala,sigma,">\n{body}\n</group>\n', len(ids)

    def render(self, choice: Choice, pick: Callable[..., Any]) -> Rendered:
        r = Rendered()
        self.render_shared(choice, r)
        self.render_alerts(choice, r)
        files = self.takes_rules if self.manager is not None else False
        if choice.alerts and files:
            r.objects += [self._own_file(n) for n in OWN_FILES]
            if not self.cfg.get("alert_sender"):
                r.notes.append("Any machine that may send syslog to the manager could write a line that looks like an ALA alert. "
                               "Enter ALA's address in the connection to accept only ALA's own.")
        if choice.rules:
            conv = WazuhConverter(parse_sources(self.cfg.get("sources", "")))
            chosen, r.skipped, total = pick(conv.entries)
            r.rules = [rule for rule, _ in chosen]
            if chosen and files:
                xml, n = self.sigma_xml(chosen, self._taken_ids(), self._present_ids())
                h = digest(xml)[:12]
                r.objects.append(Obj(f"rule-file/ala_sigma_{self.slug}.xml", f"{len(chosen)} detection rules", "rules",
                                     {"xml": f"<!-- Converted by ALA from Sigma rules {mark(self.slug, h)}\n     Rules that name an "
                                             "author are used under the Detection Rule License 1.1 -->\n" + xml}, h,
                                     f"{n} Wazuh rules, numbered between {self.first_id} and {LAST_RULE_ID}."))
                r.notes += [f"{total} rules fit your choice; {len(chosen)} are taken, the most severe first.",
                            "Wazuh raises one alert per event, from the matching rule with the highest level. A converted rule "
                            "can therefore take the place of a less severe rule of Wazuh for the same event."]
            elif chosen:
                r.notes.append("The detection rules can be downloaded here, but not installed from here: "
                               + ("Wazuh 5 takes Sigma rules in its dashboard instead of rule files." if self.manager is not None
                                  else "enter the address of the manager's API in the connection first."))
            self.chosen = chosen
        return r

    chosen: list[tuple[Any, Any]] = []

    def package(self, r: Rendered) -> dict[str, bytes]:
        import yaml
        out = super().package(r)
        for n in OWN_FILES:
            out[f"manager/{n}"] = (PACK / n).read_bytes()
        if self.chosen:
            out["manager/ala_sigma_rules.xml"] = self.sigma_xml(self.chosen, set())[0].encode()
            for rule, _ in self.chosen:
                out[f"sigma/{digest(rule.id)[:16]}.yml"] = yaml.safe_dump(rule.raw, sort_keys=False, allow_unicode=True).encode()
        out["README.txt"] += (
            "4. Wazuh 4: copy manager/ala_decoders.xml to /var/ossec/etc/decoders/ and the other files in manager/ to\n"
            "   /var/ossec/etc/rules/ (owner wazuh:wazuh), then restart the manager.\n"
            "5. Wazuh 5: import the files in sigma/ in the dashboard (Security Analytics).\n").encode()
        return out


