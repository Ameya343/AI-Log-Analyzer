"""Dashboards for Kibana and OpenSearch Dashboards (which the Wazuh dashboard is built on), and detection rules for
Elastic Security.

Both products read the same saved objects. They are written in the form of version 7.10, the last one they share: newer
versions of either bring older objects up to date on import. One dashboard with its charts is handled as one object.
"""
from __future__ import annotations

import json
from typing import Any, Callable, NoReturn

import httpx

from ..detect.sigma.convert import EQLConverter
from ..output.writers import tenant_part
from ..util.jsonutil import safe_loads
from .base import Adapter, Choice, Door, Obj, Rendered, SiemError, digest, rows, seg, sub
from .content import (ALERT_RULES, COLUMN_NAMES, DASHBOARDS, SEVERITIES, SEVERITY_COLORS, Alert, Dashboard, Panel, Where, mark,
                      read_mark)
from .splunk import parse_sources
from .template import index_template

INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"
FORM = {"visualization": "7.10.0", "dashboard": "7.9.3", "index-pattern": "7.6.0", "search": "7.9.3"}
_ID = r"[a-z0-9_%-]{1,120}"
_SPACE = r"(?:/s/[a-z0-9_-]{1,60})?"
DASHBOARD_CALLS = (
    ("GET", rf"{_SPACE}/api/status"), ("POST", rf"{_SPACE}/api/saved_objects/_export"),
    ("POST", rf"{_SPACE}/api/saved_objects/_import"), ("GET", rf"{_SPACE}/api/saved_objects/_find"),
    ("GET", rf"{_SPACE}/api/saved_objects/(?:index-pattern|dashboard)/ala-{_ID}"),
    ("DELETE", rf"{_SPACE}/api/saved_objects/(?:index-pattern|dashboard|visualization|search)/ala-{_ID}"))
RULE_CALLS = (("GET", rf"{_SPACE}/api/detection_engine/rules(?:/_find)?"),
              ("POST", rf"{_SPACE}/api/detection_engine/rules"), ("PUT", rf"{_SPACE}/api/detection_engine/rules"),
              ("DELETE", rf"{_SPACE}/api/detection_engine/rules"))
TEMPLATE_CALLS = (("GET", "/"), ("GET", r"/_index_template/ala-alerts"), ("PUT", r"/_index_template/ala-alerts"))


def kql(where: Where) -> str:
    out = []
    for field, values in where:
        q = [v if v == "*" else '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' for v in values]
        out.append(f"{field}: {q[0]}" if len(q) == 1 else f"{field}: ({' or '.join(q)})")
    return " and ".join(out)


# ============================================================================================ building the objects
class Objects:
    def __init__(self, tenant: str, slug: str, pattern: str) -> None:
        self.tenant, self.slug, self.pattern = tenant, slug, pattern
        self.view_id = f"ala-{slug}-alerts"

    def data_view(self) -> dict[str, Any]:
        return self._object("index-pattern", self.view_id, {"title": self.pattern, "timeFieldName": "@timestamp"}, [])

    @staticmethod
    def _object(kind: str, oid: str, attributes: dict[str, Any], references: list[dict[str, str]]) -> dict[str, Any]:
        return {"type": kind, "id": oid, "attributes": attributes, "references": references,
                "migrationVersion": {kind: FORM[kind]}}

    def _source(self, where: Where) -> dict[str, str]:
        query = kql((("ala.tenant", (self.tenant,)), *where))
        return {"searchSourceJSON": json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [],
                                                "indexRefName": INDEX_REF})}

    def panel(self, dashboard: str, p: Panel) -> dict[str, Any]:
        oid = f"ala-{self.slug}-{dashboard}-{p.id}"
        title = f"ALA {self.tenant} - {p.title}"
        refs = [{"name": INDEX_REF, "type": "index-pattern", "id": self.view_id}]
        if p.kind == "table":
            return self._object("search", oid, {
                "title": title, "description": "", "hits": 0, "columns": list(p.columns), "sort": [["@timestamp", "desc"]],
                "version": 1, "kibanaSavedObjectMeta": self._source(p.where)}, refs)
        colors = {s: SEVERITY_COLORS[s] for s in SEVERITIES} if p.by == "ala.severity" and p.kind == "time" else {}
        return self._object("visualization", oid, {
            "title": title, "description": "", "version": 1, "visState": json.dumps(self._vis(p, title)),
            "uiStateJSON": json.dumps({"vis": {"colors": colors}} if colors else {}),
            "kibanaSavedObjectMeta": self._source(p.where)}, refs)

    @staticmethod
    def _terms(p: Panel, schema: str, size: int) -> dict[str, Any]:
        return {"id": "2" if schema == "segment" else "3", "enabled": True, "type": "terms", "schema": schema, "params": {
            "field": p.by, "orderBy": "1", "order": "desc", "size": size, "otherBucket": False, "otherBucketLabel": "Other",
            "missingBucket": False, "missingBucketLabel": "Missing",
            "customLabel": COLUMN_NAMES.get(p.by, p.title)}}

    def _vis(self, p: Panel, title: str) -> dict[str, Any]:
        count = {"id": "1", "enabled": True, "type": "count", "schema": "metric",
                 "params": {"customLabel": "Incidents" if p.unit == "incident" else "Alerts"}}
        if p.kind == "number":
            agg = {**count, "params": {"customLabel": p.title}} if not p.by else {
                "id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
                "params": {"field": p.by, "customLabel": p.title}}
            return {"title": title, "type": "metric", "aggs": [agg], "params": {
                "addTooltip": True, "addLegend": False, "type": "metric", "metric": {
                    "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "None",
                    "colorsRange": [{"from": 0, "to": 10000}], "labels": {"show": True}, "invertColors": False,
                    "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 36}}}}
        time = p.kind == "time"
        kind = "histogram" if time else "horizontal_bar"
        category = {"id": "CategoryAxis-1", "type": "category", "position": "bottom" if time else "left", "show": True,
                    "style": {}, "scale": {"type": "linear"}, "labels": {"show": True, "filter": time, "truncate": 60, "rotate": 0},
                    "title": {}}
        value = {"id": "ValueAxis-1", "name": "LeftAxis-1" if time else "BottomAxis-1", "type": "value",
                 "position": "left" if time else "bottom", "show": True, "style": {},
                 "scale": {"type": "linear", "mode": "normal"},
                 "labels": {"show": True, "rotate": 0, "filter": True, "truncate": 100}, "title": {"text": ""}}
        segment = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {
            "field": "@timestamp", "interval": "auto", "drop_partials": False, "min_doc_count": 1, "extended_bounds": {},
            "customLabel": "Time"}} if time else self._terms(p, "segment", p.size)
        return {"title": title, "type": kind, "aggs": [count, segment] + ([self._terms(p, "group", 8)] if time else []),
                "params": {"type": kind, "grid": {"categoryLines": False}, "categoryAxes": [category], "valueAxes": [value],
                           "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked" if time else "normal",
                                             "data": {"label": count["params"]["customLabel"], "id": "1"},
                                             "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True, "lineWidth": 2,
                                             "showCircles": True}],
                           "addTooltip": True, "addLegend": time, "legendPosition": "top", "times": [],
                           "addTimeMarker": False, "labels": {"show": not time},
                           "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}}

    def dashboard(self, d: Dashboard) -> tuple[dict[str, Any], str]:
        parts = [self.panel(d.id, p) for p in d.panels]
        grid, refs = [], []
        x = y = row = 0
        for i, (p, o) in enumerate(zip(d.panels, parts)):
            w, h = p.width * 4, {"number": 7, "table": 18}.get(p.kind, 14)
            if x + w > 48:
                x, y, row = 0, y + row, 0
            grid.append({"version": "7.10.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i + 1)},
                         "panelIndex": str(i + 1), "embeddableConfig": {"title": p.title},
                         "panelRefName": f"panel_{i}"})
            refs.append({"name": f"panel_{i}", "type": o["type"], "id": o["id"]})
            x, row = x + w, max(row, h)
        body = {"title": f"ALA {self.tenant} - {d.title}", "hits": 0, "description": d.description,
                "panelsJSON": json.dumps(grid), "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                "version": 1, "timeRestore": True, "timeFrom": "now-7d", "timeTo": "now",
                "refreshInterval": {"pause": True, "value": 0},
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"},
                                                                          "filter": []})}}
        h12 = digest([body, refs, parts])[:12]
        body = {**body, "description": f"{d.description} {mark(self.slug, h12)}"}
        dash = self._object("dashboard", f"ala-{self.slug}-{d.id}", body, refs)
        return {"objects": sorted([dash, *parts], key=lambda o: (o["type"], o["id"]))}, h12


class DashboardStore:
    """The saved-objects API. ``header`` is what the product wants to see on writes."""

    def __init__(self, http: Door, header: str, space: str, owner: Adapter) -> None:
        self.http, self.header, self.space, self.owner = http, {header: "true"}, f"/s/{space}" if space else "", owner

    def status(self) -> dict[str, Any]:
        d = self.http("GET", f"{self.space}/api/status", what="read the status")
        if not sub(d, "version"):
            self._strange()
        return d

    def data_view(self, oid: str) -> dict[str, Any] | None:
        d = self.http("GET", f"{self.space}/api/saved_objects/index-pattern/{seg(oid)}", none=(404,), what="read saved objects")
        return None if d is None else {"objects": [self._clean(d)]} if sub(d, "attributes") else self._strange()

    def dashboard(self, oid: str) -> dict[str, Any] | None:
        text = self.http("POST", f"{self.space}/api/saved_objects/_export", headers=self.header, none=(400, 404),
                         json={"objects": [{"type": "dashboard", "id": oid}], "includeReferencesDeep": True,
                               "excludeExportDetails": True}, what="export saved objects")
        if text is None:
            return None
        try:
            found = [text] if isinstance(text, dict) else [safe_loads(x) for x in str(text).splitlines() if x.strip()]
            found = [self._clean(o) for o in found if o.get("type") in ("dashboard", "visualization", "search")]
        except (ValueError, KeyError, AttributeError):
            self._strange()
        if not any(o["type"] == "dashboard" and o["id"] == oid for o in found):
            return None
        return {"objects": sorted(found, key=lambda o: (o["type"], o["id"]))}

    def _strange(self) -> NoReturn:
        raise SiemError(f"this address does not answer like {self.http.product}")

    @staticmethod
    def _clean(o: dict[str, Any]) -> dict[str, Any]:
        keep = ("type", "id", "attributes", "references", "migrationVersion", "typeMigrationVersion", "coreMigrationVersion")
        out = {k: o[k] for k in keep if o.get(k) is not None}
        out.setdefault("references", [])
        if out["type"] == "index-pattern":           # the field list and counters are filled in by the product itself
            out["attributes"] = {k: v for k, v in out["attributes"].items() if k in ("title", "timeFieldName", "name")}
        return out

    def store(self, kind: str, oid: str, state: dict[str, Any] | None) -> None:
        old = self.dashboard(oid) if kind == "dashboard" else self.data_view(oid)
        new = {(o["type"], o["id"]) for o in (state or {}).get("objects", [])}
        if state:
            for t, i in new:
                if not i.startswith(f"ala-{self.owner.slug}-"):
                    raise SiemError("refused: not one of ALA's objects")
            text = "\n".join(json.dumps(o) for o in state["objects"]) + "\n"
            d = self.http("POST", f"{self.space}/api/saved_objects/_import", params={"overwrite": "true"}, headers=self.header,
                          files={"file": ("ala.ndjson", text.encode(), "application/x-ndjson")}, what="create dashboards")
            if not isinstance(d, dict) or not d.get("success"):
                errs = [str(sub(e, "error").get("type") or "error")[:60] for e in rows(d, "errors")[:3]]
                raise SiemError(f"{self.http.product} did not accept the dashboard ({', '.join(errs) or 'no reason given'})")
        for o in (old or {}).get("objects", []):      # charts that the new version no longer has
            if (o["type"], o["id"]) not in new and o["id"].startswith(f"ala-{self.owner.slug}-"):
                self.http("DELETE", f"{self.space}/api/saved_objects/{o['type']}/{seg(o['id'])}", headers=self.header,
                          none=(404,), what="delete saved objects")

    def listed(self) -> list[str]:
        d = self.http("GET", f"{self.space}/api/saved_objects/_find", none=(404,), what="read saved objects",
                      params={"type": "dashboard", "per_page": 200, "search": f'"ALA {self.owner.tenant}"',
                              "search_fields": "title", "fields": "description"})
        out = []
        for o in rows(d, "saved_objects"):
            m = read_mark(sub(o, "attributes").get("description"))
            if m and m[0] == self.owner.slug:
                out.append(f"dashboard/{o['id']}")
        return out


def dashboard_mark(state: dict[str, Any]) -> tuple[str, str] | None:
    d = next((o for o in state.get("objects", []) if o.get("type") == "dashboard"), None)
    return read_mark((d or {}).get("attributes", {}).get("description"))


class SavedObjects(Adapter):
    """What Elastic, OpenSearch and Wazuh have in common: a data view, dashboards and the index template."""
    header = "kbn-xsrf"
    dash: DashboardStore
    indexer: Door | None = None

    def pattern(self) -> str:
        return f"{self.cfg.get('alert_index') or 'ala-alerts'}-{tenant_part(self.tenant)}-*"

    def render_shared(self, choice: Choice, r: Rendered) -> None:
        o = Objects(self.tenant, self.slug, self.pattern())
        if self.indexer is not None and (choice.dashboards or choice.alerts):
            body = index_template(False)                 # how long alerts are kept stays the organisation's decision
            h = digest(body)[:12]
            r.objects.append(Obj("template/ala-alerts", "Field types for ALA's alerts", "setup",
                                 {**body, "_meta": {**body["_meta"], "ala": mark("all", h)}}, h,
                                 "Index template: without it, charts cannot group by severity, user or technique."))
        if choice.dashboards:
            r.objects.append(Obj(f"data-view/{o.view_id}", self.pattern(), "setup", {"objects": [o.data_view()]},
                                 "", "Tells the dashboards where ALA's alerts are."))
        for d in DASHBOARDS:
            if d.id in choice.dashboards:
                state, h = o.dashboard(d)
                r.objects.append(Obj(f"dashboard/ala-{self.slug}-{d.id}", d.title, "dashboards", state, h, d.description))

    def fetch(self, key: str) -> dict[str, Any] | None:
        kind, _, name = key.partition("/")
        if kind == "data-view":
            return self.dash.data_view(name)
        if kind == "dashboard":
            return self.dash.dashboard(name)
        if kind == "template" and self.indexer is not None:
            d = self.indexer("GET", "/_index_template/ala-alerts", none=(404,), what="read the index template")
            body = sub((rows(d, "index_templates") or [{}])[0], "index_template")
            if not body:
                return None
            return {k: body[k] for k in ("index_patterns", "priority", "template", "_meta") if k in body}
        raise SiemError(f"unknown object {key[:60]}")

    def store(self, key: str, state: dict[str, Any] | None) -> None:
        kind, _, name = key.partition("/")
        if kind in ("data-view", "dashboard"):
            self.dash.store("dashboard" if kind == "dashboard" else "index-pattern", name, state)
        elif kind == "template" and self.indexer is not None:
            if state is not None:                    # never deleted: ALA's alerts keep arriving and need it
                self.indexer("PUT", "/_index_template/ala-alerts", json=state, what="create the index template")
        else:
            raise SiemError(f"unknown object {key[:60]}")

    def fixed(self) -> list[str]:
        return [f"data-view/ala-{self.slug}-alerts"] + (["template/ala-alerts"] if self.indexer is not None else [])

    def mark_of(self, key: str, state: dict[str, Any]) -> tuple[str, str] | None:
        kind = key.partition("/")[0]
        if kind == "dashboard":
            return dashboard_mark(state)
        if kind == "data-view":                      # has no description; the same name for the same index is ALA's own
            o = state["objects"][0]
            return (self.slug, "") if o.get("attributes", {}).get("title") == self.pattern() else None
        m = read_mark((state.get("_meta") or {}).get("ala"))
        return (self.slug, m[1]) if m and m[0] == "all" else None

    def package_shared(self, r: Rendered) -> dict[str, bytes]:
        out = {}
        rows = [x for o in r.objects if o.group == "dashboards" or o.key.startswith("data-view/") for x in o.state["objects"]]
        if rows:
            out["dashboards.ndjson"] = ("\n".join(json.dumps(x) for x in rows) + "\n").encode()
        out["index-template.json"] = json.dumps(index_template(False), indent=2).encode()
        return out


# ===================================================================================================== Elastic
RULE_FIELDS = ("rule_id", "type", "language", "query", "index", "name", "description", "risk_score", "severity", "interval",
               "from", "tags", "author", "license", "false_positives", "references", "max_signals", "threat",
               "timestamp_override", "enabled", "actions", "exceptions_list")
KEEP = ("enabled", "actions", "exceptions_list")             # the analysts' own settings survive an update by ALA
RISK = {"informational": 15, "low": 21, "medium": 47, "high": 73, "critical": 99}


class Elastic(SavedObjects):
    product = "Kibana"

    def __init__(self, cfg: dict[str, Any], secrets: dict[str, str], tenant: str,
                 open_client: Callable[..., httpx.Client]) -> None:
        super().__init__(cfg, secrets, tenant, open_client)
        headers = {"Authorization": f"ApiKey {secrets['api_key']}"} if secrets.get("api_key") else {}
        auth = (cfg["username"], secrets.get("password", "")) if cfg.get("username") and not headers else None
        space = cfg.get("space") or ""
        self.space = f"/s/{space}" if space and space != "default" else ""
        self.http = Door(cfg["url"], DASHBOARD_CALLS + RULE_CALLS, open_client(cfg, headers, auth), self.product)
        self.dash = DashboardStore(self.http, self.header, self.space[3:], self)
        self.tag = f"ALA {self.slug}"
        self.attack: Any = None
        if cfg.get("indexer_url"):
            self.indexer = Door(cfg["indexer_url"], TEMPLATE_CALLS, open_client(cfg, headers, auth), "Elasticsearch")

    def check(self) -> tuple[str, dict[str, Any]]:
        d = self.dash.status()
        version = str((d.get("version") or {}).get("number") or "")[:20]
        self.http("GET", f"{self.space}/api/saved_objects/_find", params={"type": "dashboard", "per_page": 1},
                  what="read saved objects")
        self.http("GET", f"{self.space}/api/detection_engine/rules/_find", params={"per_page": 1}, what="read detection rules")
        if self.indexer is not None:
            self.indexer("GET", "/_index_template/ala-alerts", none=(404,), what="read index templates")
        return f"connected to Kibana {version}", {"version": version}

    def prefetch(self) -> None:
        d = self.http("GET", f"{self.space}/api/detection_engine/rules/_find", what="read detection rules",
                      params={"per_page": 1000, "filter": f'alert.attributes.tags: "{self.tag}"'})
        for x in rows(d, "data"):
            self._seen[f"rule/{x.get('rule_id')}"] = self._clean(x)

    def listed(self) -> list[str]:
        self.prefetch()
        return self.dash.listed() + [k for k, v in self._seen.items() if k.startswith("rule/") and v
                                     and (self.mark_of(k, v) or ("",))[0] == self.slug]

    @staticmethod
    def _clean(d: dict[str, Any]) -> dict[str, Any]:
        return {k: d[k] for k in RULE_FIELDS if d.get(k) is not None}

    def fetch(self, key: str) -> dict[str, Any] | None:
        if not key.startswith("rule/"):
            return super().fetch(key)
        d = self.http("GET", f"{self.space}/api/detection_engine/rules", params={"rule_id": key[5:]}, none=(404,),
                      what="read detection rules")
        return self._clean(d) if isinstance(d, dict) and d.get("rule_id") else None

    def store(self, key: str, state: dict[str, Any] | None) -> None:
        if not key.startswith("rule/"):
            super().store(key, state)
            return
        path, h = f"{self.space}/api/detection_engine/rules", {self.header: "true"}
        if not key.startswith(f"rule/ala-{self.slug}-"):
            raise SiemError("refused: not one of ALA's rules")
        old = self.fetch(key)
        if state is None:
            if old is not None:
                self.http("DELETE", path, params={"rule_id": key[5:]}, headers=h, none=(404,), what="delete detection rules")
        else:
            self.http("POST" if old is None else "PUT", path, json=state, headers=h, what="create detection rules")

    def merged(self, key: str, new: dict[str, Any], old: dict[str, Any] | None) -> dict[str, Any]:
        return {**new, **{k: old[k] for k in KEEP if k in old}} if old and key.startswith("rule/") else new

    def mark_of(self, key: str, state: dict[str, Any]) -> tuple[str, str] | None:
        return read_mark(state.get("description")) if key.startswith("rule/") else super().mark_of(key, state)

    # ---- content
    def _threat(self, tactics: list[str], techniques: list[str]) -> list[dict[str, Any]]:
        """Elastic wants every technique below the tactic it serves."""
        a, base = self.attack, "https://attack.mitre.org"
        if a is None:
            return []
        out = []
        for t in tactics:
            tid = a.tactic_id(t)
            if not tid:
                continue
            inside: dict[str, dict[str, Any]] = {}
            for tech in techniques:
                info = a.technique(tech) or {}
                if t not in (info.get("tactics") or []):
                    continue
                parent = tech.split(".")[0]
                e = inside.setdefault(parent, {"id": parent, "name": a.technique_name(parent),
                                               "reference": f"{base}/techniques/{parent}/", "subtechnique": []})
                if "." in tech:
                    e["subtechnique"].append({"id": tech, "name": a.technique_name(tech),
                                              "reference": f"{base}/techniques/{tech.replace('.', '/')}/"})
            out.append({"framework": "MITRE ATT&CK",
                        "tactic": {"id": tid, "name": a.tactic_name(t), "reference": f"{base}/tactics/{tid}/"},
                        "technique": list(inside.values())})
        return out

    def _rule(self, rid: str, title: str, group: str, body: dict[str, Any], detail: str) -> Obj:
        full = {"rule_id": f"ala-{self.slug}-{rid}", "interval": "5m", "max_signals": 100, "enabled": True, "tags": [], **body}
        full["tags"] = [self.tag, "ALA", *full["tags"]]
        h = digest(full)[:12]
        full["description"] = f"{full['description']} {mark(self.slug, h)}"
        return Obj(f"rule/{full['rule_id']}", title, group, full, h, detail)

    def _alert_rule(self, a: Alert) -> Obj:
        return self._rule(f"alert-{a.id}", a.title, "alerts", {
            "type": "query", "language": "kuery", "name": f"ALA {self.tenant} - {a.title}", "description": a.description,
            "query": kql((("ala.tenant", (self.tenant,)), *a.where)), "index": [self.pattern()],
            "risk_score": RISK[a.severity], "severity": a.severity,
            # by arrival, with a long look back: Elastic itself never raises the same alert twice
            "from": "now-6h", "timestamp_override": "event.ingested"}, a.description)

    def render(self, choice: Choice, pick: Callable[..., Any]) -> Rendered:
        r = Rendered()
        self.render_shared(choice, r)
        if choice.alerts:
            r.objects += [self._alert_rule(a) for a in ALERT_RULES]
        if choice.rules:
            conv = EQLConverter(parse_sources(self.cfg.get("sources", "")))
            chosen, r.skipped, total = pick(conv.query)
            r.rules = [rule for rule, _ in chosen]
            for rule, (query, index) in chosen:
                r.objects.append(self._rule(digest(rule.id)[:16], rule.title, "rules", {
                    "type": "eql", "language": "eql", "query": query, "index": index, "name": f"ALA Sigma - {rule.title}"[:200],
                    "description": " ".join(f"{rule.description[:1500] or rule.title} Sigma rule {rule.id}.".split()),
                    "risk_score": RISK.get(rule.level, 47),
                    "severity": rule.level if rule.level in SEVERITIES else "low", "from": "now-10m",
                    "timestamp_override": "event.ingested",
                    "tags": ["Sigma", *(["DRL 1.1"] if rule.pack else [])],
                    "author": [x.strip() for x in rule.author.split(",") if x.strip()][:20] or ["ALA"],
                    "license": "Detection Rule License 1.1" if rule.pack else "",
                    "false_positives": [str(x)[:300] for x in rule.falsepositives[:10]],
                    "references": [str(x) for x in rule.references[:20] if str(x).startswith("http")],
                    "threat": self._threat(rule.tactics, rule.techniques)}, f"{rule.level}, {rule.id}"))
            r.notes.append(f"{total} rules fit your choice; {len(chosen)} are taken, the most severe first.")
        return r

    def package(self, r: Rendered) -> dict[str, bytes]:
        out = self.package_shared(r)
        rules = [o.state for o in r.objects if o.key.startswith("rule/")]
        if rules:
            out["detection-rules.ndjson"] = ("\n".join(json.dumps(x) for x in rules) + "\n").encode()
        out["README.txt"] = (
            "1. Elasticsearch: PUT _index_template/ala-alerts with index-template.json (before ALA writes its first alert).\n"
            "2. Kibana > Stack Management > Saved Objects > Import: dashboards.ndjson.\n"
            "3. Kibana > Security > Rules > Import rules: detection-rules.ndjson.\n").encode()
        return out
