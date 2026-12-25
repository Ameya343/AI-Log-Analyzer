"""Stand-ins for Splunk, Kibana / OpenSearch Dashboards, OpenSearch / Elasticsearch and the Wazuh manager.

They keep what is written, answer in the product's own form, refuse what the product would refuse (missing headers, wrong
credentials, broken XML, unknown fields, duplicate names) and can be told to fail. Nothing here reaches the network."""
from __future__ import annotations

import base64
import copy
import json
import re
import xml.etree.ElementTree as ET
from email.parser import BytesParser
from typing import Any, Callable
from urllib.parse import parse_qs, unquote

import httpx


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class Base:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail: Callable[[httpx.Request], httpx.Response | None] = lambda req: None

    def writes(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] != "GET" and not c[1].endswith(("/authenticate", "/_export"))]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = unquote(req.url.raw_path.decode().partition("?")[0])
        self.calls.append((req.method, path))
        bad = self.fail(req)
        return bad if bad is not None else self.answer(req, path)

    def answer(self, req: httpx.Request, path: str) -> httpx.Response:
        raise NotImplementedError


# ======================================================================================================== Splunk
class Splunk(Base):
    """splunkd's management port."""
    SEARCH_KEYS = {"name", "search", "description", "is_scheduled", "cron_schedule", "dispatch.earliest_time",
                   "dispatch.latest_time", "alert_type", "alert_comparator", "alert_threshold", "alert.severity", "alert.track",
                   "alert.digest_mode", "alert.suppress", "alert.suppress.fields", "alert.suppress.period", "disabled"}

    def __init__(self) -> None:
        super().__init__()
        self.searches: dict[str, dict[str, Any]] = {}
        self.views: dict[str, str] = {}
        self.apps: dict[str, dict[str, dict[str, Any]]] = {}         # saved searches in other apps

    @staticmethod
    def _error(status: int, text: str) -> httpx.Response:
        return httpx.Response(status, json={"messages": [{"type": "ERROR", "text": text}]})

    def _entry(self, kind: str, name: str) -> dict[str, Any]:
        if kind == "views":
            return {"name": name, "content": {"eai:data": self.views[name], "label": "x", "eai:acl": None}}
        c = dict(self.searches[name])
        for k in ("is_scheduled", "alert.digest_mode", "alert.suppress", "disabled"):    # Splunk answers with booleans
            c[k] = c.get(k) in ("1", True)
        c["alert.severity"] = int(c.get("alert.severity") or 3)
        return {"name": name, "content": {**c, "next_scheduled_time": "2026-12-24 12:00:00 UTC", "qualifiedSearch": "x"}}

    def answer(self, req: httpx.Request, path: str) -> httpx.Response:
        if req.headers.get("authorization") != "Bearer splunk-token":
            return self._error(401, "call not properly authenticated")
        q = {k: v[0] for k, v in parse_qs(req.url.query.decode()).items()}
        assert q.get("output_mode") == "json"
        if path == "/services/server/info":
            return httpx.Response(200, json={"entry": [{"name": "server-info", "content": {"version": "10.0.1"}}]})
        m = re.fullmatch(r"/servicesNS/nobody/([^/]+)/(saved/searches|data/ui/views)(?:/(.+))?", path)
        if not m:
            return self._error(404, "Not Found")
        if m[1] in self.apps and req.method == "GET" and m[2] == "saved/searches" and m[3]:
            c = self.apps[m[1]].get(m[3])
            return httpx.Response(200, json={"entry": [{"name": m[3], "content": {
                k: v == "1" for k, v in c.items()}}]}) if c else self._error(404, f"Could not find object id={m[3]}")
        if m[1] != "search":
            return self._error(404, f"Application does not exist: {m[1]}")
        kind, name = m[2].rsplit("/", 1)[1], m[3]
        box: dict[str, Any] = self.views if kind == "views" else self.searches
        if req.method == "GET" and name is None:
            want = re.fullmatch(r'name="(.*)"', q.get("search", 'name="*"'))
            pat = re.compile(re.escape(want[1]).replace(r"\*", ".*"))
            names = sorted(n for n in box if pat.fullmatch(n))
            count = int(q.get("count", 30))
            return httpx.Response(200, json={"entry": [self._entry(kind, n) for n in (names[:count] if count else names)]})
        if req.method == "GET":
            return httpx.Response(200, json={"entry": [self._entry(kind, name)]}) if name in box else \
                self._error(404, f"Could not find object id={name}")
        if req.method == "DELETE":
            if name not in box:
                return self._error(404, f"Could not find object id={name}")
            del box[name]
            return httpx.Response(200, json={"entry": []})
        assert req.headers["content-type"] == "application/x-www-form-urlencoded"
        form = {k: v[0] for k, v in parse_qs(req.content.decode(), keep_blank_values=True).items()}
        if name is None:
            name = form.get("name")
            if not name:
                return self._error(400, "Cannot perform action \"POST\" without a target name to act on.")
            if name in box:
                return self._error(409, f"Unable to create saved search with name '{name}'. A saved search with that name already exists.")
        elif "name" in form:
            return self._error(400, 'Argument "name" is not supported by this handler.')
        elif name not in box:
            return self._error(404, f"Could not find object id={name}")
        if kind == "views":
            try:
                ET.fromstring(form["eai:data"])
            except ET.ParseError as exc:
                return self._error(400, f"Error in 'eai:data': {exc}")
            self.views[name] = form["eai:data"]
        else:
            unknown = set(form) - self.SEARCH_KEYS
            if unknown:
                return self._error(400, f'Argument "{sorted(unknown)[0]}" is not supported by this handler.')
            if not form.get("search"):
                return self._error(400, "The following required arguments are missing: search.")
            if len(name) > 100:
                return self._error(400, "Parameter \"name\" must be less than 100 characters.")
            self.searches.setdefault(name, {}).update({k: v for k, v in form.items() if k != "name"})
        return httpx.Response(201 if m[3] is None else 200, json={"entry": [self._entry(kind, name)]})


# ================================================================================ Kibana / OpenSearch Dashboards
RULE_REQUIRED = {"type", "name", "description", "risk_score", "severity"}
RULE_KNOWN = RULE_REQUIRED | {"rule_id", "language", "query", "index", "interval", "from", "to", "tags", "author", "license",
                              "false_positives", "references", "max_signals", "threat", "timestamp_override", "enabled",
                              "actions", "exceptions_list", "id"}


class Dashboards(Base):
    def __init__(self, header: str, check_auth: Callable[[httpx.Request], bool], *, version: str = "9.2.0",
                 rules: bool = False, space: str = "") -> None:
        super().__init__()
        self.header, self.ok, self.version, self.with_rules, self.space = header, check_auth, version, rules, space
        self.objects: dict[tuple[str, str], dict[str, Any]] = {}
        self.rules: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _error(status: int, text: str) -> httpx.Response:
        return httpx.Response(status, json={"statusCode": status, "error": "Error", "message": text})

    def answer(self, req: httpx.Request, path: str) -> httpx.Response:
        if not self.ok(req):
            return self._error(401, "Unauthorized")
        if self.space:
            if not path.startswith(f"/s/{self.space}/"):
                return self._error(404, "Not Found")
            path = path.removeprefix(f"/s/{self.space}")
        q = {k: v[0] for k, v in parse_qs(req.url.query.decode()).items()}
        if req.method != "GET" and self.header not in req.headers:
            return self._error(400, f"Request must contain a {self.header} header.")
        if path == "/api/status":
            return httpx.Response(200, json={"name": "kibana", "version": {"number": self.version}})
        if path.startswith("/api/detection_engine/rules") and self.with_rules:
            return self._rules(req, path, q)
        if path == "/api/saved_objects/_import" and req.method == "POST":
            return self._import(req, q)
        if path == "/api/saved_objects/_export" and req.method == "POST":
            return self._export(json.loads(req.content))
        if path == "/api/saved_objects/_find":
            words = [w for w in re.findall(r"\w+", q.get("search", "").lower())]
            hits = [o for (t, _), o in sorted(self.objects.items()) if t == q["type"]
                    and all(w in re.findall(r"\w+", o["attributes"]["title"].lower()) for w in words)]
            return httpx.Response(200, json={"page": 1, "total": len(hits), "saved_objects": hits[:int(q["per_page"])]})
        m = re.fullmatch(r"/api/saved_objects/([a-z-]+)/([^/]+)", path)
        if m:
            o = self.objects.get((m[1], m[2]))
            if o is None:
                return self._error(404, f"Saved object [{m[1]}/{m[2]}] not found")
            if req.method == "DELETE":
                del self.objects[m[1], m[2]]
                return httpx.Response(200, json={})
            return httpx.Response(200, json=o)
        return self._error(404, "Not Found")

    def _import(self, req: httpx.Request, q: dict[str, str]) -> httpx.Response:
        assert q.get("overwrite") == "true"
        msg = BytesParser().parsebytes(b"Content-Type: " + req.headers["content-type"].encode() + b"\r\n\r\n" + req.content)
        part = msg.get_payload()[0]
        assert part.get_param("name", header="content-disposition") == "file" and part.get_filename().endswith(".ndjson")
        rows = [json.loads(x) for x in part.get_payload(decode=True).decode().splitlines() if x]
        have = set(self.objects) | {(o["type"], o["id"]) for o in rows}
        errors = [{"id": o["id"], "type": o["type"], "error": {"type": "missing_references", "references": [r]}}
                  for o in rows for r in o["references"] if (r["type"], r["id"]) not in have]
        for o in rows:
            self._check(o)
        if errors:
            return httpx.Response(200, json={"success": False, "successCount": 0, "errors": errors})
        for o in rows:                       # newer versions rewrite the version fields and add their own
            o = copy.deepcopy(o)
            mig = o.pop("migrationVersion", None)
            if mig:
                o["typeMigrationVersion"], o["coreMigrationVersion"] = mig[o["type"]], "8.8.0"
            self.objects[o["type"], o["id"]] = {**o, "updated_at": "2026-12-24T12:00:00.000Z", "version": "WzEsMV0=",
                                                "namespaces": [self.space or "main"], "managed": False}
        return httpx.Response(200, json={"success": True, "successCount": len(rows)})

    @staticmethod
    def _check(o: dict[str, Any]) -> None:
        """What Kibana would only show as a broken panel."""
        a, refs = o["attributes"], {r["name"]: r for r in o["references"]}
        assert a["title"]
        if o["type"] == "index-pattern":
            assert a["timeFieldName"] == "@timestamp"
            return
        src = json.loads(a["kibanaSavedObjectMeta"]["searchSourceJSON"])
        if "indexRefName" in src:
            assert refs[src["indexRefName"]]["type"] == "index-pattern"
        if o["type"] == "visualization":
            v = json.loads(a["visState"])
            json.loads(a["uiStateJSON"])
            ids = [x["id"] for x in v["aggs"]]
            assert len(ids) == len(set(ids)) and v["title"] == a["title"]
            assert all(x["params"].get("orderBy", "1") in ids for x in v["aggs"])
        elif o["type"] == "search":
            assert a["columns"] and a["sort"] == [["@timestamp", "desc"]]
        elif o["type"] == "dashboard":
            panels = json.loads(a["panelsJSON"])
            cells = set()
            for p in panels:
                assert refs[p["panelRefName"]]
                g = p["gridData"]
                assert g["x"] + g["w"] <= 48
                mine = {(x, y) for x in range(g["x"], g["x"] + g["w"]) for y in range(g["y"], g["y"] + g["h"])}
                assert not cells & mine, "panels overlap"
                cells |= mine

    def _export(self, body: dict[str, Any]) -> httpx.Response:
        out, todo = {}, [(o["type"], o["id"]) for o in body["objects"]]
        if any(k not in self.objects for k in todo):
            return self._error(400, "Error fetching objects to export")
        while todo:
            k = todo.pop()
            if k in out or k not in self.objects:
                continue
            out[k] = {x: v for x, v in self.objects[k].items() if x != "namespaces"}
            if body.get("includeReferencesDeep"):
                todo += [(r["type"], r["id"]) for r in out[k]["references"]]
        return httpx.Response(200, headers={"content-type": "application/ndjson"},
                              text="\n".join(json.dumps(o) for o in out.values()))

    def _rules(self, req: httpx.Request, path: str, q: dict[str, str]) -> httpx.Response:
        if path.endswith("/_find"):
            m = re.fullmatch(r'alert\.attributes\.tags: "(.*)"', q.get("filter", ""))
            hits = [r for r in self.rules.values() if not m or m[1] in r["tags"]]
            return httpx.Response(200, json={"page": 1, "total": len(hits), "data": hits[:int(q["per_page"])]})
        if req.method in ("GET", "DELETE"):
            r = self.rules.get(q["rule_id"])
            if r is None:
                return self._error(404, f"rule_id: \"{q['rule_id']}\" not found")
            if req.method == "DELETE":
                del self.rules[q["rule_id"]]
            return httpx.Response(200, json=r)
        b = json.loads(req.content)
        problem = sorted(RULE_REQUIRED - set(b)) or sorted(set(b) - RULE_KNOWN)
        if problem or b["severity"] not in ("low", "medium", "high", "critical") or not 0 <= b["risk_score"] <= 100 \
                or b["type"] not in ("query", "eql") or (b["type"] == "eql") != (b["language"] == "eql"):
            return self._error(400, f"[request body]: {problem}")
        for t in b.get("threat", []):
            assert t["framework"] == "MITRE ATT&CK" and re.fullmatch(r"TA\d{4}", t["tactic"]["id"])
            for x in t["technique"]:
                assert re.fullmatch(r"T\d{4}", x["id"]) and x["name"]
                assert all(re.fullmatch(x["id"] + r"\.\d{3}", s["id"]) for s in x["subtechnique"])
        exists = b["rule_id"] in self.rules
        if (req.method == "POST") == exists:
            return self._error(409 if exists else 404, f"rule_id: \"{b['rule_id']}\" {'already exists' if exists else 'not found'}")
        now = {"id": "11111111-2222-4333-8444-555555555555", "version": 1, "created_by": "ala", "revision": 0, "to": "now",
               "actions": [], "exceptions_list": [], "immutable": False}
        self.rules[b["rule_id"]] = {**now, **b}
        return httpx.Response(200, json=self.rules[b["rule_id"]])


# =========================================================================== OpenSearch / Elasticsearch / indexer
class Indexer(Base):
    def __init__(self, check_auth: Callable[[httpx.Request], bool], version: str = "3.2.0") -> None:
        super().__init__()
        self.ok, self.version = check_auth, version
        self.templates: dict[str, dict[str, Any]] = {}
        self.monitors: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _error(status: int, text: str) -> httpx.Response:
        return httpx.Response(status, json={"error": {"type": "exception", "reason": text}, "status": status})

    def answer(self, req: httpx.Request, path: str) -> httpx.Response:
        if not self.ok(req):
            return self._error(401, "Unauthorized")
        if path == "/":
            return httpx.Response(200, json={"version": {"number": self.version, "distribution": "opensearch"}})
        m = re.fullmatch(r"/_index_template/([\w-]+)", path)
        if m and req.method == "GET":
            t = self.templates.get(m[1])
            return httpx.Response(200, json={"index_templates": [{"name": m[1], "index_template": {**t, "composed_of": []}}]}) \
                if t else self._error(404, "index template matching [ala-alerts] not found")
        if m and req.method == "PUT":
            b = json.loads(req.content)
            assert set(b) <= {"index_patterns", "priority", "template", "_meta"}
            # settings come back in another form
            s = b["template"]["settings"]
            b["template"]["settings"] = {"index": {k.removeprefix("index."): str(v) for k, v in s.items()}} \
                if any(k.startswith("index.") for k in s) else s
            self.templates[m[1]] = b
            return httpx.Response(200, json={"acknowledged": True})
        base = "/_plugins/_alerting/monitors"
        if path == f"{base}/_search":
            b = json.loads(req.content)
            want = b["query"]["prefix"]["monitor.name.keyword"]
            hits = [{"_id": i, "_source": {"monitor": x}} for i, x in self.monitors.items() if x["name"].startswith(want)]
            return httpx.Response(200, json={"hits": {"total": {"value": len(hits)}, "hits": hits[:b["size"]]}})
        m = re.fullmatch(re.escape(base) + r"(?:/([\w-]+))?", path)
        if m and req.method in ("POST", "PUT"):
            b = json.loads(req.content)
            assert b["type"] == "monitor" and b["monitor_type"] == "query_level_monitor"
            assert re.fullmatch(r"[1-5]", b["triggers"][0]["severity"]) and len(b["name"]) <= 256
            if (req.method == "POST") != (m[1] is None) or (m[1] and m[1] not in self.monitors):
                return self._error(404, "Monitor not found")
            i = m[1] or f"mon{len(self.calls)}"
            self.monitors[i] = {**b, "schema_version": 8, "enabled_time": 1, "last_update_time": 2, "user": {"name": "ala"},
                                "triggers": [{"query_level_trigger": {"id": "t1", **t}} for t in
                                             (x.get("query_level_trigger", x) for x in b["triggers"])]}
            return httpx.Response(201 if req.method == "POST" else 200, json={"_id": i, "monitor": self.monitors[i]})
        if m and req.method == "DELETE":
            return httpx.Response(200, json={"_id": m[1]}) if self.monitors.pop(m[1], None) else self._error(404, "Monitor not found")
        return self._error(404, "no handler")


# ========================================================================================================== Wazuh
class Manager(Base):
    def __init__(self, version: str = "4.14.1") -> None:
        super().__init__()
        self.version, self.restarts, self.tokens = version, 0, 0
        self.files: dict[tuple[str, str], str] = {}
        self.other_ids: dict[int, str] = {111500: "local_rules.xml"}
        self.fault = ""

    @staticmethod
    def _error(status: int, text: str) -> httpx.Response:
        return httpx.Response(status, json={"title": "Error", "detail": text, "error": 4000})

    def answer(self, req: httpx.Request, path: str) -> httpx.Response:
        q = {k: v[0] for k, v in parse_qs(req.url.query.decode()).items()}
        if path == "/security/user/authenticate":
            if req.headers.get("authorization") != basic("wazuh-ala", "manager-pw"):
                return self._error(401, "Invalid credentials")
            self.tokens += 1
            return httpx.Response(200, text="eyJhbGciOiJFUzUxMiJ9.eyJzdWIiOiJ3YXp1aCJ9.c2lnbmF0dXJl")
        if not req.headers.get("authorization", "").startswith("Bearer eyJ"):
            return self._error(401, "No authorization token provided")
        if path == "/":
            return httpx.Response(200, json={"data": {"title": "Wazuh API REST", "api_version": self.version}, "error": 0})
        if path == "/rules":
            items = [{"id": i, "filename": f} for i, f in self.other_ids.items()]
            for (kind, name), text in self.files.items():
                items += [{"id": int(i), "filename": name} for i in re.findall(r'<rule id="(\d+)"', text) if kind == "rules"]
            m = re.fullmatch(r"id>(\d+);id<(\d+)", q.get("q", "id>0;id<999999"))
            items = sorted((i for i in items if int(m[1]) < i["id"] < int(m[2])), key=lambda i: i["id"])
            off = int(q.get("offset", 0))
            return httpx.Response(200, json={"data": {"affected_items": items[off:off + int(q["limit"])],
                                                      "total_affected_items": len(items)}, "error": 0})
        if path == "/manager/configuration/validation":
            bad = self._validate()
            return httpx.Response(200, json={"data": {"affected_items": [{"name": "node01", "status": "ERROR" if bad else "OK",
                                                                          **({"details": [bad]} if bad else {})}]}, "error": 0})
        if path == "/manager/restart" and req.method == "PUT":
            self.restarts += 1
            return httpx.Response(202, json={"data": {"affected_items": ["node01"]}, "error": 0})
        m = re.fullmatch(r"/(rules|decoders)/files/([\w.]+)", path)
        if not m or self.version.startswith("5"):
            return self._error(404, "Not Found")
        key = (m[1], m[2])
        if req.method == "GET":
            assert q.get("raw") == "true"
            return httpx.Response(200, text=self.files[key], headers={"content-type": "application/xml"}) if key in self.files \
                else self._error(404, "File was not found")
        if req.method == "DELETE":
            if self.files.pop(key, None) is None:
                return httpx.Response(200, json={"error": 1, "data": {"failed_items": [{"error": {"message": "File not found"}}]}})
            return httpx.Response(200, json={"error": 0, "data": {"affected_items": [m[2]]}})
        assert req.headers["content-type"] == "application/octet-stream" and q.get("overwrite") == "true"
        text = req.content.decode()
        try:
            ET.fromstring(f"<r>{text}</r>")
        except ET.ParseError as exc:
            return httpx.Response(200, json={"error": 1, "message": "Could not upload", "data": {"failed_items": [
                {"error": {"code": 1113, "message": f"XML syntax error: {exc}"}, "id": [m[2]]}]}})
        self.files[key] = text
        return httpx.Response(200, json={"error": 0, "data": {"affected_items": [f"etc/{m[1]}/{m[2]}"]}})

    def _validate(self) -> str:
        if self.fault and any(self.fault in t for t in self.files.values()):
            return "Invalid rule"
        ids = [i for (k, _), t in self.files.items() if k == "rules" for i in re.findall(r'<rule id="(\d+)"', t)]
        ids += [str(i) for i in self.other_ids]
        return "Duplicate rule ID" if len(ids) != len(set(ids)) else ""


class World:
    """All of them behind one transport, by host name."""

    def __init__(self) -> None:
        def key(req: httpx.Request) -> bool:
            return req.headers.get("authorization") == "ApiKey elastic-key"

        def user(req: httpx.Request) -> bool:
            return req.headers.get("authorization") == basic("ala", "os-pw")
        self.splunk = Splunk()
        self.kibana = Dashboards("kbn-xsrf", key, rules=True, space="soc")
        self.elastic = Indexer(key, "9.2.0")
        self.osd = Dashboards("osd-xsrf", user, version="3.2.0")
        self.opensearch = Indexer(user)
        self.wazuh = Dashboards("osd-xsrf", user, version="2.19.1")
        self.wazuh_indexer = Indexer(user, "2.19.1")
        self.manager = Manager()
        self.hosts = {"10.0.0.1": self.splunk, "10.0.0.2": self.kibana, "10.0.0.3": self.elastic, "10.0.0.4": self.osd,
                      "10.0.0.5": self.opensearch, "10.0.0.6": self.wazuh, "10.0.0.7": self.wazuh_indexer,
                      "10.0.0.8": self.manager}
        self.transport = httpx.MockTransport(lambda req: self.hosts[req.url.host](req))


# the forms, filled in: kind -> (settings, credentials)
CONNECTIONS: dict[str, tuple[dict[str, Any], dict[str, str]]] = {
    "siem.splunk": ({"url": "https://10.0.0.1:8089"}, {"token": "splunk-token"}),
    "siem.elastic": ({"url": "https://10.0.0.2:5601", "space": "soc", "indexer_url": "https://10.0.0.3:9200"},
                     {"api_key": "elastic-key"}),
    "siem.opensearch": ({"url": "https://10.0.0.4:5601", "indexer_url": "https://10.0.0.5:9200", "username": "ala"},
                        {"password": "os-pw"}),
    "siem.wazuh": ({"url": "https://10.0.0.6", "indexer_url": "https://10.0.0.7:9200", "username": "ala",
                    "manager_url": "https://10.0.0.8:55000", "manager_username": "wazuh-ala"},
                   {"password": "os-pw", "manager_password": "manager-pw"}),
}
