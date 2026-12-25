"""Attacks on web servers in the graph: the attacker, the server and the requests between them.

Web requests are not kept as relationships (a public site would get one for every visitor), so they are looked up for
the addresses that have alerts. An entity with alerts is shown even when nothing is known about its relationships."""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import build_ctx
from consolekit import add_users, session

from ala.api.app import create_app
from ala.graph.analytics import WEB_CLIENTS, graph_view
from ala.parsers.base import RawRecord

START = datetime(2026, 12, 25, 9, 0, tzinfo=timezone.utc)
EVE, SITE = "203.0.113.66", "https:shop"
UI_DIR = Path(__file__).parents[1] / "src" / "ala" / "ui"
NODE = shutil.which("node")


def clf(at: float, ip: str, url: str, status: int, method: str = "GET") -> str:
    ts = (START + timedelta(seconds=at)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{ts}] "{method} {url} HTTP/1.1" {status} 512 "-" "Mozilla/5.0"'


def guessing(ip: str = EVE, start: float = 0, n: int = 12) -> list[str]:
    return [clf(start + i, ip, "/login", 401, "POST") for i in range(n)]


def feed(ctx, lines: list[str], source: str = SITE, kind: str = "nginx", tenant: str = "default") -> None:
    ctx.engine.process([RawRecord(tenant=tenant, source_id=source, source_type=kind, payload=x) for x in lines])
    ctx.engine.flush()


def shape(g: dict) -> tuple[dict, dict]:
    return {n["key"]: n for n in g["nodes"]}, {(e["src"], e["dst"], e["relation"]): e for e in g["edges"]}


def test_a_web_attack_is_drawn_and_ordinary_visitors_are_not(ctx):
    feed(ctx, [*guessing(), clf(20, EVE, "/", 200), *(clf(i, f"198.51.100.{i}", "/", 200) for i in range(1, 60))])
    for center in (None, [f"ip:{EVE}"]):
        nodes, edges = shape(graph_view(ctx.store, "default", center=center, depth=1))
        assert set(nodes) == {f"ip:{EVE}", f"web_server:{SITE}"}
        assert nodes[f"ip:{EVE}"]["status"] == "alerted" and nodes[f"web_server:{SITE}"]["status"] == "at-risk"
        e = edges[(f"ip:{EVE}", f"web_server:{SITE}", "web_request")]
        assert len(edges) == 1 and e["count"] == 13 and e["status"] == "alerted"
        assert (e["first_seen"], e["last_seen"]) == ("2026-12-25T09:00:00.000Z", "2026-12-25T09:00:20.000Z")
        assert nodes[f"web_server:{SITE}"]["first_seen"] == "", "other visitors came earlier, so ALA must not claim a first time"


def test_two_attackers_of_one_server_are_one_picture(ctx):
    other = "198.51.100.9"
    feed(ctx, guessing() + guessing(other, 100))
    nodes, _ = shape(graph_view(ctx.store, "default", center=[f"ip:{EVE}"], depth=1))
    assert set(nodes) == {f"ip:{EVE}", f"web_server:{SITE}"}
    nodes, edges = shape(graph_view(ctx.store, "default", center=[f"ip:{EVE}"], depth=2))
    assert set(nodes) == {f"ip:{EVE}", f"ip:{other}", f"web_server:{SITE}"} and len(edges) == 2


def test_the_server_is_a_computer_when_its_name_or_address_is_known(tmp_path):
    ctx = build_ctx(tmp_path)
    iis = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status"
    feed(ctx, [iis, *(f"2026-12-25 09:00:{i:02d} 10.0.0.5 POST /login.aspx - 443 - {EVE} Mozilla/5.0 200" for i in range(12))],
         source="iis:web01", kind="iis")
    nodes, edges = shape(graph_view(ctx.store, "default"))
    assert (f"ip:{EVE}", "ip:10.0.0.5", "web_request") in edges
    nodes, edges = shape(graph_view(ctx.store, "default", host_for_ip={"10.0.0.5": "web01"}.get))
    assert (f"ip:{EVE}", "host:web01", "web_request") in edges and nodes["host:web01"]["type"] == "host"
    ctx.close()


def test_a_named_server_joins_what_else_is_known_about_it(ctx):
    """Requests to a server and what happens on it afterwards belong to one picture."""
    rows = [{"category": "web", "host": "WEB01.corp.example", "dst_ip": None, "source_id": s, "first_seen": "2026-12-25T09:00:00.000Z",
             "last_seen": "2026-12-25T09:01:00.000Z", "count": 5} for s in ("a", "b")]
    feed(ctx, guessing())
    ctx.store.web_requests = lambda *a, **k: ([dict(r) for r in rows], False)
    ctx.store.upsert_entities("default", [{"key": k, "type": k.split(":")[0], "value": k.split(":")[1], "first_seen": "2026-11-01T00:00:00.000Z",
                                           "last_seen": "2026-12-25T09:05:00.000Z", "count": 1, "attrs": {}} for k in ("host:web01", "user:svc")])
    ctx.store.upsert_edges("default", [{"src": "user:svc", "dst": "host:web01", "relation": "logon", "count": 9, "attrs": {},
                                        "first_seen": "2026-11-01T00:00:00.000Z", "last_seen": "2026-12-25T09:05:00.000Z"}])
    nodes, edges = shape(graph_view(ctx.store, "default", center=[f"ip:{EVE}"], depth=2))
    assert set(nodes) == {f"ip:{EVE}", "host:web01", "user:svc"}
    assert edges[(f"ip:{EVE}", "host:web01", "web_request")]["count"] == 10, "two logs of one server are one connection"
    assert nodes["host:web01"]["first_seen"] == "2026-11-01T00:00:00.000Z"


def test_an_entity_with_alerts_is_shown_without_any_relationship(ctx):
    row = {"type": "ip", "first_seen": "2026-12-25T09:00:00.000Z", "last_seen": "2026-12-25T09:00:00.000Z", "count": 0, "attrs": {}}
    ctx.store.upsert_entities("default", [{**row, "key": "ip:192.0.2.1", "value": "192.0.2.1", "risk": 70, "risk_mode": "max"},
                                          {**row, "key": "ip:192.0.2.2", "value": "192.0.2.2"}])
    nodes, _ = shape(graph_view(ctx.store, "default"))
    assert set(nodes) == {"ip:192.0.2.1"} and nodes["ip:192.0.2.1"]["status"] == "alerted"
    assert set(shape(graph_view(ctx.store, "default", center=["ip:192.0.2.2"]))[0]) == {"ip:192.0.2.2"}, "asked for by name"
    assert not graph_view(ctx.store, "default", since="2026-12-26T00:00:00.000Z")["nodes"]
    assert not graph_view(ctx.store, "acme")["nodes"], "never another organisation's"


def test_an_alert_about_something_else_does_not_colour_the_requests(ctx):
    feed(ctx, [clf(i, "10.0.0.8", "/intranet", 200) for i in range(5)])
    ctx.store.upsert_entities("default", [{"key": "ip:10.0.0.8", "type": "ip", "value": "10.0.0.8", "risk": 80, "risk_mode": "max", "count": 0,
                                           "first_seen": "2026-12-25T09:00:00.000Z", "last_seen": "2026-12-25T09:00:00.000Z", "attrs": {"alerts": ["det-gone"]}}])
    nodes, edges = shape(graph_view(ctx.store, "default"))
    assert edges[("ip:10.0.0.8", f"web_server:{SITE}", "web_request")]["status"] == "observed"
    assert nodes[f"web_server:{SITE}"]["first_seen"] == ""


def test_the_work_for_one_picture_has_a_limit(ctx, monkeypatch):
    feed(ctx, guessing(n=40))
    rows, more = ctx.store.web_requests("default", EVE, newest=30)
    assert more and rows[0]["count"] == 30 and rows[0]["last_seen"] == "2026-12-25T09:00:39.000Z", "the newest ones"
    rows, more = ctx.store.web_requests("default", EVE)
    assert not more and rows[0]["count"] == 40
    assert ctx.store.web_requests("default", EVE, since="2026-12-25T10:00:00.000Z") == ([], False)
    assert ctx.store.web_requests("acme", EVE) == ([], False)
    row = {"type": "ip", "first_seen": "2026-12-25T09:00:00.000Z", "last_seen": "2026-12-25T09:00:00.000Z", "count": 0, "attrs": {}, "risk_mode": "max"}
    ctx.store.upsert_entities("default", [{**row, "key": f"ip:192.0.2.{i}", "value": f"192.0.2.{i}", "risk": 90} for i in range(100)])
    asked, real = [], ctx.store.web_requests
    monkeypatch.setattr(ctx.store, "web_requests", lambda t, ip, *a: asked.append(ip) or real(t, ip, *a))
    graph_view(ctx.store, "default", center=[f"ip:{EVE}"])
    assert len(asked) == WEB_CLIENTS and asked[0] == EVE, "the incident's own address comes first"


def test_the_console_shows_it_and_hides_addresses_from_masked_roles(tmp_path):
    ctx = build_ctx(tmp_path)
    add_users(ctx, ("ana", ["analyst"], "default"), ("ro", ["read_only"], "default"))
    feed(ctx, guessing())
    app = create_app(ctx)
    ana, ro = session(app, "ana"), session(app, "ro")
    inc = ana.get("/api/v1/incidents").json()[0]["id"]
    for path in (f"/api/v1/incidents/{inc}/graph?depth=1", "/api/v1/graph"):
        nodes, edges = shape(ana.get(path).json())
        assert (f"ip:{EVE}", f"web_server:{SITE}", "web_request") in edges and set(nodes) == {f"ip:{EVE}", f"web_server:{SITE}"}
        hidden = ro.get(path)
        nodes, edges = shape(hidden.json())
        assert EVE not in hidden.text and len(nodes) == 2 and len(edges) == 1
        assert all(e["src"] in nodes and e["dst"] in nodes for e in hidden.json()["edges"]), "still one connected picture"
    ctx.close()


PAGE = """
global.window = {}; require(process.argv[1]); const G = window.ALAGraph, d = JSON.parse(require("fs").readFileSync(0, "utf8"));
const drawn = []; class El { constructor(tag) { this.tag = tag; this.kids = []; this.at = {}; this.classList = { toggle() {} }; this.style = {}; this.clientWidth = 800; this.clientHeight = 380; this.value = "suspicious"; }
  set textContent(t) { this.kids = [t]; } setAttribute(k, v) { this.at[k] = v; } addEventListener() {} append(...k) { this.kids.push(...k); } replaceChildren(...k) { this.kids = k; } }
const el = (tag, ...rest) => { const e = new El(tag); for (const r of rest.flat(3)) if (typeof r === "string" || r instanceof El) e.kids.push(r); return e; };
let ready; global.ResizeObserver = class { constructor(f) { ready = f; } observe() {} disconnect() {} };
window.ALA = { h: el, svg: (tag, attrs, ...rest) => el(tag, ...rest), fmt: String, sentence: String, onLeave() {} };
const text = (e) => (e instanceof El ? e.kids.map(text).join(" ") : String(e)), panel = G.mount(d, { compact: true }); ready(); console.log(text(panel));
"""


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_what_the_page_writes(ctx):
    def page(g):
        r = subprocess.run([NODE, "-e", PAGE, str(UI_DIR / "graph.js")], input=json.dumps(g), capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout

    feed(ctx, guessing())
    g = graph_view(ctx.store, "default", center=[f"ip:{EVE}"], depth=1)
    text = page(g)
    assert "2 of 2 entities" in text and EVE in text and SITE in text and "web request, 12 recorded" in text
    g["edges"][0]["attrs"]["or_more"] = True
    assert "web request, 12 or more recorded" in page(g)
    empty = {"nodes": [], "edges": [], "attack_paths": []}
    assert "Nothing is recorded about connections here." in page(empty) and "Choose another view" not in page(empty)
    quiet = {**empty, "nodes": [{"key": "host:a", "type": "host", "value": "a", "status": "baseline", "risk": 0, "count": 3, "attrs": {}}]}
    assert "Nothing suspicious here. Choose another view above." in page(quiet)


PLACES = PAGE.replace("console.log(text(panel));", """
const all = (e, tag) => (e instanceof El ? [...(e.tag === tag ? [e] : []), ...e.kids.flatMap((k) => all(k, tag))] : []);
console.log(JSON.stringify({ lines: all(panel, "line").map((l) => ["x1", "y1", "x2", "y2"].map((k) => Number(l.at[k]))),
  names: all(panel, "g").filter((g) => g.at.transform).map((g) => { const [t] = all(g, "text"); return [text(t), ...g.at.transform.match(/[-\\d.]+/g).map(Number), t.at["text-anchor"], t.at.x, t.at.y]; }) }));
""")


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_no_line_runs_through_a_name():
    """Two attackers and one web server lie in a row: the lines went through the names of the left one and of the server."""
    def node(kind, value, status):
        return {"key": f"{kind}:{value}", "type": kind, "value": value, "status": status, "risk": 70, "count": 1, "attrs": {}}

    nodes = [node("ip", "203.0.113.5", "alerted"), node("ip", "203.0.113.1", "alerted"), node("web_server", "https:edge", "at-risk")]
    edges = [{"src": n["key"], "dst": "web_server:https:edge", "status": "alerted", "relation": "web_request", "count": 5, "attrs": {}} for n in nodes[:2]]
    r = subprocess.run([NODE, "-e", PLACES, str(UI_DIR / "graph.js")], input=json.dumps({"nodes": nodes, "edges": edges, "attack_paths": []}),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert len(out["lines"]) == 2 and sorted(n[0] for n in out["names"]) == ["203.0.113.1", "203.0.113.5", "https:edge"]
    for name, x, y, anchor, dx, dy in out["names"]:
        w = len(name) * 6.4
        left = x + dx - {"start": 0, "middle": w / 2, "end": w}[anchor]
        for x1, y1, x2, y2 in out["lines"]:
            on_line = [(x1 + (x2 - x1) * i / 500, y1 + (y2 - y1) * i / 500) for i in range(501)]
            assert not any(left < px < left + w and y + dy - 9 < py < y + dy + 1 for px, py in on_line), (name, anchor)
