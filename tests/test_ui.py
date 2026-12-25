"""The web console's files: everything the page needs is served, nothing in them could turn log text into markup, and
the names they use (elements, icons, privileges, API addresses) exist. The behaviour itself is checked in a browser."""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient

from ala.api.app import UI_DIR, create_app
from ala.security.rbac import PRIVILEGES

PAGE = (UI_DIR / "index.html").read_text(encoding="utf-8")
SCRIPTS = {p.name: p.read_text(encoding="utf-8") for p in sorted(UI_DIR.glob("*.js"))}
CSS = (UI_DIR / "styles.css").read_text(encoding="utf-8")
ALL_JS = "\n".join(SCRIPTS.values())
NODE = shutil.which("node")


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.text_in_script, self._script = [], [], False

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._script = tag in ("script", "style")

    def handle_endtag(self, tag):
        self._script = False

    def handle_data(self, data):
        if self._script and data.strip():
            self.text_in_script.append(data)


page = Page()
page.feed(PAGE)
IDS = {a["id"] for _, a in page.tags if a.get("id")}
FILES = sorted({a.get("src") or a.get("href") for t, a in page.tags if t in ("script", "link")})


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    from conftest import build_ctx

    ctx = build_ctx(tmp_path_factory.mktemp("ui"))
    yield create_app(ctx)
    ctx.store.close()


@pytest.fixture(scope="module")
def client(app):
    return TestClient(app)


@pytest.mark.parametrize("path", FILES)
def test_every_file_of_the_page_is_served(client, path):
    r = client.get(path)
    want = {"js": "javascript", "css": "text/css", "svg": "image/svg+xml"}[path.rsplit(".", 1)[1]]
    assert r.status_code == 200 and want in r.headers["content-type"] and len(r.content) > 100
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "script-src 'self'" in r.headers["content-security-policy"]


def test_no_file_is_forgotten():
    on_disk = {f"/ui/{p.name}" for p in UI_DIR.iterdir() if p.is_file()} - {"/ui/index.html"}
    assert on_disk == set(FILES)


def test_the_page_has_no_inline_code():
    assert page.text_in_script == []
    for tag, attrs in page.tags:
        assert not [a for a in attrs if a.startswith("on") or a == "style"], (tag, attrs)
        assert not str(attrs.get("href", "")).lower().startswith(("javascript:", "data:", "http")), (tag, attrs)
        assert not str(attrs.get("src", "")).lower().startswith(("data:", "http")), (tag, attrs)


@pytest.mark.parametrize("word", ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment",
                                  "DOMParser", "eval(", "new Function", "srcdoc", "localStorage.setItem(\"token", "javascript:"])
@pytest.mark.parametrize("name", SCRIPTS)
def test_scripts_never_build_markup_from_text(name, word):
    code = "\n".join(line for line in SCRIPTS[name].splitlines() if not line.lstrip().startswith(("/*", "//", "analyst", "rendered")))
    assert word not in code


@pytest.mark.parametrize("name", SCRIPTS)
def test_scripts_use_the_pages_own_dialogs_and_no_outside_addresses(name):
    assert not re.search(r"(?<![\w.])(?:window\.)?(?:alert|confirm|prompt)\(", SCRIPTS[name])
    assert set(re.findall(r"https?://[^\s\"'`)]+", SCRIPTS[name])) <= {"http://www.w3.org/2000/svg"}


@pytest.mark.skipif(not NODE, reason="node is not installed")
@pytest.mark.parametrize("name", SCRIPTS)
def test_scripts_parse(name):
    r = subprocess.run([NODE, "--check", str(UI_DIR / name)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def test_elements_used_by_the_scripts_exist():
    used = set(re.findall(r"\$\(\"#([\w-]+)", ALL_JS)) | set(re.findall(r"querySelector(?:All)?\(\"#([\w-]+)", ALL_JS))
    assert len(used) > 30 and used <= IDS, used - IDS


def test_icons_exist():
    used = set(re.findall(r"icon\(\"([\w-]+)\"\)", ALL_JS)) | {a["href"][3:] for t, a in page.tags if t == "use"} | {"sun", "moon", "auto"}
    assert len(used) > 20 and {f"i-{x}" for x in used} <= IDS


def views():
    own = re.search(r"const routes = \{(.*?)\};", SCRIPTS["app.js"], re.S).group(1)
    return set(re.findall(r"(\w+): \w+View", own)) | set(re.findall(r"addView\(\"(\w+)\"", ALL_JS))


def test_every_menu_entry_has_a_page_a_title_and_a_real_privilege():
    entries = [a for t, a in page.tags if t == "a" and a.get("data-view")]
    titles = set(re.findall(r"(\w+): \"", re.search(r"const TITLES = \{(.*?)\};", SCRIPTS["app.js"], re.S).group(1)))
    assert len(entries) == 19
    for a in entries:
        assert a["data-view"] in views() and a["data-view"] in titles and a["data-perm"] in PRIVILEGES, a
        assert a["href"] == "#/" + a["data-view"]


def test_privileges_named_in_the_scripts_exist():
    used = set(re.findall(r"\b(?:can|when)\(\"([a-z_]+:[a-z_]+)\"", ALL_JS))
    assert len(used) > 15 and used <= set(PRIVILEGES), used - set(PRIVILEGES)


def calls():
    """(method, address) of the API calls that are written out in the scripts, with X for every inserted value."""
    out = set()
    for m in re.finditer(r"\b(api|post)\(\s*(?:\"(/[^\"]*)\"|`(/[^`]*)`)([^;]{0,60})", ALL_JS):
        path = re.sub(r"\$\{(?:[^{}]|\{[^{}]*\})*\}", "X", m.group(2) or m.group(3)).split("?")[0]
        method = "POST" if m.group(1) == "post" else (re.search(r"^, \{ method: \"(\w+)\"", m.group(4)) or [None, "GET"])[1]
        out.add((method, path))
    for m in re.finditer(r"\b(api|post)\(path\(([^)]*)\)([^;]{0,90})", ALL_JS):
        parts = [p.strip()[1:-1] if p.strip().startswith('"') else "X" for p in m.group(2).split(",")]
        method = (re.search(r"method: \"(\w+)\"", m.group(3)) or re.search(r"\"(PATCH|PUT|DELETE)\"\)", m.group(3)) or [None, "POST"])[1]
        out.add((method, "/" + "/".join(parts)))
    return sorted(out)


def test_api_addresses_in_the_scripts_exist(app):
    def fits(route, call):              # {id} in a route and X in a call each stand for one part of the address
        a, b = route.split("/"), ("/api/v1" + call + ("X" if call.endswith("/") else "")).split("/")
        return len(a) == len(b) and all(x == y or x.startswith("{") or y == "X" for x, y in zip(a, b, strict=True))

    routes = [(r.methods, r.path) for r in app.routes if hasattr(r, "methods")]
    found = calls()
    assert len(found) > 35, found
    assert [c for c in found if not any(c[0] in m and fits(p, c[1]) for m, p in routes)] == []


def test_classes_used_for_the_theme_are_defined():
    for name in ("--bg", "--panel", "--text", "--accent", "--crit", "--series-1", "--series-hot"):
        assert len(re.findall(rf"{name}:", CSS)) >= 3, name       # light, dark by system setting, dark by choice
    assert "prefers-reduced-motion" in CSS and "@import" not in CSS and "url(" not in CSS


GRAPH = """
global.window = {}; require(process.argv[1]); const G = window.ALAGraph, d = JSON.parse(require("fs").readFileSync(0, "utf8"));
const out = {}; for (const level of ["suspicious", "systems", "all"]) { const s = G.pick(d, level);
  out[level] = { nodes: s.nodes.map((n) => n.key), edges: s.edges.map((e) => [e.src, e.dst, e.status, e.all.length]), at: G.layout(s.nodes, s.edges, 1.6) }; }
out.again = G.layout(G.pick(d, "all").nodes, G.pick(d, "all").edges, 1.6); console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_the_graph_opens_on_what_matters_and_spreads_out():
    def node(key, status="baseline"):
        return {"key": key, "type": key.split(":")[0], "value": key.split(":")[1], "status": status, "risk": 0, "attrs": {}}

    nodes = [node("user:eve", "alerted"), node("host:db", "at-risk"), node("host:web"), node("host:quiet"), node("ip:1.2.3.4", "new")]
    nodes += [node(f"process:p{i}") for i in range(30)]
    edges = [{"src": "user:eve", "dst": "host:web", "status": "baseline", "relation": "logon", "count": 3},
             {"src": "host:web", "dst": "user:eve", "status": "alerted", "relation": "attacks", "count": 1},
             {"src": "host:quiet", "dst": "host:db", "status": "baseline", "relation": "connects", "count": 9},
             {"src": "host:web", "dst": "host:gone", "status": "alerted", "relation": "connects", "count": 1},
             *({"src": "host:web", "dst": f"process:p{i}", "status": "baseline", "relation": "runs", "count": 1} for i in range(30))]
    r = subprocess.run([NODE, "-e", GRAPH, str(UI_DIR / "graph.js")], input=json.dumps({"nodes": nodes, "edges": edges}),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert set(out["suspicious"]["nodes"]) == {"user:eve", "host:db", "host:web", "ip:1.2.3.4"}   # web: an alert touches it
    assert out["suspicious"]["edges"] == [["user:eve", "host:web", "alerted", 2]]                 # drawn as the worse of the two
    assert set(out["systems"]["nodes"]) == set(out["suspicious"]["nodes"]) | {"host:quiet"}
    assert len(out["all"]["nodes"]) == 35 and out["all"]["at"] == out["again"]
    for level in ("suspicious", "systems", "all"):
        at = out[level]["at"]
        assert all(isinstance(v, int | float) for p in at for v in p)
        near = min(((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2) ** 0.5 for i, a in enumerate(at) for b in at[i + 1:])
        assert near > 20, (level, near)


def direct_arguments(text, start):
    """The arguments of the call whose opening bracket ends at `start`, split at the commas of that call only."""
    depth, i, begin, quote, out = 1, start, start, None, []
    while depth and i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 1:
            out.append(text[begin:i].strip())
            begin = i + 1
        i += 1
    return [*out, text[begin:i - 1].strip()]


@pytest.mark.parametrize("name", SCRIPTS)
def test_an_absent_part_is_left_out_and_not_written_as_null(name):
    # h() skips null, but the browser's own append and replaceChildren write the word "null" on the page
    text = (UI_DIR / name).read_text(encoding="utf-8")
    for call in re.finditer(r"\.(?:replaceChildren|append|prepend)\(", text):
        for arg in direct_arguments(text, call.end()):
            assert not re.search(r"(?:^|:\s*)null$", arg) and not re.match(r"(?:A\.)?when\(", arg), arg[:120]


BELL = """
const toasts = [], feeds = {}, els = {}, [first, events] = JSON.parse(require("fs").readFileSync(0, "utf8"));
const el = () => { const c = new Set(["hidden"]); return { kids: [], textContent: "", setAttribute() {}, addEventListener() {},
  replaceChildren(...k) { this.kids = k; }, classList: { add: (x) => c.add(x), remove: (x) => c.delete(x),
    contains: (x) => c.has(x), toggle: (x, on) => (on ? c.add(x) : c.delete(x)) } }; };
global.document = { querySelector: (s) => els[s] || (els[s] = el()), addEventListener() {}, body: { classList: { contains: () => true } } };
global.MutationObserver = class { observe() {} };
global.EventSource = class { addEventListener(kind, f) { feeds[kind] = f; } close() {} };
global.window = { EventSource, ALA: { h: (tag, attrs, ...kids) => ({ tag, attrs, kids }), fmt: String, ago: String, can: () => true,
  addView() {}, toast: (m) => toasts.push(m), api: async () => first } };
require(process.argv[1]);
const listed = () => els["#notif-list"].kids.map((a) => (a.attrs || {}).href);
setTimeout(() => { const out = events.map(([kind, d]) => { feeds[kind]({ data: JSON.stringify(d) });
  return [toasts.length, els["#notif-badge"].textContent, listed()]; }); console.log(JSON.stringify(out)); }, 50);
"""


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_the_bell_announces_attacks_and_not_the_paperwork():
    def alert(i, **kw):
        return {"id": f"det-{i}", "title": f"alert {i}", "severity": "high", "incident_id": f"inc-{i}",
                "last_seen": "2026-01-01T00:00:00.000Z", **kw}

    a, b, c = "#/incident/inc-1", "#/incident/inc-2", "#/incident/inc-3"
    events = [["detection", alert(2, news=False)],              # a verdict on an alert the bell already lists
              ["detection", alert(9, news=False)],              # ... and on one too old to be listed
              ["detection", alert(3, news=True)],               # a new attack
              ["detection", alert(3, news=False)],              # ... which somebody then picks up
              ["detection", alert(2, news=True)]]               # the old attack goes on
    r = subprocess.run([NODE, "-e", BELL, str(UI_DIR / "notify.js")], input=json.dumps([[alert(1), alert(2)], events]),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [[0, "0", [a, b]], [0, "0", [a, b]], [1, "1", [c, a, b]], [1, "1", [c, a, b]], [2, "2", [b, c, a]]]


def test_nothing_hidden_can_make_a_page_wider_than_a_phone():
    """Text for screen readers is positioned absolutely. A scrolling box clips it only if the box is positioned too;
    otherwise one wide table stretches the whole page on a phone and moves the dialogs off the screen."""
    assert re.search(r"\.sr \{[^}]*position: absolute", CSS)
    boxes = re.findall(r"(\.(?:scroll|tbl)) \{([^}]*overflow-x: auto[^}]*)\}", CSS)
    assert {b for b, _ in boxes} == {".scroll", ".tbl"} and all("position: relative" in rule for _, rule in boxes)
    assert re.search(r"^input, select, textarea \{[^}]*max-width: 100%", CSS, re.M)
