"""The rules for attacks on any web site or API: what they catch, and what ordinary visitors may do without an alert.

Every test feeds log lines through ALA's own reader, in the formats of nginx, Apache and IIS."""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone

import pytest
from conftest import build_ctx

from ala.detect.sigma.engine import SigmaEngine
from ala.detect.sigma.rule import load_rules
from ala.mitre.attack import default_db
from ala.parsers import Normalizer
from ala.parsers.base import RawRecord
from ala.schema.event import get

RULES, CORRELATIONS, ERRORS = load_rules(["src/ala/rules"], default_db())
START = datetime(2026, 12, 25, 9, 0, tzinfo=timezone.utc)
EVE, ANN = "203.0.113.66", "198.51.100.20"
REFUSED, ACCEPTED = "ala-web-login-refused", "ala-web-login-accepted"
GUESSING, GUESSED = "ala-web-login-guessing", "ala-web-login-guessed"
PROBING, AFTER_REFUSAL = "ala-web-admin-probing", "ala-web-admin-after-refusal"
DISCOVERY, ACCOUNTS = "ala-web-discovery", "ala-web-account-list"


def line(at: float, ip: str, method: str, url: str, status: int) -> str:
    ts = (START + timedelta(seconds=at)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{ts}] "{method} {url} HTTP/1.1" {status} 512 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"'


def event(text: str, source: str = "nginx") -> dict:
    return Normalizer().normalize([RawRecord("t1", "https:web", source, text)]).events[0]


def base(method: str, url: str, status: int) -> set[str]:
    """The web rules that match one request, base rules included."""
    return {h.rule_id for h in ENGINE.evaluate(event(line(0, EVE, method, url, status))) if h.rule_id.startswith("ala-web-")}


def alerts(requests: list[tuple]) -> list[tuple[str, str]]:
    """(rule, address) of every alert that a series of (second, address, method, url, status) raises."""
    engine, out = SigmaEngine(RULES, CORRELATIONS), []
    for r in requests:
        ev = event(line(*r))
        hits = engine.evaluate(ev)
        out += [(h.rule_id, get(ev, "source.ip")) for h in hits if h.generate]
        for h in hits:
            for c, key in engine.correlation.routes(ev, [h.rule_id]):
                found = engine.correlation.feed("t1", c, key, h.rule_id, ev)
                out += [(found.rule_id, found.entity_value)] if found else []
    return out


ENGINE = SigmaEngine(RULES, CORRELATIONS)


def test_the_rules_load():
    assert not ERRORS
    ids = {r.id for r in RULES} | {c.id for c in CORRELATIONS}
    assert {REFUSED, ACCEPTED, GUESSING, GUESSED, PROBING, AFTER_REFUSAL, DISCOVERY, ACCOUNTS} <= ids
    assert not [i for i in ids if "-ott-" in i], "rules for one single site do not belong in the product"


# ------------------------------------------------------------------------------------------ what counts as a sign-in
@pytest.mark.parametrize("url", [
    "/login", "/api/auth/login", "/api/v1/auth/login", "/users/sign_in", "/accounts/login/", "/Account/LogOn", "/signin",
    "/user-login", "/oauth/token", "/realms/x/protocol/openid-connect/token", "/api/authenticate", "/api/auth", "/sessions",
    "/j_security_check", "/login?next=/home", "/wp-login.php", "/admin/login.aspx", "/xmlrpc.php"])
@pytest.mark.parametrize("status", [400, 401, 403, 422, 423, 429])
def test_a_refused_sign_in_is_recognised(url, status):
    assert REFUSED in base("POST", url, status) and ACCEPTED not in base("POST", url, status)


@pytest.mark.parametrize("url, status", [("/login", 200), ("/api/auth/login", 200), ("/users/sign_in", 303), ("/oauth/token", 200),
                                         ("/sessions", 201), ("/wp-login.php", 302), ("/Account/Login.aspx", 302), ("/login", 204)])
def test_an_accepted_sign_in_is_recognised(url, status):
    assert ACCEPTED in base("POST", url, status) and REFUSED not in base("POST", url, status)


@pytest.mark.parametrize("url", ["/wp-login.php", "/login.php", "/Login.aspx", "/signin.jsp", "/login.do", "/shop/customer_login.php"])
def test_a_form_that_is_shown_again_was_a_wrong_password(url):
    assert base("POST", url, 200) == {REFUSED}


@pytest.mark.parametrize("method, url, status", [
    ("GET", "/login", 401), ("GET", "/login", 200), ("POST", "/plugins/upload", 403), ("POST", "/logout", 401), ("POST", "/login", 500),
    ("POST", "/loginhelp/questions", 403), ("POST", "/api/orders", 401), ("POST", "/session/close/7", 403), ("POST", "/blog/logins-explained", 403)])
def test_other_requests_are_no_sign_in(method, url, status):
    assert not base(method, url, status) & {REFUSED, ACCEPTED}


def test_an_iis_log_works_the_same():
    n = Normalizer()
    head = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status"
    row = f"2026-12-25 09:00:00 10.0.0.5 POST /Account/Login.aspx - 443 - {EVE} Mozilla/5.0 200"
    evs = [e for text in (head, row) for e in n.normalize([RawRecord("t1", "iis", "iis", text)]).events]
    assert len(evs) == 1 and REFUSED in {h.rule_id for h in ENGINE.evaluate(evs[0])}


# ------------------------------------------------------------------------------------------------ guessing passwords
def refusals(n: int, step: float = 10, ip: str = EVE, start: float = 0) -> list[tuple]:
    return [(start + i * step, ip, "POST", "/api/auth/login", 401) for i in range(n)]


def test_ten_refusals_in_five_minutes_are_guessing():
    assert alerts(refusals(9)) == []
    assert alerts(refusals(10)) == [(GUESSING, EVE)]
    assert alerts(refusals(40, step=5)) == [(GUESSING, EVE)], "one alert, not one per attempt"
    assert alerts(refusals(10, step=60)) == [], "ten in ten minutes is somebody who cannot find the note"
    assert alerts([r for i in range(30) for r in refusals(3, ip=f"198.51.100.{i}", start=i)]) == [], "every address counts for itself"


def test_a_guess_that_works_is_a_worse_alert():
    ok = (105, EVE, "POST", "/api/auth/login", 200)
    assert alerts([*refusals(10), ok]) == [(GUESSING, EVE), (GUESSED, EVE)]
    assert next(c for c in CORRELATIONS if c.id == GUESSED).level == "high"
    assert alerts([*refusals(9), ok]) == []
    assert alerts([(0, *ok[1:]), *refusals(12, start=5)]) == [(GUESSING, EVE)], "signed in before, not after"
    assert (GUESSED, ANN) not in alerts([*refusals(10), (105, ANN, *ok[2:])]), "somebody else signed in"
    wordpress = [(i * 10, EVE, "POST", "/wp-login.php", 200) for i in range(10)]
    assert alerts([*wordpress, (105, EVE, "POST", "/wp-login.php", 302)]) == [(GUESSING, EVE), (GUESSED, EVE)]


def test_log_lines_that_arrive_late_still_count():
    ok = (105, EVE, "POST", "/api/auth/login", 200)
    late = refusals(10)
    assert (GUESSED, EVE) in alerts([*late[:4], ok, *late[4:]])


def test_a_fast_tool_that_sends_the_same_request_many_times_a_second(tmp_path):
    """Identical log lines of one second are stored once, but the rules count each of them."""
    ctx = run(tmp_path, [(0, EVE, "POST", "/api/auth/login", 401)] * 12 + [(1, EVE, "POST", "/api/auth/login", 200)])
    assert {r for d in ctx.store.list_detections("default", limit=10) for r in d.rule_ids} == {GUESSING, GUESSED}
    ctx.store.close()


# --------------------------------------------------------------------------------------------------- administration
def test_an_administration_page_that_opens_after_a_refusal():
    page = "/api/auth/admin/accounts"
    no, yes = (0, EVE, "GET", page, 403), (600, EVE, "GET", page, 200)
    got = alerts([no, yes])
    assert (AFTER_REFUSAL, EVE) in got and (ACCOUNTS, EVE) in got
    assert AFTER_REFUSAL not in dict(alerts([yes])), "an administrator at work"
    assert AFTER_REFUSAL not in dict(alerts([(0, EVE, "GET", page, 401), yes])), "the session had ended"
    assert AFTER_REFUSAL not in dict(alerts([no, (3 * 3600, *yes[1:])])), "hours later"
    assert AFTER_REFUSAL not in dict(alerts([no, (600, ANN, *yes[2:])])), "another address"


def test_a_page_that_everybody_may_load_is_no_break_in():
    """Many sites deliver the same empty page to everybody under /admin and refuse only the data."""
    data = [(i, ANN, "GET", "/api/admin/stats", 403) for i in range(1, 60, 5)]
    assert alerts([(0, ANN, "GET", "/admin", 200), *data, (70, ANN, "GET", "/admin", 200)]) == []


def test_wordpress_visitors_use_an_address_below_wp_admin():
    ajax = "/wp-admin/admin-ajax.php"
    assert alerts([(i, ANN, "POST", ajax, 403) for i in range(8)] + [(9, ANN, "POST", ajax, 200)]) == []
    assert "ala-web-admin-refused" in base("GET", "/wp-admin/users.php", 403)


def test_trying_administration_pages_is_probing():
    pages = ["/admin", "/admin/users", "/api/admin/settings", "/phpmyadmin/", "/manager/html", "/internal/health"]
    assert alerts([(i * 20, EVE, "GET", p, 403) for i, p in enumerate(pages[:4])]) == []
    assert alerts([(i * 20, EVE, "GET", p, 403) for i, p in enumerate(pages)]) == [(PROBING, EVE)]
    assert alerts([(i * 5, ANN, "GET", "/api/admin/stats", 403) for i in range(100)]) == [], "one page that asks again and again"


@pytest.mark.parametrize("url", ["/administrative-law/", "/management-team", "/internals", "/badminton", "/products/console-table", "/privately"])
def test_ordinary_pages_with_similar_names(url):
    assert not base("GET", url, 403) and not base("GET", url, 200)


def test_reading_the_user_list_is_context_not_an_alert(tmp_path):
    assert ACCOUNTS in base("GET", "/api/admin/users", 200) and ACCOUNTS in base("GET", "/wp-admin/users.php", 200)
    assert not base("GET", "/api/users", 200) and ACCOUNTS not in base("GET", "/admin/reports", 200)
    ctx = run(tmp_path, [(i * 60, ANN, "GET", "/api/admin/users", 200) for i in range(20)])
    assert not ctx.store.list_incidents("default", limit=10)


# --------------------------------------------------------------------------------------------- searching for pages
def test_many_missing_pages_are_a_search():
    assert alerts([(i, EVE, "GET", f"/{w}", 404) for i, w in enumerate(map(str, range(19)))]) == []
    assert alerts([(i, EVE, "GET", f"/files/{i}", 404) for i in range(60)]) == [(DISCOVERY, EVE)]
    assert alerts([(i, ANN, "GET", "/favicon.ico", 404) for i in range(300)]) == [], "one missing picture"


def test_own_people_on_the_internet_are_not_searching():
    """A network sensor records what the staff ask of other people's servers."""
    ev = event(line(0, "10.0.0.8", "GET", "/old", 404))
    assert "ala-web-not-found" in {h.rule_id for h in ENGINE.evaluate(ev)}, "a colleague who searches an own server counts"
    ev["destination"] = {"ip": "198.51.100.77"}
    assert "ala-web-not-found" not in {h.rule_id for h in ENGINE.evaluate(ev)}
    ev["destination"] = {"ip": "10.0.0.5"}
    assert "ala-web-not-found" in {h.rule_id for h in ENGINE.evaluate(ev)}


# ------------------------------------------------------------------------------------------------- the whole system
def run(folder, requests: list[tuple]):
    ctx = build_ctx(folder)
    rows = [RawRecord(tenant="default", source_id="https:web", source_type="nginx", payload=line(*r)) for r in requests]
    for i in range(0, len(rows), 200):
        ctx.engine.process(rows[i:i + 200])
    ctx.engine.flush()
    return ctx


def visitors(n: int = 60, seed: int = 5) -> list[tuple]:
    """An ordinary morning: people read, mistype a password now and then, and meet a few broken links."""
    rng, out = random.Random(seed), []
    for v in range(n):
        ip, t = f"198.51.100.{v + 1}", rng.uniform(0, 3000)
        wrong = rng.choice([0, 0, 0, 0, 1, 1, 2, 4])
        for s in [401] * wrong + [200]:
            out.append((t, ip, "POST", "/api/auth/login", s))
            t += rng.uniform(5, 40)
        for _ in range(rng.randint(10, 60)):
            out.append((t, ip, "GET", rng.choice(["/", "/catalog", "/search?q=tea", "/img/a.png", "/account", "/old/link", "/app.js"]),
                        rng.choices([200, 304, 404, 401, 500], [80, 14, 4, 1, 1])[0]))
            t += rng.uniform(1, 30)
    boss = "198.51.100.200"                             # an administrator who signs in and does the daily work
    out += [(100, boss, "GET", "/admin/users", 401), (110, boss, "POST", "/api/auth/login", 200)]
    out += [(120 + i * 30, boss, "GET", p, 200) for i, p in enumerate(["/admin", "/admin/users", "/admin/orders", "/admin/users"] * 5)]
    return sorted(out)


def test_an_attack_among_ordinary_visitors(tmp_path):
    attack = [(600 + i * 2, EVE, "GET", f"/{w}", 404) for i, w in enumerate(
        ["backup.zip", "old", "test", "dev", "staging", "db", "private-files", "tmp", "logs", "beta", "api/v0", "api/v3", "api/debug",
         "docs-old", "status2", "metrics2", "export", "dump", "files1", "files2", "files3", "files4"])]
    attack += refusals(14, step=4, start=700) + [(760, EVE, "POST", "/api/auth/login", 200)]
    attack += [(800, EVE, "GET", "/api/admin/users", 403), (1200, EVE, "GET", "/api/admin/users", 200)]
    ctx = run(tmp_path, sorted(visitors() + attack))
    incidents = ctx.store.list_incidents("default", limit=50)
    assert len(incidents) == 1, [i.title for i in incidents]
    inc = incidents[0]
    dets = ctx.store.get_detections("default", inc.detection_ids)
    assert {d.entity_value for d in dets} == {EVE}, "ordinary visitors stay out of it"
    assert {DISCOVERY, GUESSING, GUESSED, AFTER_REFUSAL, ACCOUNTS} <= {r for d in dets for r in d.rule_ids}
    assert inc.score >= 70 and EVE in json.dumps(inc.entities)
    ctx.store.close()


def test_ordinary_visitors_alone_raise_nothing(tmp_path):
    ctx = run(tmp_path, visitors(150, seed=9))
    assert not ctx.store.list_incidents("default", limit=10)
    assert not [d.title for d in ctx.store.list_detections("default", limit=50) if d.score >= 40]
    ctx.store.close()
