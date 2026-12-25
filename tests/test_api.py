"""REST API: authentication, MFA, CSRF, lockout, RBAC, masking, tenant isolation, ingest limits, headers."""
from __future__ import annotations

import gzip
import json

import pytest
from fastapi.testclient import TestClient
from test_security import scan

from ala.api.app import create_app
from ala.security import totp
from ala.security.passwords import hash_password

PW = "Correct-Horse-Battery-9"


def _user(ctx, username, roles, tenant="default", password=PW):
    return ctx.store.create_user(tenant_id=tenant, username=username, password_hash=hash_password(password),
                                 roles=roles)


def _login(client, username, password=PW, tenant=None, code=None):
    body = {"username": username, "password": password}
    if tenant:
        body["tenant"] = tenant
    if code:
        body["totp"] = code
    return client.post("/api/v1/auth/login", json=body)


def _session(app, username, tenant=None):
    c = TestClient(app)
    r = _login(c, username, tenant=tenant)
    assert r.status_code == 200, r.text
    c.headers["x-ala-csrf"] = r.json()["csrf"]
    return c


@pytest.fixture(scope="module")
def api(sim_ctx):
    ctx = sim_ctx
    if ctx.store.get_tenant("acme") is None:
        ctx.store.create_tenant("acme", "Acme Ltd")
    for name, roles, tenant in [("ana", ["analyst"], "default"), ("ro", ["read_only"], "default"),
                                ("aud", ["auditor"], "default"), ("acme-ana", ["analyst"], "acme"),
                                ("ingestor", ["ingest"], "default")]:
        if ctx.store.find_user(tenant, name) is None:
            _user(ctx, name, roles, tenant)
    ctx.settings.security.login_rate_per_minute = 10_000  # many logins from one test client IP
    return create_app(ctx)


# ------------------------------------------------------------------ basics
def test_security_headers_and_ui(api):
    c = TestClient(api)
    for path in ("/", "/api/v1/health"):
        r = c.get(path)
        assert r.status_code == 200
        csp = r.headers["content-security-policy"]
        assert "default-src 'self'" in csp and "script-src 'self'" in csp and "unsafe-inline" not in csp.split(
            "script-src")[1].split(";")[0]
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["referrer-policy"] == "no-referrer"
    assert c.get("/api/v1/health").headers["cache-control"] == "no-store"
    assert c.get("/ui/app.js").status_code == 200
    for bad in ("/ui/../config.py", "/ui/%2e%2e%2fconfig.py", "/ui/secret.txt", "/ui/..%5Capp.py"):
        assert c.get(bad).status_code == 404, bad


def test_compliance_report_html_renders_with_scoped_csp(api):
    """The self-contained HTML report styles itself inline, so its response carries a
    scoped CSP that allows inline styles while still denying scripts and external loads.
    Without this the global `style-src 'self'` makes the browser drop every style."""
    c = _session(api, "aud")
    r = c.post("/api/v1/compliance/reports",
               json={"framework": "cert_in_2022", "start": "2026-01-01", "end": "2026-12-31"})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    h = c.get(f"/api/v1/compliance/reports/{rid}?format=html")
    assert h.status_code == 200
    csp = h.headers["content-security-policy"]
    assert "style-src 'unsafe-inline'" in csp          # inline styles may apply (report renders)
    assert "default-src 'none'" in csp and "script-src" not in csp  # scripts stay denied
    assert h.headers["x-frame-options"] == "DENY"
    body = h.text
    assert "<style>" in body and "Document control" in body and "Using this report in GRC" in body


def test_unauthenticated_is_rejected(api):
    c = TestClient(api)
    for path in ("/api/v1/incidents", "/api/v1/detections", "/api/v1/graph", "/api/v1/compliance/reports",
                 "/api/v1/users", "/api/v1/metrics", "/api/v1/events/evt-x"):
        assert c.get(path).status_code == 401, path
    assert c.post("/api/v1/ingest/linux", content=b"x").status_code == 401


# ----------------------------------------------------------------- login
def test_login_generic_errors_and_lockout(sim_ctx, api):
    _user(sim_ctx, "locky", ["analyst"])
    c = TestClient(api)
    unknown = _login(c, "nobody-here", "whatever-password")
    wrong = _login(c, "locky", "wrong-password-1")
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()  # no user enumeration
    for _ in range(sim_ctx.settings.security.login_max_attempts - 1):
        _login(c, "locky", "wrong-password-1")
    r = _login(c, "locky")  # correct password, but locked now: same answer, or it would confirm the name exists
    assert r.status_code == 401 and r.json() == unknown.json() and not r.cookies
    actions = [row["action"] for row in sim_ctx.store.audit_rows("default")]
    assert "auth.locked" in actions and "auth.login_failed" in actions


def test_session_cookie_flags(tmp_path):
    from conftest import build_ctx
    ctx = build_ctx(tmp_path, security={"cookie_secure": True})
    _user(ctx, "ana", ["analyst"])
    c = TestClient(create_app(ctx), base_url="https://testserver")
    r = _login(c, "ana")
    cookies = r.headers.get_list("set-cookie")
    sess = next(h for h in cookies if h.startswith("ala_session="))
    csrf = next(h for h in cookies if h.startswith("ala_csrf="))
    assert "HttpOnly" in sess and "Secure" in sess and "SameSite=strict" in sess
    assert "HttpOnly" not in csrf and "Secure" in csrf
    assert "Strict-Transport-Security" in r.headers or "strict-transport-security" in r.headers
    ctx.store.close()


def test_login_rate_limit(tmp_path):
    from conftest import build_ctx
    ctx = build_ctx(tmp_path, security={"login_rate_per_minute": 3})
    c = TestClient(create_app(ctx))
    codes = [_login(c, "someone", "bad-password-x").status_code for _ in range(5)]
    assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]
    ctx.store.close()


def test_mfa_enrolment_and_replay_protection(sim_ctx, api):
    _user(sim_ctx, "boss", ["admin"])
    c = TestClient(api)
    r = _login(c, "boss")
    assert r.status_code == 200 and r.json()["mfa_enrollment_required"] is True
    c.headers["x-ala-csrf"] = r.json()["csrf"]
    assert c.get("/api/v1/incidents").status_code == 403  # nothing until MFA is set up
    assert c.get("/api/v1/auth/me").json()["mfa_pending"] is True
    r = c.post("/api/v1/auth/mfa/setup")
    secret, scanned = r.json()["secret"], scan(r.json()["qr"])
    assert scanned == r.json()["otpauth_uri"] and f"secret={secret}&" in scanned and "boss%40default" in scanned
    assert r.headers["cache-control"] == "no-store" and "img-src 'self' data:" in r.headers["content-security-policy"]
    assert c.post("/api/v1/auth/mfa/verify", json={"code": "000000"}).status_code == 400
    code = totp.code_at(secret, totp.now_step())
    code = f"{code[:3]} {code[3:]}"                       # as Google Authenticator shows it
    r = c.post("/api/v1/auth/mfa/verify", json={"code": code})
    assert r.status_code == 200
    c.headers["x-ala-csrf"] = r.json()["csrf"]
    assert c.get("/api/v1/incidents").status_code == 200
    # a fresh login now needs the code, and the same code cannot be replayed
    c2 = TestClient(api)
    assert _login(c2, "boss").status_code == 401
    nxt = totp.code_at(secret, totp.now_step() + 1)
    assert _login(c2, "boss", code=nxt).status_code == 200
    assert _login(TestClient(api), "boss", code=nxt).status_code == 401


def test_csrf_required_for_cookie_sessions(api):
    c = TestClient(api)
    r = _login(c, "ana")
    inc = c.get("/api/v1/incidents").json()[0]
    url = f"/api/v1/incidents/{inc['id']}/verdict"
    body = {"label": "true_positive", "comment": "confirmed"}
    assert c.post(url, json=body).status_code == 403
    assert c.post(url, json=body, headers={"x-ala-csrf": "forged"}).status_code == 403
    assert c.post(url, json=body, headers={"x-ala-csrf": r.json()["csrf"]}).status_code == 200


def test_logout_revokes_session(api):
    c = _session(api, "ana")
    assert c.get("/api/v1/auth/me").status_code == 200
    assert c.post("/api/v1/auth/logout").status_code == 200
    cookie = c.cookies.get("ala_session")
    c2 = TestClient(api)
    if cookie:
        c2.cookies.set("ala_session", cookie)
    assert c2.get("/api/v1/auth/me").status_code == 401


# ------------------------------------------------------------ analyst flow
def test_analyst_triage_flow(api):
    c = _session(api, "ana")
    incs = c.get("/api/v1/incidents").json()
    assert len(incs) >= 10
    top = incs[0]
    detail = c.get(f"/api/v1/incidents/{top['id']}").json()
    assert detail["detections"] and detail["stage_order"]
    assert all(x["pivots"]["siem"]["splunk"].startswith("index=* (") for x in [detail, *detail["detections"]]), "ready-made searches"
    det = detail["detections"][0]
    assert det["explanation"]["rule_reasons"] or det["explanation"].get("shap")
    ev_id = det["event_ids"][0]
    ev = c.get(f"/api/v1/events/{ev_id}").json()
    assert ev["event"]["id"] == ev_id
    assert c.get(f"/api/v1/incidents/{top['id']}/graph").status_code == 200
    ws = c.get(f"/api/v1/incidents/{top['id']}/wireshark").json()
    assert "display_filter" in ws
    alert = c.get(f"/api/v1/incidents/{top['id']}/alert").json()
    assert alert["ala"]["signature"].startswith("ed25519:")
    from ala.output.alerts import verify_alert
    assert verify_alert(alert, api.state.ctx.keys)
    alert["ala"]["score"] = 1
    assert not verify_alert(alert, api.state.ctx.keys)
    r = c.post(f"/api/v1/incidents/{top['id']}/status", json={"status": "closed", "verdict": "true_positive"})
    assert r.status_code == 200
    assert c.get(f"/api/v1/incidents/{top['id']}").json()["status"] == "closed"
    c.post(f"/api/v1/incidents/{top['id']}/status", json={"status": "open"})
    cov = c.get("/api/v1/attack/coverage").json()
    assert cov["release"] == "20.1"
    nav = c.get("/api/v1/attack/navigator").json()
    assert nav["domain"] == "enterprise-attack"


def test_analyst_cannot_administer(api):
    c = _session(api, "ana")
    assert c.get("/api/v1/users").status_code == 403
    assert c.post("/api/v1/users", json={"username": "x1", "password": PW, "roles": ["admin"]}).status_code == 403
    assert c.get("/api/v1/tenants").status_code == 403
    assert c.get("/api/v1/compliance/reports").status_code == 403
    assert c.patch("/api/v1/settings", json={"retention_days": 1}).status_code == 403


def test_ingest_token_scope(sim_ctx, api):
    from ala.api.auth import new_token, token_hash
    tok = new_token()
    sim_ctx.store.create_token(tenant_id="default", name="collector", token_hash=token_hash(sim_ctx, tok),
                               roles=["ingest"], created_by="test", expires_at="2099-01-01T00:00:00Z")
    c = TestClient(api)
    h = {"authorization": f"Bearer {tok}"}
    line = "Nov 26 10:00:00 web-01 sshd[1]: Failed password for root from 203.0.113.77 port 1 ssh2"
    r = c.post("/api/v1/ingest/linux", content=line.encode(), headers=h)
    assert r.status_code == 202 and r.json()["events"] == 1
    assert c.get("/api/v1/incidents", headers=h).status_code == 403  # write-only credential
    assert c.post("/api/v1/ingest/not-a-source", content=b"x", headers=h).status_code == 400
    bomb = gzip.compress(b"A" * (sim_ctx.settings.security.max_decompressed_bytes + 10))
    r = c.post("/api/v1/ingest/linux", content=bomb, headers={**h, "content-encoding": "gzip"})
    assert r.status_code == 413
    big = b"x" * (sim_ctx.settings.security.max_request_bytes + 1)
    assert c.post("/api/v1/ingest/linux", content=big, headers=h).status_code == 413
    assert c.post("/api/v1/ingest/linux", content=b"[1, 2", headers=h).status_code == 400
    bad = {"authorization": "Bearer ala_not-a-real-token"}
    assert c.post("/api/v1/ingest/linux", content=b"x", headers=bad).status_code == 401
    # tokens never authenticate as another tenant
    assert c.get("/api/v1/auth/me", headers={**h, "x-ala-tenant": "acme"}).status_code == 403


# ------------------------------------------------------- masking & isolation
def test_read_only_and_auditor_see_pseudonyms(sim_ctx, api):
    ana = _session(api, "ana")
    inc = next(i for i in ana.get("/api/v1/incidents").json() if (i.get("entities") or {}).get("user"))
    real_users = set(inc["entities"]["user"])
    for who in ("ro", "aud"):
        c = _session(api, who)
        masked = c.get(f"/api/v1/incidents/{inc['id']}").json()
        shown = set((masked.get("entities") or {}).get("user", []))
        assert shown and not (shown & real_users), who
        assert not any("pivots" in x for x in [masked, *masked["detections"]]), "the searches hold the real names"
        det = masked["detections"][0]
        ev = c.get(f"/api/v1/events/{det['event_ids'][0]}").json()
        assert "original" not in ev.get("event", {})  # raw log never shown to masked roles
        assert c.get("/api/v1/events").status_code == 403
        assert c.post(f"/api/v1/incidents/{inc['id']}/verdict", json={"label": "false_positive"}).status_code == 403


def test_auditor_reads_compliance_but_not_triage(api):
    c = _session(api, "aud")
    assert c.get("/api/v1/compliance/frameworks").status_code == 200
    r = c.post("/api/v1/compliance/reports", json={"framework": "iso27001_2022", "start": "2026-11-01T00:00:00Z",
                                                    "end": "2026-12-01T00:00:00Z"})
    assert r.status_code in (201, 403)
    assert c.get("/api/v1/compliance/audit/verify").json()["valid"] is True
    assert c.get("/api/v1/graph").status_code == 403


def test_tenant_isolation(sim_ctx, api):
    ana = _session(api, "ana")
    inc = ana.get("/api/v1/incidents").json()[0]
    det = ana.get(f"/api/v1/incidents/{inc['id']}").json()["detections"][0]
    other = _session(api, "acme-ana", tenant="acme")
    assert other.get("/api/v1/incidents").json() == []
    assert other.get(f"/api/v1/incidents/{inc['id']}").status_code == 404
    assert other.get(f"/api/v1/detections/{det['id']}").status_code == 404
    assert other.get(f"/api/v1/events/{det['event_ids'][0]}").status_code == 404
    assert other.post(f"/api/v1/incidents/{inc['id']}/verdict", json={"label": "false_positive"}).status_code == 404
    assert other.get("/api/v1/incidents", headers={"x-ala-tenant": "default"}).status_code == 403
    g = other.get("/api/v1/graph").json()
    assert g.get("nodes", []) == []


def test_platform_admin_acts_on_tenant_with_audit(sim_ctx, api):
    _user(sim_ctx, "ops", ["platform_admin"])
    sim_ctx.store.update_user(sim_ctx.store.find_user("default", "ops")["id"], mfa_enabled=False)
    before_mfa = sim_ctx.settings.security.require_mfa_roles
    sim_ctx.settings.security.require_mfa_roles = ["admin"]  # keep this test about tenancy, not MFA
    try:
        c = _session(api, "ops")
        assert c.get("/api/v1/tenants").status_code == 200
        before = len(sim_ctx.store.audit_rows("acme"))
        assert c.get("/api/v1/incidents", headers={"x-ala-tenant": "acme"}).status_code == 200
        rows = sim_ctx.store.audit_rows("acme")
        assert len(rows) == before + 1 and rows[-1]["action"] == "platform.act_as_tenant"
        assert c.get("/api/v1/incidents", headers={"x-ala-tenant": "no-such"}).status_code == 404
    finally:
        sim_ctx.settings.security.require_mfa_roles = before_mfa


# --------------------------------------------------------------- compliance
def test_compliance_report_lifecycle(sim_ctx, api):
    _user(sim_ctx, "grc", ["auditor"])
    adm = TestClient(api)
    # this role needs two-factor sign-in, so set that up in the store directly
    _user(sim_ctx, "manager", ["soc_manager"])
    secret = totp.new_secret()
    u = sim_ctx.store.find_user("default", "manager")
    sim_ctx.store.update_user(u["id"], mfa_enabled=True, mfa_secret=sim_ctx.keys.encrypt("default", secret))
    r = _login(adm, "manager", code=totp.code_at(secret, totp.now_step()))
    assert r.status_code == 200
    adm.headers["x-ala-csrf"] = r.json()["csrf"]
    body = {"framework": "pci_dss_4_0_1", "start": "2026-11-01T00:00:00Z", "end": "2026-12-01T00:00:00Z"}
    rep = adm.post("/api/v1/compliance/reports", json=body)
    assert rep.status_code == 201, rep.text
    rid = rep.json()["id"]
    html = adm.get(f"/api/v1/compliance/reports/{rid}?format=html")
    assert html.status_code == 200 and "<script" not in html.text.lower()
    csv_text = adm.get(f"/api/v1/compliance/reports/{rid}?format=csv").text
    assert csv_text.splitlines()[0].startswith("framework,control")
    assert not any(line.split(",")[1].startswith(("=", "+", "@")) for line in csv_text.splitlines()[1:] if "," in line)
    grc = _session(api, "grc")
    got = grc.get(f"/api/v1/compliance/reports/{rid}").json()
    assert got["signature_valid"] is True
    att = grc.post(f"/api/v1/compliance/reports/{rid}/attest", json={"statement": "Reviewed and accepted."})
    assert att.status_code == 200
    assert adm.get("/api/v1/compliance/audit/verify").json()["valid"] is True


def test_breach_declaration_starts_clocks(sim_ctx, api):
    secret = totp.new_secret()
    _user(sim_ctx, "responder", ["incident_responder"])
    u = sim_ctx.store.find_user("default", "responder")
    sim_ctx.store.update_user(u["id"], mfa_enabled=True, mfa_secret=sim_ctx.keys.encrypt("default", secret))
    c = TestClient(api)
    r = _login(c, "responder", code=totp.code_at(secret, totp.now_step()))
    c.headers["x-ala-csrf"] = r.json()["csrf"]
    inc = c.get("/api/v1/incidents").json()[0]
    r = c.post(f"/api/v1/incidents/{inc['id']}/breach",
               json={"frameworks": ["cert_in_2022", "dpdp_2023"], "notes": "<b>pii</b> exposed"})
    assert r.status_code == 201, r.text
    b = r.json()
    from ala.util.timeutil import parse_time
    aware = parse_time(b["doc"]["aware_at"])
    hours = {}
    for t in b["doc"]["tasks"]:
        hours.setdefault(t["framework"], []).append(round((parse_time(t["due_at"]) - aware).total_seconds() / 3600))
    assert 6 in hours["cert_in_2022"] and 72 in hours["dpdp_2023"]
    assert b["doc"]["notes"] == "<b>pii</b> exposed"  # stored verbatim; escaped only when rendered
    breaches = c.get("/api/v1/compliance/breaches").json()
    assert any(x["id"] == b["id"] for x in breaches)


def test_metrics_and_health(api):
    c = TestClient(api)
    assert c.get("/api/v1/health").json() == {"status": "ok"}   # no version disclosure
    ana = _session(api, "ana")
    h = ana.get("/api/v1/health/sources").json()
    assert h["attack_release"] == "20.1" and h["rules_loaded"] > 50 and h["rule_errors"] == []
    assert ana.get("/api/v1/metrics").status_code == 403


def test_request_size_limit(api, sim_ctx):
    c = _session(api, "ana")
    big = "x" * (sim_ctx.settings.security.max_request_bytes + 1)
    r = c.post("/api/v1/auth/login", content=json.dumps({"username": big, "password": "x"}),
               headers={"content-type": "application/json"})
    assert r.status_code == 413
