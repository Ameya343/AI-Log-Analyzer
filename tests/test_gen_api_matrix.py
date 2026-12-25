"""Generated access-control matrix: every protected API route x every principal.

The expected outcome comes from the RBAC table (``ala.security.rbac.PERMISSIONS``), not from the code under
test: a principal without the route's permission gets 403; a principal with it never gets 403 or a 5xx (bad
input and unknown IDs give 4xx). Also generated per route: no credentials -> 401, a session without the CSRF
header -> 403 on every state-changing route, and an API token is limited to its own roles. A final check
fails when someone adds a route without a permission dependency.
"""
from __future__ import annotations

import atexit
from functools import lru_cache

import httpx
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from ala.api import console
from ala.api.app import create_app
from ala.security.passwords import hash_password
from ala.security.rbac import PERMISSIONS

PW = "Matrix-Tests-Password-42"
ROLES = ["platform_admin", "admin", "incident_responder", "soc_l1", "soc_l2", "soc_l3", "threat_hunter",
         "detection_engineer", "soc_manager", "analyst", "read_only", "auditor", "ingest", "monitoring"]
PUBLIC = {("GET", "/api/v1/auth/options"), ("POST", "/api/v1/auth/signup"), ("POST", "/api/v1/auth/login"), ("POST", "/api/v1/auth/logout"), ("GET", "/api/v1/auth/me"),
          ("POST", "/api/v1/auth/mfa/setup"), ("POST", "/api/v1/auth/mfa/verify"), ("POST", "/api/v1/auth/password"),
          ("GET", "/api/v1/health"), ("GET", "/api/v1/keys/public"), ("GET", "/"), ("GET", "/ui/{name}")}
DUMMY = {"inc_id": "inc-0000000000", "det_id": "det-0000000000", "event_id": "evt-0000000000",
         "user_id": "usr-0000000000", "token_id": "tok-0000000000", "sup_id": "sup-0000000000",
         "rule_id": "no-such-rule", "technique_id": "T0000", "model_id": "mdl-0000000000", "report_id": "rep-0000000000",
         "breach_id": "brc-0000000000", "task_id": "task-0", "source_type": "linux", "sid": "sug-0000000000",
         "thread_id": "thr-000000000000000000000000", "change_id": "chg-0000000000", "row_id": "row-0000000000",
         "name": "custom_no_such_role"}


def _permissions(dependant) -> list[str]:
    out = []
    for sub in dependant.dependencies:
        p = getattr(sub.call, "permission", None)
        if p:
            out.append(p)
        out += _permissions(sub)
    return out


@lru_cache(maxsize=1)
def world():
    """One app with a user per role (MFA enforcement off so every role can log in non-interactively)."""
    from conftest import build_ctx, throwaway_dir
    d = throwaway_dir("ala-matrix-")
    ctx = build_ctx(d, security={"require_mfa_roles": [], "login_rate_per_minute": 100000,
                                 "api_rate_per_minute": 100000})
    atexit.register(ctx.close)                                              # before its folder is removed
    ctx.transport = httpx.MockTransport(lambda req: httpx.Response(200, content=b"{}"))  # never the real MITRE
    console.STREAM_SECONDS = 0.0                                            # the live stream ends at once
    ctx.store.create_tenant("acme", "Acme Ltd")
    for role in ROLES:
        ctx.store.create_user(tenant_id="default", username=f"u-{role}", password_hash=hash_password(PW), roles=[role])
    app = create_app(ctx)
    routes = []
    for r in app.routes:
        if isinstance(r, APIRoute):
            for m in sorted(r.methods):
                routes.append((m, r.path, _permissions(r.dependant)))
    return ctx, app, routes


def _routes():
    return [(m, p, perms) for m, p, perms in world()[2] if (m, p) not in PUBLIC]


ROUTES = _routes()
PRINCIPALS = ROLES + ["platform_admin@acme", "token:ingest", "token:monitoring", "token:analyst"]


@lru_cache(maxsize=None)
def client(principal: str) -> TestClient:
    ctx, app, _ = world()
    c = TestClient(app)
    if principal.startswith("token:"):
        admin = client("admin")
        r = admin.post("/api/v1/tokens", json={"name": principal, "roles": [principal.split(":")[1]], "days": 1})
        assert r.status_code == 201, r.text
        c.headers["authorization"] = f"Bearer {r.json()['token']}"
        return c
    role = principal.split("@")[0]
    r = c.post("/api/v1/auth/login", json={"username": f"u-{role}", "password": PW})
    assert r.status_code == 200, r.text
    c.headers["x-ala-csrf"] = r.json()["csrf"]
    if "@" in principal:
        c.headers["x-ala-tenant"] = principal.split("@")[1]
    return c


def _roles_of(principal: str) -> list[str]:
    if principal.startswith("token:"):
        return [principal.split(":")[1]]
    role = principal.split("@")[0]
    return [role, "admin"] if "@" in principal and role == "platform_admin" else [role]


def _call(c: TestClient, method: str, path: str, **kw):
    url = path.replace(":path}", "}").format(**DUMMY)
    if method in ("POST", "PATCH", "PUT"):
        if "/ingest" in path:
            headers = {"content-type": "application/octet-stream", **kw.pop("headers", {})}
            return c.request(method, url, content=b"", headers=headers, **kw)
        return c.request(method, url, json={}, **kw)
    return c.request(method, url, **kw)


@pytest.mark.parametrize("principal", PRINCIPALS)
@pytest.mark.parametrize("method,path,perms", ROUTES, ids=[f"{m} {p}" for m, p, _ in ROUTES])
def test_route_access_follows_the_rbac_table(method, path, perms, principal):
    assert len(perms) == 1, f"{method} {path} must declare exactly one permission"
    allowed = any(r in PERMISSIONS[perms[0]] for r in _roles_of(principal))
    r = _call(client(principal), method, path)
    if allowed:
        assert r.status_code != 403 and r.status_code < 500, (principal, r.status_code, r.text[:300])
    else:
        assert r.status_code == 403, (principal, r.status_code, r.text[:300])
        assert "permission" in r.json()["detail"]


@pytest.mark.parametrize("method,path,perms", ROUTES, ids=[f"{m} {p}" for m, p, _ in ROUTES])
def test_route_requires_authentication(method, path, perms):
    r = _call(TestClient(world()[1]), method, path)
    assert r.status_code == 401, r.status_code
    r = _call(TestClient(world()[1]), method, path, headers={"authorization": "Bearer ala_forged-token"})
    assert r.status_code == 401
    r = _call(TestClient(world()[1]), method, path, cookies={"ala_session": "forged"})
    assert r.status_code == 401


MUTATING = [(m, p, perms) for m, p, perms in ROUTES if m in ("POST", "PATCH", "PUT", "DELETE")]


@pytest.mark.parametrize("method,path,perms", MUTATING, ids=[f"{m} {p}" for m, p, _ in MUTATING])
def test_state_changing_routes_require_the_csrf_header(method, path, perms):
    role = "platform_admin" if perms[0].startswith("tenants:") else "admin"
    if role not in PERMISSIONS[perms[0]]:
        role = next(r for r in ROLES if r in PERMISSIONS[perms[0]])
    c = client(role)
    for bad in (None, "", "forged-csrf-value"):
        headers = {k: v for k, v in c.headers.items() if k.lower() != "x-ala-csrf"}
        if bad is not None:
            headers["x-ala-csrf"] = bad
        url = path.replace(":path}", "}").format(**DUMMY)
        r = TestClient(world()[1], cookies=c.cookies).request(method, url, headers=headers, json={})
        assert r.status_code == 403 and "CSRF" in r.json()["detail"], (bad, r.status_code, r.text[:200])


@pytest.mark.parametrize("method,path,perms", ROUTES, ids=[f"{m} {p}" for m, p, _ in ROUTES])
def test_tenant_users_cannot_act_as_another_tenant(method, path, perms):
    r = _call(client("admin"), method, path, headers={"x-ala-tenant": "acme"})
    assert r.status_code == 403 and "cross-tenant" in r.json()["detail"]


def test_every_api_route_is_either_public_or_permission_checked():
    unprotected = [(m, p) for m, p, perms in world()[2] if not perms and (m, p) not in PUBLIC]
    assert not unprotected, f"routes without a permission dependency: {unprotected}"
    assert all(perms[0] in PERMISSIONS for _, _, perms in ROUTES), "route uses a permission missing from RBAC"


# The access policy, pinned. Changing a route's permission (or adding a route) must be a deliberate edit here.
POLICY = {
    "GET /api/v1/signups": "users:read", "POST /api/v1/signups/{user_id}/approve": "users:write",
    "DELETE /api/v1/signups/{user_id}": "users:write",
    "GET /api/v1/users": "users:read", "POST /api/v1/users": "users:write",
    "POST /api/v1/users/{user_id}/reset": "users:write", "GET /api/v1/assignees": "incidents:triage",
    "GET /api/v1/roles": "users:read", "POST /api/v1/roles": "roles:write", "PUT /api/v1/roles/{name}": "roles:write",
    "DELETE /api/v1/roles/{name}": "roles:write", "GET /api/v1/overview": "incidents:read",
    "PATCH /api/v1/users/{user_id}": "users:write", "GET /api/v1/tokens": "users:write",
    "POST /api/v1/tokens": "users:write", "DELETE /api/v1/tokens/{token_id}": "users:write",
    "GET /api/v1/tenants": "tenants:read", "POST /api/v1/tenants": "tenants:write",
    "GET /api/v1/settings": "settings:write", "PATCH /api/v1/settings": "settings:write",
    "GET /api/v1/incidents": "incidents:read", "GET /api/v1/incidents/{inc_id}": "incidents:read",
    "POST /api/v1/incidents/{inc_id}/status": "incidents:triage",
    "POST /api/v1/incidents/{inc_id}/verdict": "incidents:triage",
    "POST /api/v1/incidents/{inc_id}/breach": "incidents:breach",
    "GET /api/v1/incidents/{inc_id}/graph": "graph:read", "GET /api/v1/incidents/{inc_id}/wireshark": "events:read_raw",
    "POST /api/v1/incidents/{inc_id}/llm/summary": "llm:use", "POST /api/v1/incidents/{inc_id}/llm/ask": "llm:use",
    "GET /api/v1/incidents/{inc_id}/alert": "incidents:read", "GET /api/v1/detections": "alerts:read",
    "GET /api/v1/detections/{det_id}": "alerts:read", "POST /api/v1/detections/{det_id}/verdict": "alerts:triage",
    "GET /api/v1/events/{event_id}": "alerts:read", "GET /api/v1/events": "events:read_raw",
    "GET /api/v1/graph": "graph:read", "GET /api/v1/entities": "graph:read", "GET /api/v1/suppressions": "alerts:read",
    "POST /api/v1/suppressions": "suppressions:write", "DELETE /api/v1/suppressions/{sup_id}": "suppressions:write",
    "POST /api/v1/ingest/{source_type}": "ingest:write", "POST /api/v1/ingest-pcap": "ingest:write",
    "GET /api/v1/attack/coverage": "attack:read", "GET /api/v1/attack/navigator": "attack:read",
    "GET /api/v1/attack/techniques/{technique_id}": "attack:read",
    "GET /api/v1/rules": "rules:read", "GET /api/v1/rules/{rule_id}/convert": "rules:read",
    "GET /api/v1/rules/search": "rules:read", "GET /api/v1/rules/{rule_id}/details": "rules:read",
    "GET /api/v1/models": "models:read", "POST /api/v1/models/{model_id}/approve": "models:approve",
    "GET /api/v1/compliance/frameworks": "compliance:read", "POST /api/v1/compliance/reports": "compliance:read",
    "GET /api/v1/compliance/reports": "compliance:read", "GET /api/v1/compliance/reports/{report_id}": "compliance:read",
    "POST /api/v1/compliance/reports/{report_id}/attest": "reports:attest", "GET /api/v1/compliance/audit": "audit:read",
    "GET /api/v1/compliance/audit/verify": "audit:read", "GET /api/v1/compliance/breaches": "compliance:read",
    "POST /api/v1/compliance/breaches/{breach_id}/tasks/{task_id}/done": "incidents:breach",
    "GET /api/v1/health/sources": "health:read", "GET /api/v1/metrics": "metrics:read",
    "GET /api/v1/notifications": "settings:write", "GET /api/v1/llm/status": "llm:use",
    # console: applying a suggestion or rolling back also needs the permission of the action itself
    "POST /api/v1/assistant/ask": "assistant:use", "GET /api/v1/assistant/threads": "assistant:use",
    "GET /api/v1/assistant/threads/{thread_id}": "assistant:use", "GET /api/v1/assistant/suggestions": "assistant:use",
    "POST /api/v1/assistant/suggestions/{sid}/apply": "assistant:use",
    "POST /api/v1/assistant/suggestions/{sid}/dismiss": "assistant:use", "GET /api/v1/assistant/actions": "assistant:use",
    "GET /api/v1/changes": "changes:read", "GET /api/v1/changes/{change_id}": "changes:read",
    "GET /api/v1/changes/{change_id}/export": "changes:read", "POST /api/v1/changes/{change_id}/rollback": "changes:read",
    "GET /api/v1/integrations/catalog": "connectors:read", "GET /api/v1/integrations": "connectors:read",
    "POST /api/v1/integrations": "connectors:write", "PUT /api/v1/integrations/{row_id}": "connectors:write",
    "POST /api/v1/integrations/{row_id}/enabled": "connectors:write",
    "DELETE /api/v1/integrations/{row_id}": "connectors:write", "POST /api/v1/integrations/{row_id}/test": "connectors:write",
    "GET /api/v1/siem": "connectors:read", "POST /api/v1/siem/package": "siem:deploy",
    "POST /api/v1/siem/{row_id}/plan": "siem:deploy", "POST /api/v1/siem/{row_id}/deploy": "siem:deploy",
    "GET /api/v1/siem/{row_id}/objects": "siem:deploy", "POST /api/v1/siem/{row_id}/remove": "siem:deploy",
    "GET /api/v1/patterns": "rules:read", "POST /api/v1/patterns/check": "rules:read",
    "POST /api/v1/patterns/dry-run": "rules:write", "POST /api/v1/patterns/draft": "rules:write",
    "POST /api/v1/patterns": "rules:write", "PUT /api/v1/patterns/{row_id}": "rules:write",
    "POST /api/v1/patterns/{row_id}/status": "rules:write", "DELETE /api/v1/patterns/{row_id}": "rules:write",
    "POST /api/v1/rules/{rule_id:path}/disable": "rules:write", "POST /api/v1/rules/{rule_id:path}/enable": "rules:write",
    "GET /api/v1/attack/releases": "attack:read", "POST /api/v1/attack/import": "attack:update",
    "POST /api/v1/attack/update-from-mitre": "attack:update", "POST /api/v1/agents/heartbeat": "ingest:write",
    "GET /api/v1/agents": "health:read", "GET /api/v1/orchestrator/status": "health:read", "GET /api/v1/stream": "alerts:read",
}


@pytest.mark.parametrize("method,path,perms", ROUTES, ids=[f"{m} {p}" for m, p, _ in ROUTES])
def test_route_permission_matches_the_pinned_policy(method, path, perms):
    assert POLICY.get(f"{method} {path}") == perms[0], f"{method} {path}: policy says {POLICY.get(f'{method} {path}')}"


def test_policy_covers_exactly_the_protected_routes():
    assert set(POLICY) == {f"{m} {p}" for m, p, _ in ROUTES}
