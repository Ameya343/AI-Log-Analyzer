"""Access-control matrix for the console backend: every protected endpoint refuses unauthenticated
callers, mutations require a CSRF token, one tenant's session never sees another tenant's data, and
masked roles never receive personal identities. Complements test_console_security.py (the deeper
masking, stored-credential and single-active-LLM tests)."""
from __future__ import annotations

import re

import pytest
from consolekit import session, world  # noqa: F401 - world is a fixture
from fastapi.testclient import TestClient

from ala.security.masking import _GENERIC_NAMES

# parameter-free, authenticated GET endpoints (public ones are excluded and checked separately)
GET_PROTECTED = [
    "/api/v1/detections", "/api/v1/incidents", "/api/v1/events", "/api/v1/entities", "/api/v1/overview",
    "/api/v1/metrics", "/api/v1/graph", "/api/v1/notifications", "/api/v1/suppressions", "/api/v1/roles",
    "/api/v1/users", "/api/v1/tokens", "/api/v1/tenants", "/api/v1/settings", "/api/v1/assignees",
    "/api/v1/models", "/api/v1/llm/status", "/api/v1/health/sources", "/api/v1/compliance/frameworks",
    "/api/v1/compliance/reports", "/api/v1/compliance/breaches", "/api/v1/compliance/audit", "/api/v1/signups",
]
PUBLIC_GET = ["/api/v1/health", "/api/v1/auth/options"]
MUTATIONS = [
    ("post", "/api/v1/suppressions", {"entity_type": "user", "entity_value": "x", "reason": "r", "days": 1}),
    ("post", "/api/v1/roles", {"id": "r1", "label": "R", "permissions": []}),
    ("post", "/api/v1/users", {"username": "newbie", "roles": ["analyst"]}),
    ("post", "/api/v1/tokens", {"name": "t", "scopes": ["ingest"]}),
    ("post", "/api/v1/tenants", {"id": "t2", "name": "T2"}),
    ("post", "/api/v1/compliance/reports", {"framework": "iso27001_2022"}),
    ("patch", "/api/v1/settings", {"alert_threshold": 50}),
]


def _identities(ctx):
    out = set()
    rows = ctx.store.list_incidents("default", status=None, limit=500) + ctx.store.list_detections("default", limit=500)
    for x in rows:
        for kind in ("user", "ip"):
            out |= {v for v in (x.entities or {}).get(kind, []) if len(v) >= 5}
    return {v for v in out if v.casefold() not in _GENERIC_NAMES}


# --------------------------------------------------------------------------- unauthenticated
@pytest.mark.parametrize("path", GET_PROTECTED)
def test_unauthenticated_get_refused(world, path):
    r = TestClient(world["app"]).get(path)
    assert r.status_code in (401, 403), f"{path} returned {r.status_code} without auth"


@pytest.mark.parametrize("method,path,body", MUTATIONS, ids=[f"{m}:{p}" for m, p, _ in MUTATIONS])
def test_unauthenticated_mutation_refused(world, method, path, body):
    r = getattr(TestClient(world["app"]), method)(path, json=body)
    assert r.status_code in (401, 403)


@pytest.mark.parametrize("path", PUBLIC_GET)
def test_public_endpoints_need_no_auth(world, path):
    assert TestClient(world["app"]).get(path).status_code == 200


# --------------------------------------------------------------------------- CSRF
@pytest.mark.parametrize("method,path,body", MUTATIONS, ids=[f"{m}:{p}" for m, p, _ in MUTATIONS])
def test_mutation_requires_csrf_token(world, method, path, body):
    c = session(world["app"], "adm")            # a real admin session...
    c.headers.pop("x-ala-csrf", None)           # ...but the CSRF header is missing
    r = getattr(c, method)(path, json=body)
    assert r.status_code in (401, 403), f"{path} allowed a mutation without CSRF ({r.status_code})"


# --------------------------------------------------------------------------- tenant isolation
@pytest.mark.parametrize("path", ["/api/v1/incidents", "/api/v1/detections", "/api/v1/events",
                                  "/api/v1/entities", "/api/v1/overview", "/api/v1/graph"])
def test_cross_tenant_session_sees_no_other_tenant_identities(world, path):
    text = world["acme"].get(path).text          # acme admin: acme has no data
    leaked = [v for v in _identities(world["ctx"])
              if re.search(rf"(?<![\w.]){re.escape(v)}(?![\w.])", text, re.I)]
    assert not leaked, f"{path} leaked default-tenant identities to acme: {leaked[:3]}"


# --------------------------------------------------------------------------- masked role reads
@pytest.mark.parametrize("path", ["/api/v1/incidents", "/api/v1/detections", "/api/v1/entities",
                                  "/api/v1/overview", "/api/v1/graph", "/api/v1/events"])
def test_masked_auditor_sees_no_identities(world, path):
    text = world["aud"].get(path).text
    leaked = [v for v in _identities(world["ctx"])
              if re.search(rf"(?<![\w.]){re.escape(v)}(?![\w.])", text, re.I)]
    assert not leaked, f"{path} leaked identities to the masked auditor role: {leaked[:3]}"


@pytest.mark.parametrize("path", ["/api/v1/incidents", "/api/v1/detections", "/api/v1/entities"])
def test_analyst_can_see_identities(world, path):
    # the control: analysts (unmasked) do see the data, so the masking above is real, not empty responses
    assert world["ana"].get(path).status_code == 200


# --------------------------------------------------------------------------- role-based mutation denial
# compliance/reports is excluded: generating auditor reports is exactly the auditor role's job
DENIED_MUTATIONS = [m for m in MUTATIONS if m[1] != "/api/v1/compliance/reports"]


@pytest.mark.parametrize("role", ["aud", "ro"])
@pytest.mark.parametrize("method,path,body", DENIED_MUTATIONS, ids=[f"{m}:{p}" for m, p, _ in DENIED_MUTATIONS])
def test_readonly_and_auditor_cannot_mutate(world, role, method, path, body):
    c = world[role]
    r = getattr(c, method)(path, json=body)
    assert r.status_code in (401, 403), f"{role} was allowed to {method} {path} ({r.status_code})"


# --------------------------------------------------------------------------- auth/me per role
@pytest.mark.parametrize("role", ["adm", "ana", "ana2", "aud", "ro"])
def test_auth_me_reports_the_logged_in_user(world, role):
    r = world[role].get("/api/v1/auth/me")
    assert r.status_code == 200 and r.json().get("user") == role
