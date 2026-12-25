"""Shared by the console tests: accounts, sessions, and two ready-made organisations."""
from __future__ import annotations

from pathlib import Path

import pytest
from conftest import build_ctx
from fastapi.testclient import TestClient

from ala.api.app import create_app
from ala.security.passwords import hash_password

PW = "Correct-Horse-Battery-9"
SECRET = "s3cr3t-value-123456"


def session(app, username, tenant=None):
    c = TestClient(app)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": PW, **({"tenant": tenant} if tenant else {})})
    assert r.status_code == 200, r.text
    c.headers["x-ala-csrf"] = r.json()["csrf"]
    return c


def add_users(ctx, *specs):
    ctx.settings.security.login_rate_per_minute = 10_000
    ctx.settings.security.require_mfa_roles = []
    for name, roles, tenant in specs:
        ctx.store.create_user(tenant_id=tenant, username=name, password_hash=hash_password(PW), roles=roles)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    """A processed simulated organisation with an admin, two analysts and two masked roles, plus a second tenant."""
    from ala.sim import Simulator
    d: Path = tmp_path_factory.mktemp("console-sec")
    sim = Simulator(seed=11)
    ctx = build_ctx(d, enrich=sim.environment_files(d / "env"))
    recs = sim.raw_records()
    for i in range(0, len(recs), 1000):
        ctx.engine.process(recs[i:i + 1000])
    ctx.engine.flush()
    ctx.store.create_tenant("acme", "Acme Ltd")
    add_users(ctx, ("adm", ["admin"], "default"), ("ana", ["analyst"], "default"), ("ana2", ["analyst"], "default"),
           ("aud", ["auditor"], "default"), ("ro", ["read_only"], "default"), ("acme-adm", ["admin"], "acme"))
    app = create_app(ctx)
    s = {n: session(app, n) for n in ("adm", "ana", "ana2", "aud", "ro")}
    s["acme"] = session(app, "acme-adm", tenant="acme")
    yield {"ctx": ctx, "app": app, **s}
    ctx.close()


@pytest.fixture
def small(tmp_path):
    ctx = build_ctx(tmp_path)
    add_users(ctx, ("adm", ["admin"], "default"))
    app = create_app(ctx)
    yield {"ctx": ctx, "adm": session(app, "adm")}
    ctx.close()
