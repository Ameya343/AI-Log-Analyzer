"""The server side of the client protocol (Rust fast path, Go agent, Java SDK all speak it): log ingest
and agent heartbeat over a bearer token. These run without any client toolchain, so they always run,
unlike test_clients_e2e.py / test_fastpath_diff.py which drive the real binaries and skip when the
toolchains are missing. They pin the contract those clients depend on: scopes, accepted body formats,
every advertised source type, size limits and heartbeat validation."""
from __future__ import annotations

import gzip
import json

import pytest
from conftest import build_ctx
from fastapi.testclient import TestClient

from ala.api.app import create_app
from ala.api.auth import new_token, token_hash
from ala.parsers import known_source_types
from ala.util.timeutil import to_iso, utcnow
from datetime import timedelta

SOURCE_TYPES = known_source_types()


@pytest.fixture(scope="module")
def api(tmp_path_factory):
    ctx = build_ctx(tmp_path_factory.mktemp("clients-contract"))
    tokens = {}
    for name, roles in (("ingest", ["ingest"]), ("analyst", ["analyst"]), ("admin", ["admin"])):
        tok = new_token()
        ctx.store.create_token(tenant_id="default", name=f"ct-{name}", token_hash=token_hash(ctx, tok), roles=roles,
                               created_by="test", expires_at=to_iso(utcnow() + timedelta(days=1)))
        tokens[name] = tok
    client = TestClient(create_app(ctx))
    yield {"client": client, "tokens": tokens, "ctx": ctx}
    ctx.close()


def hdr(api, who="ingest"):
    return {"Authorization": f"Bearer {api['tokens'][who]}"}


# --------------------------------------------------------------------------- every source type is accepted
@pytest.mark.parametrize("stype", SOURCE_TYPES)
def test_ingest_accepts_each_source_type(api, stype):
    r = api["client"].post(f"/api/v1/ingest/{stype}", content="test message\n", headers=hdr(api))
    assert r.status_code == 202, f"{stype}: {r.status_code} {r.text[:120]}"
    assert r.json()["accepted"] == 1


@pytest.mark.parametrize("bad", ["nonsense", "not_a_type", "exe", "../etc", "LINUXX"])
def test_unknown_source_type_rejected(api, bad):
    assert api["client"].post(f"/api/v1/ingest/{bad}", content="x\n", headers=hdr(api)).status_code in (400, 404)


# --------------------------------------------------------------------------- body formats
@pytest.mark.parametrize("n", [1, 2, 5, 50])
def test_ndjson_body_accepts_each_line(api, n):
    body = "".join(f"line {i}\n" for i in range(n))
    r = api["client"].post("/api/v1/ingest/syslog", content=body, headers=hdr(api))
    assert r.status_code == 202 and r.json()["accepted"] == n


@pytest.mark.parametrize("n", [1, 3, 10])
def test_json_array_body(api, n):
    body = json.dumps([{"message": f"m{i}"} for i in range(n)])
    r = api["client"].post("/api/v1/ingest/syslog", content=body,
                           headers={**hdr(api), "Content-Type": "application/json"})
    assert r.status_code == 202 and r.json()["accepted"] == n


def test_empty_body_accepts_zero(api):
    r = api["client"].post("/api/v1/ingest/syslog", content="", headers=hdr(api))
    assert r.status_code == 202 and r.json()["accepted"] == 0


def test_blank_lines_are_not_counted(api):
    r = api["client"].post("/api/v1/ingest/syslog", content="a\n\n  \nb\n", headers=hdr(api))
    assert r.json()["accepted"] == 2


def test_gzip_body_accepted(api):
    raw = "".join(f"line {i}\n" for i in range(20)).encode()
    gz = gzip.compress(raw)
    r = api["client"].post("/api/v1/ingest/syslog", content=gz,
                           headers={**hdr(api), "Content-Encoding": "gzip"})
    assert r.status_code == 202 and r.json()["accepted"] == 20


def test_bad_gzip_body_rejected(api):
    r = api["client"].post("/api/v1/ingest/syslog", content=b"not gzip at all",
                           headers={**hdr(api), "Content-Encoding": "gzip"})
    assert r.status_code == 400


def test_response_shape(api):
    r = api["client"].post("/api/v1/ingest/syslog", content="x\n", headers=hdr(api))
    body = r.json()
    assert {"accepted", "events", "failed", "detections"} <= set(body)


def test_oversized_body_rejected(api):
    limit = api["ctx"].settings.security.max_request_bytes
    r = api["client"].post("/api/v1/ingest/syslog", content=b"x" * (limit + 10), headers=hdr(api))
    assert r.status_code == 413


# --------------------------------------------------------------------------- scopes
def test_analyst_token_cannot_ingest(api):
    assert api["client"].post("/api/v1/ingest/syslog", content="x\n", headers=hdr(api, "analyst")).status_code == 403


def test_ingest_without_token_refused(api):
    assert api["client"].post("/api/v1/ingest/syslog", content="x\n").status_code in (401, 403)


@pytest.mark.parametrize("path", ["/api/v1/incidents", "/api/v1/detections", "/api/v1/events", "/api/v1/entities",
                                  "/api/v1/overview", "/api/v1/agents"])
def test_ingest_token_cannot_read(api, path):
    assert api["client"].get(path, headers=hdr(api)).status_code == 403


@pytest.mark.parametrize("bad_token", ["", "Bearer ", "Bearer not-a-real-token", "Bearer " + "x" * 40])
def test_garbage_tokens_refused(api, bad_token):
    assert api["client"].post("/api/v1/ingest/syslog", content="x\n",
                              headers={"Authorization": bad_token}).status_code in (401, 403)


# --------------------------------------------------------------------------- agent heartbeat
def _hb(agent="hb-1", interval=60):
    return {"agent": agent, "hostname": "h", "os": "linux", "version": "1.0.0", "interval_s": interval,
            "started_at": "2026-12-22T00:00:00Z", "shipped_lines": 0, "shipped_batches": 0, "send_errors": 0,
            "spool_files": 0, "spool_bytes": 0}


def test_heartbeat_accepted_from_ingest_token(api):
    r = api["client"].post("/api/v1/agents/heartbeat", json=_hb(), headers=hdr(api))
    assert r.status_code == 200 and r.json()["ok"] is True


def test_heartbeat_denied_for_analyst(api):
    assert api["client"].post("/api/v1/agents/heartbeat", json=_hb(), headers=hdr(api, "analyst")).status_code == 403


@pytest.mark.parametrize("agent", ["../x", "a/b", "x" * 300, "", "a b\tc"])
def test_heartbeat_rejects_bad_agent_name(api, agent):
    r = api["client"].post("/api/v1/agents/heartbeat", json=_hb(agent=agent), headers=hdr(api))
    assert r.status_code == 422


@pytest.mark.parametrize("interval", [1, 0, -5, 10 ** 9])
def test_heartbeat_rejects_bad_interval(api, interval):
    r = api["client"].post("/api/v1/agents/heartbeat", json=_hb(interval=interval), headers=hdr(api))
    assert r.status_code == 422


def test_heartbeat_then_visible_to_reader(api):
    api["client"].post("/api/v1/agents/heartbeat", json=_hb(agent="seen-agent"), headers=hdr(api))
    rows = api["ctx"].store.list_source_health("default")
    assert any(r["source_id"] == "agent:seen-agent" for r in rows)
