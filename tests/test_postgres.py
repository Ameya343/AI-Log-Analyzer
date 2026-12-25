"""PostgreSQL store (the recommended store for scale-out). Opt-in, because it needs a server:

    ALA_TEST_POSTGRES=pgserver   start a throw-away server with the ``pgserver`` package
    ALA_TEST_POSTGRES=postgresql+psycopg://user@host/db   use an existing server (a scratch database per test)
"""
from __future__ import annotations

import os
import uuid

import pytest

from conftest import build_ctx

pytestmark = [pytest.mark.slow, pytest.mark.skipif(not os.environ.get("ALA_TEST_POSTGRES"),
                                                   reason="set ALA_TEST_POSTGRES to run PostgreSQL tests")]


@pytest.fixture(scope="module")
def pg_admin_url(tmp_path_factory):
    target = os.environ["ALA_TEST_POSTGRES"]
    if target != "pgserver":
        yield target
        return
    pgserver = pytest.importorskip("pgserver")
    srv = pgserver.get_server(str(tmp_path_factory.mktemp("pg")), cleanup_mode="stop")
    yield srv.get_uri().replace("postgresql://", "postgresql+psycopg://").replace("postgres:@", "postgres@")
    srv.cleanup()


@pytest.fixture
def pg_url(pg_admin_url):
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    name = f"ala_{uuid.uuid4().hex[:10]}"
    admin = create_engine(pg_admin_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    yield make_url(pg_admin_url).set(database=name).render_as_string(hide_password=False)
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    admin.dispose()


@pytest.fixture(scope="module")
def sim():
    from ala.sim import Simulator
    s = Simulator(seed=7)
    return s, s.raw_records()


def _run(ctx, recs):
    for i in range(0, len(recs), 1000):
        ctx.engine.process(recs[i:i + 1000])
    ctx.engine.flush()
    dets = ctx.store.list_detections("default", limit=1000)
    incs = [i for i in ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"]
    return ({d.id: (d.score, d.count) for d in dets}, sorted((tuple(sorted(i.detection_ids)), i.score) for i in incs))


def test_pipeline_on_postgres_matches_sqlite(tmp_path, pg_url, sim):
    s, recs = sim
    lite = build_ctx(tmp_path / "lite", enrich=s.environment_files(tmp_path / "lite" / "env"))
    pg = build_ctx(tmp_path / "pg", enrich=s.environment_files(tmp_path / "pg" / "env"), store={"url": pg_url})
    assert pg.store.engine.dialect.name == "postgresql"
    assert _run(pg, recs) == _run(lite, recs)
    # the rest of the product reads the same data back
    from ala.compliance.reports import build, verify
    report = build(pg, "default", "iso27001_2022", "2026-11-01T00:00:00.000Z", "2026-12-31T00:00:00.000Z", "test")
    assert verify(pg, "default", report["id"]), "signed report survives the PostgreSQL JSON round trip"
    from ala.graph.analytics import graph_view
    assert graph_view(pg.store, "default", since="2026-11-01T00:00:00Z")["nodes"]
    assert pg.audit.verify("default")["valid"]


def test_scale_out_on_postgres(tmp_path, pg_url, sim):
    from ala.pipeline.distributed import CorrelateWorker, DetectWorker, memory_bus_for
    s, recs = sim
    lite = build_ctx(tmp_path / "lite", enrich=s.environment_files(tmp_path / "lite" / "env"),
                     pipeline={"detect_partitions": 6})
    ctx = build_ctx(tmp_path / "pg", enrich=s.environment_files(tmp_path / "pg" / "env"), store={"url": pg_url},
                    pipeline={"detect_partitions": 6}, bus={"candidate_partitions": 2, "batch_size": 1_000_000})
    ctx._bus = bus = memory_bus_for(ctx.settings)
    workers = [DetectWorker(ctx, bus, owner="a"), DetectWorker(ctx, bus, owner="b")]
    corr = CorrelateWorker(ctx, bus)
    for i in range(0, len(recs), 1000):
        ctx.engine.process(recs[i:i + 1000])
        while sum(w.run_once(timeout=0) for w in workers):
            pass
        while corr.run_once(timeout=0):
            pass
    ctx.engine.flush()
    while sum(w.run_once(timeout=0) for w in workers) or corr.run_once(timeout=0):
        pass
    dets = {d.id: (d.score, d.count) for d in ctx.store.list_detections("default", limit=1000)}
    want, _ = _run(lite, recs)
    assert dets == want


def test_concurrent_writers_on_postgres(pg_url):
    from sqlalchemy import event, select

    from ala.store import Store
    from ala.store.db import entities
    a, b = Store(pg_url), Store(pg_url)
    row = {"key": "ip:10.0.0.9", "type": "ip", "value": "10.0.0.9", "last_seen": "2026-11-23T10:00:00.000Z"}
    raced = []

    @event.listens_for(a.engine, "before_cursor_execute")
    def other_pod_wins(conn, cursor, statement, *args):  # noqa: ANN001, ANN002
        if statement.startswith("INSERT INTO entities") and not raced:
            raced.append(1)
            b.upsert_entities("default", [row])
    a.upsert_entities("default", [row])
    with a.engine.connect() as c:
        assert c.execute(select(entities.c.count).where(entities.c.key == "ip:10.0.0.9")).all() == [(2,)]
    a.close()
    b.close()


def test_long_values_fit_postgres_columns(tmp_path, pg_url):
    """PostgreSQL enforces VARCHAR lengths that SQLite ignores."""
    import json

    from ala.parsers import RawRecord
    ctx = build_ctx(tmp_path, store={"url": pg_url})
    long_name = ".".join(["a" * 60] * 4) + ".example"          # 252-character DNS name
    long_path = "C:\\" + "\\".join(["x" * 40] * 12) + "\\evil.exe"
    recs = [RawRecord("default", "dns", "zeek_dns", json.dumps({
        "ts": 1795000000.0 + i, "uid": f"C{i}", "id.orig_h": "10.0.0.5", "id.orig_p": 5353, "id.resp_h": "10.0.0.53",
        "id.resp_p": 53, "proto": "udp", "query": f"{i}{long_name}", "rcode_name": "NXDOMAIN"})) for i in range(30)]
    recs.append(RawRecord("default", "sysmon", "windows_json", json.dumps({
        "EventID": 1, "Computer": "ws-" + "y" * 300, "TimeCreated": "2026-11-23T10:00:00Z", "Image": long_path,
        "CommandLine": long_path + " -enc " + "A" * 5000, "User": "CORP\\" + "u" * 300,
        "ParentImage": "C:\\Windows\\explorer.exe"})))
    res = ctx.engine.process(recs)
    ctx.engine.flush()
    assert res.events == len(recs)


def test_store_clips_values_to_column_sizes(pg_url):
    from ala.schema.models import Detection
    from ala.store import Store
    st = Store(pg_url)
    long = "u" * 400
    st.insert_events([{"id": "e1", "tenant_id": "default", "ts": "2026-11-23T10:00:00.000Z", "source_id": "s" * 200,
                       "source_type": "windows", "category": "process", "action": "a" * 300, "host": "h" * 300,
                       "user_name": long, "src_ip": "10.0.0.1", "dst_ip": None, "doc": "{}", "raw": None,
                       "pinned": False}])
    det = Detection(id="det-long", tenant="default", created_at="2026-11-23T10:00:00.000Z",
                    updated_at="2026-11-23T10:00:00.000Z", first_seen="2026-11-23T10:00:00.000Z",
                    last_seen="2026-11-23T10:00:00.000Z", entity_type="process", entity_value=long, family="process",
                    score=80, severity="high", title="t" * 500, dedupe_key="T1059")
    st.upsert_detection(det)
    got = st.find_open_detections("default", "process", long, "2026-11-23T00:00:00.000Z")
    assert [d.entity_value for d in got] == [long], "the JSON document keeps the full value"
    st.close()


def _dump(url: str) -> str:
    """Every row of every table as text, as a database backup would hold it."""
    from sqlalchemy import create_engine, inspect, text
    e = create_engine(url)
    with e.connect() as c:
        out = "\n".join(str(r[0]) for t in inspect(e).get_table_names() for r in c.execute(text(f'SELECT t::text FROM "{t}" t')))
    e.dispose()
    return out


def test_old_accounts_are_encrypted_on_postgres(pg_url):
    from test_accounts import GOOD, K1, old_database

    from ala.security.passwords import verify_password
    from ala.store import Store
    _, people = old_database(None, pg_url)
    assert "ophelia.kent" in _dump(pg_url)
    for _ in range(2):
        s = Store(pg_url, keys=K1)
        for p in people:
            u = s.get_user(p["id"])
            assert (u["username"], u["email"], u["tenant_id"]) == (p["username"], p["email"], p["tenant_id"]) and verify_password(GOOD, u["password_hash"])
        assert s.list_verdicts("default")[0]["analyst"] == "ophelia.kent"
        s.add_verdict(tenant_id="default", detection_id="d", incident_id=None, analyst="n" * 128, label="false_positive", comment=None)
        s.close()
        dump = _dump(pg_url)
        assert not [p for p in people if p["username"] in dump or p["email"] in dump or p["password_hash"] in dump]


def test_several_pods_upgrade_the_same_database(pg_url):
    import threading

    from test_accounts import K1, old_database

    from ala.store import Store
    _, people = old_database(None, pg_url)
    failed, start = [], threading.Barrier(6)

    def pod():
        start.wait()
        try:
            Store(pg_url, keys=K1).close()
        except Exception as exc:  # noqa: BLE001
            failed.append(repr(exc)[:300])
    ts = [threading.Thread(target=pod) for _ in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    s = Store(pg_url, keys=K1)
    assert not failed and sorted(u["id"] for t in ("default", "acme") for u in s.list_users(t)) == [p["id"] for p in people]
    s.close()


def test_one_first_admin_and_no_readable_names_on_postgres(tmp_path, pg_url):
    import threading

    from fastapi.testclient import TestClient
    from test_accounts import GOOD, ctx_code, form

    from ala.api.app import create_app
    ctx = build_ctx(tmp_path, store={"url": pg_url}, security={"signup": "approval", "signup_rate_per_hour": 1000})
    app, code = create_app(ctx), ctx_code(ctx)
    ts = [threading.Thread(target=lambda i=i: TestClient(app).post("/api/v1/auth/signup", json=form(f"ramona{i}", setup_code=code))) for i in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(ctx.store.list_users("default")) == 1
    assert TestClient(app).post("/api/v1/auth/signup", json=form("wilhelmina")).status_code == 202
    assert [u["username"] for u in ctx.store.list_users("default", "pending")][-1:] == ["wilhelmina"]
    ctx.close()
    dump = _dump(pg_url)
    assert "ramona" not in dump and "wilhelmina" not in dump and "corp.example" not in dump and GOOD not in dump and "pqh1." in dump


def test_two_administrators_at_most_across_pods(tmp_path, pg_url):
    """Several servers share the database, so the limit has to hold there and not in one server's memory."""
    import threading

    from ala.store import Store
    from ala.store.db import AdminLimitError
    first = build_ctx(tmp_path, store={"url": pg_url})
    pods = [first.store, *(Store(pg_url, keys=first.keys) for _ in range(3))]

    def together(jobs):
        out, gate = [None] * len(jobs), threading.Barrier(len(jobs))

        def run(i):
            gate.wait()
            try:
                out[i] = jobs[i]()
            except Exception as exc:  # noqa: BLE001
                out[i] = exc
        ts = [threading.Thread(target=run, args=(i,)) for i in range(len(jobs))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        return out

    def admins():
        return [u for u in first.store.list_users("default") if "admin" in u["roles"] and not u["disabled"]]

    def add(pod, name, roles):
        return pod.create_user(tenant_id="default", username=name, password_hash="x", roles=roles)

    for turn in range(4):
        got = together([lambda i=i, turn=turn: add(pods[i % 4], f"boss-{turn}-{i}", ["admin"]) for i in range(8)])
        assert len(admins()) == 2 and sum(not isinstance(x, Exception) for x in got) == (2 if turn == 0 else 1)
        assert all(isinstance(x, AdminLimitError) for x in got if isinstance(x, Exception)), got
        a, b = admins()                     # both remove the other at the same moment: one of them has to stay
        got = together([lambda: pods[1].change_access("default", b["id"], disabled=True),
                        lambda: pods[2].change_access("default", a["id"], roles=["auditor"])])
        assert len(admins()) == 1, got
    staff = [add(first.store, f"analyst-{i}", ["soc_l1"]) for i in range(6)]
    together([lambda i=i: pods[i % 4].change_access("default", staff[i] if isinstance(staff[i], str) else staff[i]["id"], roles=["admin"]) for i in range(6)])
    assert len(admins()) == 2
    for pod in pods[1:]:
        pod.close()
    first.close()


def test_the_last_administrator_stays_when_two_servers_overlap(tmp_path, pg_url):
    """The race above needs luck, so here the overlap is forced: the first server has removed one administrator but
    not committed yet when the second server removes the other one. The second has to wait, and is then refused."""
    import threading

    from ala.store import Store
    from ala.store.db import AdminLimitError
    first = build_ctx(tmp_path, store={"url": pg_url})
    second = Store(pg_url, keys=first.keys)
    ids = [first.store.create_user(tenant_id="default", username=n, password_hash="x", roles=["admin"]) for n in ("boss-a", "boss-b")]
    a, b = (i if isinstance(i, str) else i["id"] for i in ids)
    removed, go_on, got = threading.Event(), threading.Event(), {}
    waiting = first.store._seat_waiting

    def pause(c, tenant):
        waiting(c, tenant)
        removed.set()
        assert go_on.wait(20)

    first.store._seat_waiting = pause

    def change(name, store, user):
        try:
            got[name] = store.change_access("default", user, roles=["auditor"])
        except AdminLimitError as exc:
            got[name] = exc
    one = threading.Thread(target=change, args=("first", first.store, a))
    two = threading.Thread(target=change, args=("second", second, b))
    one.start()
    assert removed.wait(20)
    two.start()
    two.join(1.0)
    waited = two.is_alive()
    go_on.set()
    one.join(20)
    two.join(20)
    assert waited, f"the second server did not wait: {got}"
    assert got["first"] is True and isinstance(got["second"], AdminLimitError)
    assert [u["username"] for u in second.list_users("default") if "admin" in u["roles"]] == ["boss-b"]
    second.close()
    first.close()


def test_the_store_survives_a_restart_of_the_database_server(pg_url):
    """Stopping ALA after the database had restarted failed on a dead connection: the state was lost, and the lease
    stayed for a minute."""
    from sqlalchemy import create_engine, text

    from ala.store import Store
    store, admin = Store(pg_url), create_engine(pg_url, isolation_level="AUTOCOMMIT")
    try:
        store.kv_set("_engine", "k", 1)
        with admin.connect() as c:             # what a restart does to every open connection
            ended = c.execute(text("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity "
                                   "WHERE datname = current_database() AND pid <> pg_backend_pid()")).scalar()
        assert ended >= 1
        store.kv_set("_engine", "k", 2)
        assert store.kv_get("_engine", "k") == 2
    finally:
        store.close()
        admin.dispose()
