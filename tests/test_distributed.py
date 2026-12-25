"""Scale-out: the bus-connected worker pools must give the same answers as the single-node engine,
survive workers joining, leaving and crashing, and reject forged bus traffic."""
from __future__ import annotations

import pytest

from conftest import build_ctx

from ala.pipeline.bus import BusError, MemoryBus, decode_payload, encode_payload, topics
from ala.pipeline.distributed import CorrelateWorker, DetectWorker, memory_bus_for
from ala.pipeline.lease import EngineLease, LeaseHeld

PARTS = 6


@pytest.fixture(scope="module")
def sim():
    from ala.sim import Simulator
    s = Simulator(seed=7)
    return s, s.raw_records()


def _ctx(tmp_path, name, sim, **over):
    env = sim.environment_files(tmp_path / name / "env")
    return build_ctx(tmp_path / name, enrich=env, pipeline={"detect_partitions": PARTS},
                     bus={"candidate_partitions": 2, "batch_size": 1_000_000, "snapshot_seconds": 1e9}, **over)


def _fingerprint(ctx):
    dets = ctx.store.list_detections("default", limit=1000)
    incs = [i for i in ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"]
    return ({d.id: (d.score, d.severity, d.incident_id is not None) for d in dets},
            {d.id: d.count for d in dets},
            sorted((tuple(sorted(i.detection_ids)), i.score) for i in incs))


def _single(tmp_path, sim, name="single", cut=None):
    s, recs = sim
    ctx = _ctx(tmp_path, name, s)
    for i in range(0, len(recs), 1000):
        if cut is not None and i == cut:
            # simulate a process restart: snapshot, drop the engine (and its caches), restore
            ctx.engine.flush()
            ctx.engine.snapshot()
            ctx._engine = None
            assert ctx.engine.restore() == PARTS
        ctx.engine.process(recs[i:i + 1000])
    ctx.engine.flush()
    return ctx


def _drain(*workers):
    while sum(w.run_once(timeout=0) for w in workers):
        pass


def test_payloads_are_encrypted_and_forgeries_rejected(ctx):
    item = {"tenant": "acme", "rk": "acme|dns|x", "event": {"user": {"name": "alice"}}}
    blob = encode_payload(ctx.keys, "ala.items", "acme", item)
    assert b"alice" not in blob
    assert decode_payload(ctx.keys, "ala.items", blob) == ("acme", item)
    tampered = blob[:-5] + bytes([blob[-5] ^ 1]) + blob[-4:]
    for bad, topic in ((tampered, "ala.items"), (blob, "ala.candidates"),
                       (encode_payload(ctx.keys, "ala.items", "acme", item, encrypt=False), "ala.items"),
                       (b"Eacme-but-no-separator", "ala.items")):
        with pytest.raises(Exception):
            decode_payload(ctx.keys, topic, bad)
    # a payload claiming another tenant than its envelope is refused
    forged = encode_payload(ctx.keys, "ala.items", "acme", {**item, "tenant": "globex"})
    with pytest.raises(BusError):
        decode_payload(ctx.keys, "ala.items", forged)


def test_scale_out_matches_single_node_through_rebalances(tmp_path, sim):
    s, recs = sim
    single = _single(tmp_path, sim)
    ctx = _ctx(tmp_path, "dist", s)
    bus = memory_bus_for(ctx.settings)
    ctx._bus = bus
    w1 = DetectWorker(ctx, bus, owner="w1")
    corr = CorrelateWorker(ctx, bus)
    workers = [w1]
    batches = list(range(0, len(recs), 1000))
    for n, i in enumerate(batches):
        if n == 1:   # scale out: two more detect workers join; partitions move with their state
            workers += [DetectWorker(ctx, bus, owner="w2"), DetectWorker(ctx, bus, owner="w3")]
        if n == 2:   # scale in: one leaves cleanly
            workers[1].close()
            workers.pop(1)
        ctx.engine.process(recs[i:i + 1000])
        _drain(*workers)
        _drain(corr)
    ctx.engine.flush()
    _drain(*workers)
    _drain(corr)
    assert {w.owner for w in workers} == {"w1", "w3"}
    assert sorted(p for w in workers for p in w.stages) == list(range(PARTS))
    assert _fingerprint(ctx) == _fingerprint(single)
    items, cands = topics("ala")
    assert bus.lag(items, "ala-detect") == 0 and bus.lag(cands, "ala-correlate") == 0


def test_crashed_detect_worker_is_replaced_without_losing_detections(tmp_path, sim):
    s, recs = sim
    single = _single(tmp_path, sim, "single2")
    ctx = _ctx(tmp_path, "crash", s)
    bus = memory_bus_for(ctx.settings)
    ctx._bus = bus
    a, b = DetectWorker(ctx, bus, owner="a"), DetectWorker(ctx, bus, owner="b")
    corr = CorrelateWorker(ctx, bus)
    for n, i in enumerate(range(0, len(recs), 1000)):
        if n == 2:
            bus.crash(b.consumer)   # no clean hand-over: b's partitions are lost, a takes them over
        ctx.engine.process(recs[i:i + 1000])
        _drain(a)
        if n < 2:
            _drain(b)
        _drain(corr)
    ctx.engine.flush()
    _drain(a)
    _drain(corr)
    got_dets, got_counts, got_incs = _fingerprint(ctx)
    want_dets, want_counts, want_incs = _fingerprint(single)
    assert got_dets == want_dets, "same detections, scores and severities after the crash"
    assert got_incs == want_incs
    # replayed events may only raise counts (at-least-once), never lose them
    assert all(got_counts[k] >= want_counts[k] for k in want_counts)


def test_stale_owner_cannot_overwrite_new_owner_state(tmp_path, sim):
    s, _ = sim
    ctx = _ctx(tmp_path, "fence", s)
    bus = memory_bus_for(ctx.settings)
    old = DetectWorker(ctx, bus, owner="old")
    old.positions[0] = 123
    ctx.store.kv_set("_engine", "detect-partition-0-owner", "new")    # partition moved meanwhile
    old._snapshot(0)
    assert ctx.store.kv_get("_engine", "detect-partition-0") is None


def test_restart_gives_same_results(tmp_path, sim):
    straight = _single(tmp_path, sim, "straight")
    restarted = _single(tmp_path, sim, "restarted", cut=2000)
    assert _fingerprint(restarted)[0] == _fingerprint(straight)[0]


def test_restarted_correlator_reuses_open_detection(tmp_path, sim):
    """An attack that spans a restart must keep updating one detection, not open a second one."""
    from ala.correlate.correlator import Correlator
    s, recs = sim
    straight, restarted = _ctx(tmp_path, "straight-c", s), _ctx(tmp_path, "restart-c", s)
    eng = straight.engine
    cands = [c for c in eng._detect(eng.normalize.process(recs).items) if c.score >= 40]
    groups: dict[tuple, list] = {}
    for c in cands:
        groups.setdefault((c.entity_type, c.entity_value, Correlator._tech_key(c)), []).append(c)
    key, group = max(groups.items(), key=lambda kv: len(kv[1]))
    assert len(group) >= 2, key

    def correlator(ctx):   # a new process: empty in-memory cache, same database
        return Correlator(ctx.store, ctx.attack, ctx.settings.pipeline, assets=ctx.enricher.assets,
                          identities=ctx.enricher.identities, keys=ctx.keys)

    def dets(ctx):
        return sorted((d.id, d.count) for d in ctx.store.list_detections("default", limit=1000)
                      if (d.entity_type, d.entity_value) == key[:2])
    correlator(straight).process(group)
    correlator(restarted).process(group[:1])
    correlator(restarted).process(group[1:])
    assert dets(restarted) == dets(straight)


def test_memory_bus_semantics():
    bus = MemoryBus({"t": 4})
    seen = []
    c1 = bus.consumer("t", "g", lambda parts: seen.append(("a1", parts)) or {}, lambda parts: seen.append(("r1", parts)))
    for p in range(4):
        bus.send("t", p, f"m{p}".encode())
    assert [m.value for m in c1.poll(10)] == [b"m0", b"m1", b"m2", b"m3"]
    c1.commit({0: 1, 1: 1})
    c2 = bus.consumer("t", "g", lambda parts: {}, lambda parts: None)
    assert ("r1", [0, 1, 2, 3]) in seen and sorted(c1.positions) == [0, 2] and sorted(c2.positions) == [1, 3]
    assert c2.positions[1] == 1 and c2.positions[3] == 0        # committed offset or the beginning
    with pytest.raises(BusError):
        bus.send("t", 9, b"x")


def test_single_node_lease(ctx):
    a = EngineLease(ctx.store, purpose="serve").acquire()
    with pytest.raises(LeaseHeld, match="bus.type: kafka"):
        EngineLease(ctx.store, purpose="worker").acquire()
    a.release()
    b = EngineLease(ctx.store, purpose="worker").acquire()
    assert a.acquire is not None and b.owner != a.owner
    b.release()


def test_cli_scale_out_roles_need_a_bus(tmp_path, monkeypatch):
    from conftest import TEST_KEY

    from ala.cli import main
    monkeypatch.setenv("ALA_MASTER_KEY", TEST_KEY)
    with pytest.raises(SystemExit, match="bus.type: kafka"):
        main(["--data-dir", str(tmp_path), "worker", "--role", "detect"])


def test_plaintext_kafka_refused_in_prod():
    from ala.config import BusConfig
    from ala.pipeline.bus import kafka_client_config
    with pytest.raises(BusError, match="PLAINTEXT"):
        kafka_client_config(BusConfig(type="kafka", security_protocol="PLAINTEXT"), lambda r: r)
    conf = kafka_client_config(BusConfig(type="kafka", username="ala", password="env:X"), lambda r: "pw")
    assert conf["security.protocol"] == "SASL_SSL" and conf["sasl.password"] == "pw"
    assert conf["ssl.endpoint.identification.algorithm"] == "https"


def test_concurrent_writers_do_not_lose_batches(tmp_path):
    """Two ingest processes create the same graph entity at the same moment; neither batch may fail."""
    from sqlalchemy import event

    from ala.store import Store
    url = f"sqlite:///{(tmp_path / 'race.db').as_posix()}"
    a, b = Store(url), Store(url)
    row = {"key": "ip:10.0.0.9", "type": "ip", "value": "10.0.0.9", "last_seen": "2026-11-23T10:00:00.000Z"}
    raced = []

    @event.listens_for(a.engine, "before_cursor_execute")
    def other_pod_wins(conn, cursor, statement, *args):  # noqa: ANN001, ANN002
        if statement.startswith("INSERT INTO entities") and not raced:
            raced.append(1)
            b.upsert_entities("default", [row])       # commits between a's SELECT and a's INSERT
    a.upsert_entities("default", [row])
    assert raced
    with a.engine.connect() as c:
        from ala.store.db import entities
        from sqlalchemy import select
        rows = c.execute(select(entities.c.count).where(entities.c.key == "ip:10.0.0.9")).all()
    assert rows == [(2,)], "the loser retried and merged into the winner's row"
    a.close()
    b.close()


def test_concurrent_audit_appends_cannot_fork_the_chain(tmp_path):
    """Two API processes record actions for one tenant at the same moment: the chain stays linear."""
    from sqlalchemy import event

    from ala.security.audit import AuditLog
    from ala.store import Store
    url = f"sqlite:///{(tmp_path / 'audit.db').as_posix()}"
    a, b = Store(url), Store(url)
    log_a, log_b = AuditLog(a), AuditLog(b)
    log_a.record("acme", "ana", "login")
    raced = []

    @event.listens_for(a.engine, "before_cursor_execute")
    def other_pod_appends(conn, cursor, statement, *args):  # noqa: ANN001, ANN002
        if statement.startswith("INSERT INTO audit_log") and not raced:
            raced.append(1)
            log_b.record("acme", "bob", "incident.status")   # lands between a's read of the head and its insert
    log_a.record("acme", "ana", "user.create")
    rows = a.audit_rows("acme")
    assert [r["action"] for r in rows] == ["login", "incident.status", "user.create"]
    assert all(r["prev_hash"] == p["hash"] for p, r in zip(rows, rows[1:]))
    assert log_a.verify("acme")["valid"]
    a.close()
    b.close()
