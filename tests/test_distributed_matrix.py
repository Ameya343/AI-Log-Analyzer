"""Breadth tests for the scale-out component: the encrypted bus payload envelope, the in-memory bus's
Kafka-like semantics (assignment, offsets, rebalance, crash) and the engine lease's fencing. Complements
test_distributed.py (end-to-end worker equivalence with the single-node engine)."""
from __future__ import annotations

import pytest

from ala.pipeline.bus import BusError, MemoryBus, decode_payload, encode_payload, topics
from ala.pipeline.lease import EngineLease, LeaseHeld
from ala.security.crypto import CryptoError

TENANTS = ["default", "acme", "globex", "t-123", "örg-é", "x" * 60]
TOPICS = ["ala.items", "ala.candidates"]
SHAPES = [
    {"rk": "x"},
    {"event": {"user": {"name": "alice"}, "src_ip": "10.0.0.1"}},
    {"nested": {"a": [1, 2, {"b": None}]}},
    {"unicode": "café ☕ \u00e9"},
    {"big": "z" * 5000},
    {"numbers": [1, 2.5, -3, 10 ** 12]},
]


def item(tenant, extra):
    return {"tenant": tenant, **extra}


# --------------------------------------------------------------------------- payload round-trip
@pytest.mark.parametrize("tenant", TENANTS)
@pytest.mark.parametrize("topic", TOPICS)
@pytest.mark.parametrize("shape", SHAPES, ids=[next(iter(s)) for s in SHAPES])
def test_payload_roundtrip(ctx, tenant, topic, shape):
    obj = item(tenant, shape)
    blob = encode_payload(ctx.keys, topic, tenant, obj)
    assert decode_payload(ctx.keys, topic, blob) == (tenant, obj)


@pytest.mark.parametrize("secret", ["alice", "10.0.0.1", "café", "s3cr3t-token", "attacker@evil"])
def test_payload_is_encrypted(ctx, secret):
    blob = encode_payload(ctx.keys, "ala.items", "acme", item("acme", {"v": secret}))
    assert secret.encode("utf-8") not in blob and blob[:1] == b"E"


@pytest.mark.parametrize("pos", [-1, -5, -9, 1, 10])
def test_tampered_ciphertext_rejected(ctx, pos):
    blob = encode_payload(ctx.keys, "ala.items", "acme", item("acme", {"v": "x" * 40}))
    if abs(pos) >= len(blob):
        pytest.skip("position outside payload")
    bad = bytearray(blob)
    bad[pos] ^= 0x01
    with pytest.raises((BusError, CryptoError)):
        decode_payload(ctx.keys, "ala.items", bytes(bad))


@pytest.mark.parametrize("env,claimed", [("acme", "globex"), ("globex", "acme"), ("default", "acme"),
                                         ("t-1", "t-2")])
def test_cross_tenant_envelope_rejected(ctx, env, claimed):
    """A payload whose body claims a different tenant than its envelope is refused."""
    blob = encode_payload(ctx.keys, "ala.items", env, {"tenant": claimed, "rk": "x"})
    with pytest.raises(BusError):
        decode_payload(ctx.keys, "ala.items", blob)


@pytest.mark.parametrize("enc_topic,dec_topic", [("ala.items", "ala.candidates"), ("ala.candidates", "ala.items")])
def test_wrong_topic_fails_aad(ctx, enc_topic, dec_topic):
    """The topic is bound into the AEAD associated data, so decoding under another topic fails."""
    blob = encode_payload(ctx.keys, enc_topic, "acme", item("acme", {"rk": "x"}))
    with pytest.raises((BusError, CryptoError)):
        decode_payload(ctx.keys, dec_topic, blob)


def test_unencrypted_rejected_by_default_but_allowed_when_asked(ctx):
    blob = encode_payload(ctx.keys, "ala.items", "acme", item("acme", {"rk": "x"}), encrypt=False)
    assert blob[:1] == b"P"
    with pytest.raises(BusError):
        decode_payload(ctx.keys, "ala.items", blob)
    assert decode_payload(ctx.keys, "ala.items", blob, require_encrypted=False)[0] == "acme"


@pytest.mark.parametrize("raw", [b"", b"E", b"no-separator", b"Xacme\x1f{}", b"\x1f{}", b"Eacme-no-sep"])
def test_malformed_frames_rejected(ctx, raw):
    with pytest.raises((BusError, CryptoError, ValueError)):
        decode_payload(ctx.keys, "ala.items", raw)


@pytest.mark.parametrize("bad_tenant", ["", "a\x1fb", "\x1f"])
def test_bad_tenant_framing_rejected(ctx, bad_tenant):
    with pytest.raises(BusError):
        encode_payload(ctx.keys, "ala.items", bad_tenant, {"tenant": bad_tenant})


def test_non_dict_payload_rejected(ctx):
    blob = encode_payload(ctx.keys, "ala.items", "acme", [1, 2, 3])
    with pytest.raises(BusError):
        decode_payload(ctx.keys, "ala.items", blob)


def test_topics_names():
    assert topics("ala") == ("ala.items", "ala.candidates")
    assert topics("x") == ("x.items", "x.candidates")


# --------------------------------------------------------------------------- MemoryBus semantics
def _consumer(bus, topic, group="g"):
    return bus.consumer(topic, group, on_assign=lambda parts: {}, on_revoke=lambda parts: None)


def test_bus_send_poll_commit_roundtrip(ctx):
    bus = MemoryBus({"ala.items": 3})
    c = _consumer(bus, "ala.items")
    for p in range(3):
        bus.send("ala.items", p, encode_payload(ctx.keys, "ala.items", "acme", item("acme", {"p": p})))
    msgs = c.poll(max_records=100)
    assert len(msgs) == 3
    decoded = [decode_payload(ctx.keys, "ala.items", m.value)[1]["p"] for m in msgs]
    assert sorted(decoded) == [0, 1, 2]
    c.commit({m.partition: m.offset + 1 for m in msgs})
    assert all(bus.committed("ala.items", "g", p) == 1 for p in range(3))


def test_bus_unknown_partition_raises():
    bus = MemoryBus({"ala.items": 2})
    with pytest.raises(BusError):
        bus.send("ala.items", 5, b"x")


def test_bus_end_offset_and_lag():
    bus = MemoryBus({"t": 2})
    _consumer(bus, "t")
    bus.send("t", 0, b"a")
    bus.send("t", 0, b"b")
    bus.send("t", 1, b"c")
    assert bus.end_offset("t", 0) == 2 and bus.end_offset("t", 1) == 1
    assert bus.lag("t", "g") == 3


def test_bus_poll_is_incremental(ctx):
    bus = MemoryBus({"t": 1})
    c = _consumer(bus, "t")
    bus.send("t", 0, b"a")
    assert len(c.poll(100)) == 1
    assert c.poll(100) == []            # nothing new
    bus.send("t", 0, b"b")
    assert len(c.poll(100)) == 1


@pytest.mark.parametrize("members", [1, 2, 3, 6])
def test_bus_rebalance_partitions_disjoint_and_complete(members):
    bus = MemoryBus({"t": 6})
    assigned = {}
    consumers = []
    for i in range(members):
        seen = []
        c = bus.consumer("t", "g", on_assign=lambda parts, s=seen: (s.extend(parts), {})[1],
                         on_revoke=lambda parts: None)
        consumers.append((c, seen))
    # after all joined, read each member's current assignment from positions
    all_parts = []
    for c, _ in consumers:
        all_parts += list(c.positions)
    assert sorted(all_parts) == list(range(6))          # every partition owned exactly once
    assert len(all_parts) == len(set(all_parts))


def test_bus_crash_reassigns_partitions():
    bus = MemoryBus({"t": 4})
    c1 = _consumer(bus, "t")
    c2 = _consumer(bus, "t")
    assert set(c1.positions) and set(c2.positions)
    bus.crash(c1)
    assert sorted(c2.positions) == [0, 1, 2, 3]          # survivor takes all partitions


def test_bus_clean_close_reassigns():
    bus = MemoryBus({"t": 4})
    c1 = _consumer(bus, "t")
    c2 = _consumer(bus, "t")
    c1.close()
    assert sorted(c2.positions) == [0, 1, 2, 3]


# --------------------------------------------------------------------------- engine lease fencing
def test_lease_acquire_and_held(ctx):
    lease = EngineLease(ctx.store, ttl=30, key="matrix-lease-1")
    try:
        lease.acquire()
        assert lease.held()
    finally:
        lease.release()
    assert not lease.held()


def test_second_owner_is_fenced(ctx):
    a = EngineLease(ctx.store, ttl=30, key="matrix-lease-2")
    b = EngineLease(ctx.store, ttl=30, key="matrix-lease-2")
    try:
        a.acquire()
        with pytest.raises(LeaseHeld):
            b.acquire(wait=0.0)
    finally:
        a.release()


def test_lease_released_can_be_taken_over(ctx):
    a = EngineLease(ctx.store, ttl=30, key="matrix-lease-3")
    b = EngineLease(ctx.store, ttl=30, key="matrix-lease-3")
    a.acquire()
    a.release()
    try:
        b.acquire(wait=0.0)
        assert b.held() and not a.held()
    finally:
        b.release()


def test_lease_reacquire_is_idempotent(ctx):
    a = EngineLease(ctx.store, ttl=30, key="matrix-lease-4")
    try:
        assert a.acquire() is a.acquire()   # second call is a no-op while the renew thread runs
        assert a.held()
    finally:
        a.release()


def test_two_keys_are_independent(ctx):
    a = EngineLease(ctx.store, ttl=30, key="matrix-lease-5a")
    b = EngineLease(ctx.store, ttl=30, key="matrix-lease-5b")
    try:
        a.acquire()
        b.acquire(wait=0.0)                 # different key, so not fenced
        assert a.held() and b.held()
    finally:
        a.release()
        b.release()
