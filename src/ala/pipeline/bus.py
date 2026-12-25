"""Message bus between the pipeline tiers, for horizontal scale-out.

Tier 1 (normalise: API pods and ingest workers) publishes routed items to ``<prefix>.items``,
partitioned by routing key; tier 2 (detect) owns item partitions and publishes candidates to
``<prefix>.candidates``, partitioned by tenant; tier 3 (correlate) owns candidate partitions.

Kafka (or Redpanda) is the production bus. :class:`MemoryBus` implements the same contract in
process (ordered partitions, consumer groups, committed offsets, rebalancing) for tests.

Payloads are AES-GCM encrypted with the tenant key by default, with the topic as associated
data, so a party that can write to the bus cannot forge items or move them between topics.
"""
from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from ..util.jsonutil import dumps
from ..util.text import scrub_surrogates

log = logging.getLogger("ala.bus")

AssignFn = Callable[[list[int]], dict[int, int | None]]   # partitions -> start offsets (None: committed)
RevokeFn = Callable[[list[int]], None]


class BusError(RuntimeError):
    pass


@dataclass(frozen=True)
class Message:
    topic: str
    partition: int
    offset: int
    value: bytes


class Consumer(Protocol):
    def poll(self, max_records: int, timeout: float) -> list[Message]: ...
    def commit(self, offsets: dict[int, int]) -> None: ...
    def close(self) -> None: ...


class Bus(Protocol):
    def send(self, topic: str, partition: int, value: bytes) -> None: ...
    def flush(self) -> None: ...
    def consumer(self, topic: str, group: str, on_assign: AssignFn, on_revoke: RevokeFn,
                 on_lost: RevokeFn | None = None) -> Consumer: ...


def topics(prefix: str) -> tuple[str, str]:
    return f"{prefix}.items", f"{prefix}.candidates"


# --------------------------------------------------------------------- payloads
def encode_payload(keys: Any, topic: str, tenant: str, obj: Any, *, encrypt: bool = True) -> bytes:
    if not tenant or "\x1f" in tenant:
        raise BusError("tenant id cannot be framed on the bus")
    body = scrub_surrogates(dumps(obj, separators=(",", ":")))
    head = tenant.encode("utf-8") + b"\x1f"
    if encrypt:
        return b"E" + head + keys.encrypt(tenant, body, aad=f"ala-bus:{topic}".encode()).encode("ascii")
    return b"P" + head + body.encode("utf-8")


def decode_payload(keys: Any, topic: str, value: bytes, *, require_encrypted: bool = True) -> tuple[str, Any]:
    """Raises BusError for anything malformed and CryptoError for anything that fails authentication."""
    kind, rest = value[:1], value[1:]
    tenant_b, sep, body = rest.partition(b"\x1f")
    if not sep:
        raise BusError("malformed bus message")
    try:
        tenant = tenant_b.decode("utf-8")
        if kind == b"E":
            plain = keys.decrypt(tenant, body.decode("ascii"), aad=f"ala-bus:{topic}".encode())
        elif kind == b"P" and not require_encrypted:
            plain = body
        else:
            raise BusError("unencrypted or unknown bus message rejected")
        obj = json.loads(plain)
    except UnicodeDecodeError as exc:
        raise BusError("bus message is not valid text") from exc
    except json.JSONDecodeError as exc:
        raise BusError("bus message is not valid JSON") from exc
    if not isinstance(obj, dict) or obj.get("tenant") != tenant:
        raise BusError("bus message tenant mismatch")
    return tenant, obj


# ------------------------------------------------------------------ memory bus
class MemoryBus:
    """In-process bus with Kafka semantics, for tests and experiments (not durable)."""

    def __init__(self, partitions: dict[str, int]) -> None:
        self._logs: dict[str, list[list[bytes]]] = {t: [[] for _ in range(n)] for t, n in partitions.items()}
        self._committed: dict[tuple[str, str, int], int] = {}
        self._groups: dict[tuple[str, str], list[MemoryConsumer]] = {}
        self._lock = threading.RLock()

    def send(self, topic: str, partition: int, value: bytes) -> None:
        with self._lock:
            try:
                self._logs[topic][partition].append(value)
            except (KeyError, IndexError) as exc:
                raise BusError(f"unknown topic/partition {topic}[{partition}]") from exc

    def flush(self) -> None:
        return None

    def consumer(self, topic: str, group: str, on_assign: AssignFn, on_revoke: RevokeFn,
                 on_lost: RevokeFn | None = None) -> MemoryConsumer:
        c = MemoryConsumer(self, topic, group, on_assign, on_revoke, on_lost)
        with self._lock:
            self._groups.setdefault((topic, group), []).append(c)
            self.rebalance(topic, group)
        return c

    def rebalance(self, topic: str, group: str) -> None:
        """Eager rebalance: revoke everything, then spread partitions over live members."""
        with self._lock:
            members = [m for m in self._groups.get((topic, group), []) if not m.closed]
            for m in members:
                m._revoke()
            n = len(self._logs[topic])
            for i, m in enumerate(members):
                m._assign([p for p in range(n) if p % len(members) == i])

    def crash(self, consumer: MemoryConsumer) -> None:
        """Simulate a member dying without a clean revoke (its partitions are *lost*)."""
        with self._lock:
            consumer._lose()
            consumer.closed = True
            self._groups[(consumer.topic, consumer.group)].remove(consumer)
            self.rebalance(consumer.topic, consumer.group)

    def committed(self, topic: str, group: str, partition: int) -> int | None:
        return self._committed.get((topic, group, partition))

    def end_offset(self, topic: str, partition: int) -> int:
        return len(self._logs[topic][partition])

    def lag(self, topic: str, group: str) -> int:
        return sum(self.end_offset(topic, p) - (self.committed(topic, group, p) or 0)
                   for p in range(len(self._logs[topic])))


class MemoryConsumer:
    def __init__(self, bus: MemoryBus, topic: str, group: str, on_assign: AssignFn, on_revoke: RevokeFn,
                 on_lost: RevokeFn | None) -> None:
        self.bus, self.topic, self.group = bus, topic, group
        self._on_assign, self._on_revoke, self._on_lost = on_assign, on_revoke, on_lost
        self.positions: dict[int, int] = {}
        self.closed = False

    def _assign(self, parts: list[int]) -> None:
        starts = self._on_assign(parts) or {}
        for p in parts:
            start = starts.get(p)
            self.positions[p] = start if start is not None else (self.bus.committed(self.topic, self.group, p) or 0)

    def _revoke(self) -> None:
        if self.positions:
            self._on_revoke(sorted(self.positions))
        self.positions = {}

    def _lose(self) -> None:
        if self.positions and self._on_lost:
            self._on_lost(sorted(self.positions))
        self.positions = {}

    def poll(self, max_records: int, timeout: float = 0.0) -> list[Message]:
        out: list[Message] = []
        with self.bus._lock:
            for p in sorted(self.positions):
                log_ = self.bus._logs[self.topic][p]
                while self.positions[p] < len(log_) and len(out) < max_records:
                    out.append(Message(self.topic, p, self.positions[p], log_[self.positions[p]]))
                    self.positions[p] += 1
        return out

    def commit(self, offsets: dict[int, int]) -> None:
        with self.bus._lock:
            for p, off in offsets.items():
                self.bus._committed[(self.topic, self.group, p)] = off

    def close(self) -> None:
        with self.bus._lock:
            self._revoke()
            self.closed = True
            members = self.bus._groups.get((self.topic, self.group), [])
            if self in members:
                members.remove(self)
            self.bus.rebalance(self.topic, self.group)


# ------------------------------------------------------------------- kafka bus
def kafka_client_config(cfg: Any, resolve: Callable[[str | None], str | None], environment: str = "prod"
                        ) -> dict[str, Any]:
    if cfg.security_protocol == "PLAINTEXT" and environment == "prod" and not cfg.allow_plaintext:
        raise BusError("bus.security_protocol PLAINTEXT is refused in prod (logs would cross the network "
                       "unencrypted and unauthenticated); use SASL_SSL or SSL, or set bus.allow_plaintext")
    conf: dict[str, Any] = {"bootstrap.servers": cfg.bootstrap_servers, "security.protocol": cfg.security_protocol,
                            "client.id": "ala"}
    if cfg.security_protocol.startswith("SASL"):
        conf.update({"sasl.mechanism": cfg.sasl_mechanism, "sasl.username": cfg.username or "",
                     "sasl.password": resolve(cfg.password) or ""})
    if cfg.security_protocol.endswith("SSL"):
        if cfg.ca_file:
            conf["ssl.ca.location"] = cfg.ca_file
        if cfg.cert_file:
            conf["ssl.certificate.location"] = cfg.cert_file
        if cfg.key_file:
            conf["ssl.key.location"] = cfg.key_file
        conf["ssl.endpoint.identification.algorithm"] = "https"
    return conf


class KafkaBus:
    """Kafka / Redpanda bus (``pip install 'ai-log-analyzer[kafka]'``)."""

    def __init__(self, cfg: Any, resolve: Callable[[str | None], str | None], environment: str = "prod") -> None:
        try:
            import confluent_kafka
        except ImportError as exc:  # pragma: no cover - depends on the optional extra
            raise BusError("the Kafka bus needs the kafka extra: pip install 'ai-log-analyzer[kafka]'") from exc
        self._ck = confluent_kafka
        self._conf = kafka_client_config(cfg, resolve, environment)
        self._producer = confluent_kafka.Producer({**self._conf, "enable.idempotence": True, "acks": "all",
                                                   "compression.type": cfg.compression, "linger.ms": 20})
        self._errors: list[str] = []

    def _delivered(self, err: Any, msg: Any) -> None:  # noqa: ARG002
        if err is not None:
            self._errors.append(str(err))

    def send(self, topic: str, partition: int, value: bytes) -> None:
        while True:
            try:
                self._producer.produce(topic, value=value, partition=partition, on_delivery=self._delivered)
                break
            except BufferError:          # local queue full: let deliveries drain (backpressure)
                self._producer.poll(0.5)
        self._producer.poll(0)

    def flush(self) -> None:
        left = self._producer.flush(30)
        errors, self._errors = self._errors, []
        if left or errors:
            raise BusError(f"bus delivery failed ({left} undelivered): {'; '.join(errors[:3])}")

    def consumer(self, topic: str, group: str, on_assign: AssignFn, on_revoke: RevokeFn,
                 on_lost: RevokeFn | None = None) -> _KafkaConsumer:
        return _KafkaConsumer(self, topic, group, on_assign, on_revoke, on_lost)

    def create_topics(self, spec: dict[str, int], replication: int) -> list[str]:
        from confluent_kafka.admin import AdminClient, NewTopic
        admin = AdminClient(self._conf)
        existing = set(admin.list_topics(timeout=15).topics)
        new = [NewTopic(t, num_partitions=n, replication_factor=replication,
                        config={"retention.ms": str(7 * 86400 * 1000), "min.insync.replicas": str(min(2, replication))})
               for t, n in spec.items() if t not in existing]
        created = []
        for name, fut in (admin.create_topics(new).items() if new else []):
            fut.result(30)
            created.append(name)
        return created


class _KafkaConsumer:
    def __init__(self, bus: KafkaBus, topic: str, group: str, on_assign: AssignFn, on_revoke: RevokeFn,
                 on_lost: RevokeFn | None) -> None:
        ck = bus._ck
        self._ck, self.topic = ck, topic
        self._c = ck.Consumer({**bus._conf, "group.id": group, "enable.auto.commit": False,
                               "auto.offset.reset": "earliest", "partition.assignment.strategy": "range"})

        def assigned(consumer: Any, parts: list[Any]) -> None:
            starts = on_assign([p.partition for p in parts]) or {}
            for p in parts:
                if starts.get(p.partition) is not None:
                    p.offset = starts[p.partition]
            consumer.assign(parts)

        def revoked(consumer: Any, parts: list[Any]) -> None:  # noqa: ARG001
            on_revoke([p.partition for p in parts])

        def lost(consumer: Any, parts: list[Any]) -> None:  # noqa: ARG001
            (on_lost or (lambda _p: None))([p.partition for p in parts])

        self._c.subscribe([topic], on_assign=assigned, on_revoke=revoked, on_lost=lost)

    def poll(self, max_records: int, timeout: float) -> list[Message]:
        out = []
        for m in self._c.consume(num_messages=max_records, timeout=timeout):
            if m.error():
                if m.error().code() == self._ck.KafkaError._PARTITION_EOF:
                    continue
                raise BusError(str(m.error()))
            out.append(Message(m.topic(), m.partition(), m.offset(), m.value()))
        return out

    def commit(self, offsets: dict[int, int]) -> None:
        if offsets:
            self._c.commit(offsets=[self._ck.TopicPartition(self.topic, p, o) for p, o in offsets.items()],
                           asynchronous=False)

    def close(self) -> None:
        self._c.close()
