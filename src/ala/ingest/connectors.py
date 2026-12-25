"""Pull connectors (file, Splunk, Elastic, Wazuh indexer, Kafka, pcap folder) and push listeners (syslog).

Checkpoint contract (FR-ING-4): ``poll()`` returns records and stages a new checkpoint; the runner
calls ``commit()`` only after the engine processed the batch. A crash in between replays the batch,
and idempotent event IDs make the replay harmless, so nothing is skipped or double-counted.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import queue
import re
import socket
import socketserver
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from ..config import ConnectorConfig
from ..output.writers import tenant_part, tls_context
from ..parsers.base import RawRecord
from ..schema.event import as_list, get
from ..security.ratelimit import RateLimiter
from ..util.jsonutil import safe_loads
from ..util.timeutil import to_iso, utcnow
from . import gate
from .gate import NotALog

log = logging.getLogger("ala.ingest")
MAX_LINE = 1024 * 1024


_SAFE_INDEX = re.compile(r"^[A-Za-z0-9_.*-]{1,128}$")


def own_output_indexes(outputs: list[Any] | None, tenant: str = "default") -> list[str]:
    """How the names of the indexes begin that ALA writes this organisation's alerts to; connectors never read them
    back (no alert feedback loops). ``outputs``: from the configuration file or rows of the Integrations page.

    The whole beginning ``<prefix>-<organisation>-``: with the prefix alone, somebody who calls the output "logs"
    would hide every index "logs-..." from detection."""
    names = ["ala-alerts"]
    for o in outputs or []:
        kind, index = (o["kind"].removeprefix("out."), o["config"].get("index")) if isinstance(o, dict) else (o.type, o.index)
        if kind in ("elastic", "opensearch", "wazuh") and index:
            names.append(f"{index}-{tenant_part(tenant)}-")
    return list(dict.fromkeys(i for i in names if _SAFE_INDEX.fullmatch(i)))


_KIBANA_ALERTS = (".alerts-", ".internal.alerts-")


def alert_origin(index: str, doc: Any) -> str | None:
    """Elastic Security copies the log event into every alert it raises. Returns ``index:id`` of that event, or None
    for anything else. Only for indexes that Kibana itself writes: there, no log can fill in these fields."""
    if not index.startswith(_KIBANA_ALERTS) or not isinstance(doc, dict):
        return None
    found = doc.get("kibana.alert.ancestors") or get(doc, "kibana.alert.ancestors")
    origin = [a for a in as_list(found) if isinstance(a, dict) and a.get("depth") == 0 and a.get("type") == "event"]
    if len(origin) != 1 or not all(isinstance(origin[0].get(k), str) for k in ("index", "id")):
        return None                                # several events in one alert: keep it, it says something new
    return f"{origin[0]['index']}:{origin[0]['id']}"


class Connector:
    kind = "base"

    def __init__(self, cfg: ConnectorConfig, store, resolve=None) -> None:  # noqa: ANN001
        self.cfg = cfg
        self.store = store
        self.resolve = resolve or (lambda r: r)
        self.exclude = own_output_indexes(None, cfg.tenant)
        self.checkpoint: Any = store.get_checkpoint(cfg.id) if store else None
        self._staged: Any = None
        self.refused: dict[str, int] = {}          # reason -> records that were not logs (content is not kept)
        self.problems: list[str] = []              # what the Health page should say about this source

    def poll(self, limit: int = 1000) -> list[RawRecord]:
        raise NotImplementedError

    def refuse(self, reason: str, n: int = 1) -> None:
        self.refused[reason] = self.refused.get(reason, 0) + n

    def take_refused(self) -> dict[str, int]:
        out, self.refused = self.refused, {}
        return out

    def problem(self, text: str) -> None:
        if text not in self.problems and len(self.problems) < 50:
            self.problems.append(text)

    def take_problems(self) -> list[str]:
        out, self.problems = self.problems, []
        return out

    def commit(self) -> None:
        if self._staged is not None:
            self.checkpoint = self._staged
            if self.store:
                self.store.set_checkpoint(self.cfg.id, self.cfg.tenant, self.checkpoint)
            self._staged = None

    def rec(self, payload: Any, source_type: str | None = None, raw_id: str | None = None,
            meta: dict | None = None) -> RawRecord:
        return RawRecord(self.cfg.tenant, self.cfg.id, source_type or self.cfg.source_type or "generic", payload,
                         utcnow(), raw_id, meta or {})

    def close(self) -> None:
        pass


# --------------------------------------------------------------------------- file
def _fingerprint(path: Path, n: int) -> str:
    """Hash of the first n bytes: tells a rotated file from the one we were reading, even when the inode is
    reused or unavailable. n is stored with the checkpoint so the comparison stays valid as the file grows."""
    if n <= 0:
        return ""
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read(n)).hexdigest()[:16]
    except OSError:
        return ""


class FileConnector(Connector):
    """Tails files matching ``params.paths`` (globs). Handles rotation and gzip archives."""
    kind = "file"

    def poll(self, limit: int = 1000) -> list[RawRecord]:
        cp: dict[str, Any] = dict(self.checkpoint or {})
        out: list[RawRecord] = []
        for pattern in self.cfg.params.get("paths", []):
            base = Path(pattern)
            files = sorted(base.parent.glob(base.name)) if any(c in base.name for c in "*?[") else [base]
            for f in files:
                if len(out) >= limit or not f.is_file():
                    continue
                key = str(f)
                st = f.stat()
                state = cp.get(key, {"offset": 0, "size": 0})
                if f.suffix == ".gz":
                    if state.get("done"):
                        continue
                    skip, n, done = int(state.get("lines", 0)), 0, True
                    with gzip.open(f, "rt", encoding="utf-8", errors="replace") as fh:
                        for n, line in enumerate(fh, 1):
                            if n <= skip:
                                continue
                            if line.strip():
                                out.append(self.rec(line.rstrip("\n")[:MAX_LINE], meta={"file": key}))
                            if len(out) >= limit:
                                done = False
                                break
                    cp[key] = {"done": True} if done else {"lines": n}
                    continue
                old_len = int(state.get("fp_len", 0))
                same_file = state.get("ino", st.st_ino) == st.st_ino and (
                    old_len == 0 or _fingerprint(f, old_len) == state.get("fp"))
                fp_len = min(256, st.st_size)
                fp = _fingerprint(f, fp_len)
                # rotated (new file under the same name) or truncated (copytruncate): start from the top
                offset = state["offset"] if same_file and st.st_size >= state.get("size", 0) else 0
                if offset >= st.st_size:
                    cp[key] = {"offset": offset, "size": st.st_size, "ino": st.st_ino, "fp": fp, "fp_len": fp_len}
                    continue
                with open(f, "rb") as fh:
                    fh.seek(offset)
                    while len(out) < limit:
                        line = fh.readline(MAX_LINE + 1)
                        if not line or not line.endswith(b"\n"):
                            break  # incomplete last line: read it next time
                        offset = fh.tell()
                        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if text.strip():
                            out.append(self.rec(text, meta={"file": key}))
                cp[key] = {"offset": offset, "size": st.st_size, "ino": st.st_ino, "fp": fp, "fp_len": fp_len}
        self._staged = cp
        return out


# -------------------------------------------------------------------------- syslog
class SyslogListener(Connector):
    """UDP and TCP syslog (newline or RFC 6587 octet-counting framing). Pushes into a bounded queue."""
    kind = "syslog"

    def __init__(self, cfg: ConnectorConfig, store, resolve=None) -> None:  # noqa: ANN001
        super().__init__(cfg, store, resolve)
        self.q: queue.Queue = queue.Queue(maxsize=int(cfg.params.get("queue", 100_000)))
        self.limiter = RateLimiter(float(cfg.params.get("per_sender_per_minute", 600_000)))
        self.servers: list[socketserver.BaseServer] = []
        self.dropped = 0

    def _push(self, data: bytes, peer: str) -> None:
        if not self.limiter.allow(peer):
            self.dropped += 1
            return
        text = data[:65536].decode("utf-8", errors="replace").strip("\r\n\x00")
        if text:
            try:
                self.q.put(self.rec(text, meta={"sender_host": peer}), timeout=1)
            except queue.Full:
                self.dropped += 1  # reported in metrics; use Kafka for loss-free bursts

    def start(self) -> None:
        host = self.cfg.params.get("host", "127.0.0.1")
        listener = self

        class UDP(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                listener._push(self.request[0], self.client_address[0])

        class TCP(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                buf = b""
                self.request.settimeout(300)
                while True:
                    try:
                        chunk = self.request.recv(65536)
                    except OSError:
                        return
                    if not chunk:
                        return
                    buf += chunk
                    while buf:
                        # RFC 6587 octet counting: "<length> <PRI>..."; anything else is newline framed
                        m = re.match(rb"^(\d{1,5}) (?=<)", buf)
                        if m and int(m.group(1)) <= 65536:
                            n = int(m.group(1))
                            start = m.end()
                            if len(buf) < start + n:
                                break
                            listener._push(buf[start:start + n], self.client_address[0])
                            buf = buf[start + n:]
                        elif b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            listener._push(line, self.client_address[0])
                        else:
                            if len(buf) > MAX_LINE:
                                buf = b""
                            break

        if self.cfg.params.get("udp_port"):
            s = socketserver.ThreadingUDPServer((host, int(self.cfg.params["udp_port"])), UDP)
            self.servers.append(s)
        if self.cfg.params.get("tcp_port"):
            socketserver.ThreadingTCPServer.allow_reuse_address = True
            s2 = socketserver.ThreadingTCPServer((host, int(self.cfg.params["tcp_port"])), TCP)
            s2.daemon_threads = True
            self.servers.append(s2)
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True, name=f"ala-syslog-{self.cfg.id}").start()

    @property
    def ports(self) -> list[int]:
        return [s.server_address[1] for s in self.servers]  # type: ignore[attr-defined]

    def poll(self, limit: int = 1000) -> list[RawRecord]:
        out = []
        while len(out) < limit:
            try:
                out.append(self.q.get_nowait())
            except queue.Empty:
                break
        return out

    def close(self) -> None:
        for s in self.servers:
            s.shutdown()
            s.server_close()


# ------------------------------------------------------------------------ HTTP base
class _HTTPConnector(Connector):
    def __init__(self, cfg: ConnectorConfig, store, resolve=None, transport: httpx.BaseTransport | None = None) -> None:  # noqa: ANN001
        super().__init__(cfg, store, resolve)
        p = cfg.params
        headers: dict[str, str] = {}
        auth = None
        if p.get("api_key"):
            headers["Authorization"] = f"ApiKey {self.resolve(p['api_key'])}"
        elif p.get("token"):
            headers["Authorization"] = f"Bearer {self.resolve(p['token'])}"
        elif p.get("username"):
            auth = (p["username"], self.resolve(p.get("password")) or "")
        kw: dict[str, Any] = {"timeout": float(p.get("timeout", 60)), "headers": headers,
                              "verify": tls_context(p.get("ca_file"), p.get("verify_tls", True))}
        if auth:
            kw["auth"] = auth
        if transport:
            kw["transport"] = transport
        self.client = httpx.Client(**kw)               # httpx does not follow redirects by default
        self.url = str(p.get("url", "")).rstrip("/")

    def _search(self, path: str, **kw: Any) -> str:
        """POST to the product's one log-search endpoint and read a bounded JSON answer. Nothing else is called."""
        with self.client.stream("POST", f"{self.url}{path}", **kw) as r:
            if r.is_redirect:
                raise NotALog("the server redirected the log search; check the address")
            r.raise_for_status()
            gate.check_content_type(r.headers.get("content-type"))
            size, parts = 0, []
            for chunk in r.iter_bytes():               # after decompression, so a gzip bomb stops here too
                size += len(chunk)
                if size > gate.MAX_RESPONSE_BYTES:
                    raise NotALog("the answer is larger than any page of logs")
                parts.append(chunk)
        return b"".join(parts).decode("utf-8", "replace")

    def close(self) -> None:
        self.client.close()


class SplunkConnector(_HTTPConnector):
    """Splunk REST export API over an index-time window (late-arriving events are not missed)."""
    kind = "splunk"

    def __init__(self, cfg: ConnectorConfig, store, resolve=None, transport=None) -> None:  # noqa: ANN001
        gate.check_spl(cfg.params.get("search", "index=*"))      # a bad search is a start-up error, not a retry loop
        super().__init__(cfg, store, resolve, transport)

    def poll(self, limit: int = 5000) -> list[RawRecord]:
        p = self.cfg.params
        lag = int(p.get("lag_seconds", 60))
        now = int(time.time()) - lag
        start = int((self.checkpoint or {}).get("index_time", now - int(p.get("initial_lookback_s", 3600))))
        if now <= start:
            return []
        end = min(now, start + int(p.get("max_window_s", 900)))
        base = f"({gate.check_spl(p.get('search', 'index=*'))})"
        base += ' NOT index="ala" NOT sourcetype="ala:alert"'      # ALA's own alerts, whatever their index is called
        search = f"search {base} _index_earliest={start} _index_latest={end}"
        body = self._search("/services/search/jobs/export",
                            data={"search": search, "output_mode": "json", "count": limit})
        out: list[RawRecord] = []
        for line in body.split("\n"):
            if not line.strip():
                continue
            try:
                doc = gate.loads_bounded(line)
            except ValueError:
                self.refuse("not JSON")
                continue
            result = doc.get("result") if isinstance(doc, dict) else None
            if not result:
                continue                               # progress and message lines of the export
            try:
                ev = gate.splunk_event(result)
            except NotALog as exc:
                self.refuse(str(exc))
                continue
            if ev.get("index") == "ala" or ev.get("sourcetype") == "ala:alert":
                continue                               # even if the server ignored the filter
            out.append(self.rec(ev, "splunk", f"{ev.get('index')}:{ev['_cd']}"[:256] if ev.get("_cd") else None))
        self._staged = {"index_time": end}
        return out


class IndexerConnector(_HTTPConnector):
    """Elasticsearch / OpenSearch / Wazuh indexer with ``search_after`` paging on (time, _id)."""
    kind = "elastic"

    def __init__(self, cfg: ConnectorConfig, store, resolve=None, transport=None) -> None:  # noqa: ANN001
        gate.check_index(cfg.params.get("index", "logs-*"))
        gate.check_field(cfg.params.get("time_field", "@timestamp"))
        super().__init__(cfg, store, resolve, transport)

    def poll(self, limit: int = 5000) -> list[RawRecord]:
        p = self.cfg.params
        index = gate.check_index(p.get("index", "logs-*"))
        tfield = gate.check_field(p.get("time_field", "@timestamp"))
        cp = self.checkpoint or {}
        lag = int(p.get("lag_seconds", 30))
        upper = to_iso(datetime.fromtimestamp(time.time() - lag, timezone.utc))
        query: dict[str, Any] = {"bool": {"filter": [{"range": {tfield: {"lte": upper}}}],
                                          "must_not": [{"prefix": {"_index": i}} for i in self.exclude]}}
        if not cp.get("after"):
            query["bool"]["filter"].append({"range": {tfield: {"gte": p.get("start", "now-1h")}}})
        body: dict[str, Any] = {"size": min(limit, 10000), "query": query,
                                "sort": [{tfield: "asc"}, {"_id": "asc"} if p.get("sort_by_id", True)
                                         else {"_doc": "asc"}]}
        if cp.get("after"):
            body["search_after"] = cp["after"]
        try:
            answer = safe_loads(self._search(f"/{index}/_search", json=body), max_bytes=gate.MAX_RESPONSE_BYTES)
            hits = answer["hits"]["hits"]
            if not isinstance(hits, list):
                raise TypeError
        except (ValueError, KeyError, TypeError) as exc:
            raise exc if isinstance(exc, NotALog) else NotALog("the answer is not a search result") from exc
        hits = [h for h in hits if isinstance(h, dict)][: body["size"]]
        after = gate.check_cursor(hits[-1].get("sort")) if hits else None
        out: list[RawRecord] = []
        st = self.cfg.source_type or ("wazuh" if self.kind == "wazuh" else "ecs")
        for h in hits:
            name = str(h.get("_index") or "")
            origin = alert_origin(name, h.get("_source"))
            if (origin or name).startswith(tuple(self.exclude)):
                continue                               # ALA's own alerts, or an alert that Kibana raised about one
            try:
                gate.check_hit_index(h.get("_index"))
                ev = gate.indexer_event(h.get("_source"), tfield)
            except NotALog as exc:
                self.refuse(str(exc))
                continue
            out.append(self.rec(ev, st, (origin or f"{name}:{h.get('_id')}")[:512], {"doc": "copy" if origin else "original"}))
        if after is not None:
            self._staged = {"after": after}
        return out


class WazuhConnector(IndexerConnector):
    kind = "wazuh"

    def __init__(self, cfg: ConnectorConfig, store, resolve=None, transport=None) -> None:  # noqa: ANN001
        cfg = cfg.model_copy(update={"params": {"index": "wazuh-alerts-*", "time_field": "timestamp", **cfg.params}})
        super().__init__(cfg, store, resolve, transport)


class KafkaConnector(Connector):
    """Kafka consumer (optional ``confluent-kafka``). Offsets commit after processing (at-least-once)."""
    kind = "kafka"

    def __init__(self, cfg: ConnectorConfig, store, resolve=None) -> None:  # noqa: ANN001
        super().__init__(cfg, store, resolve)
        try:
            from confluent_kafka import Consumer
        except ImportError as exc:
            raise RuntimeError("install ai-log-analyzer[kafka] for the Kafka connector") from exc
        p = dict(cfg.params)
        conf = {"bootstrap.servers": p["bootstrap_servers"], "group.id": p.get("group_id", f"ala-{cfg.id}"),
                "enable.auto.commit": False, "auto.offset.reset": p.get("offset_reset", "earliest"),
                "security.protocol": p.get("security_protocol", "SSL")}
        for k in ("sasl.mechanism", "sasl.username", "ssl.ca.location"):
            if p.get(k):
                conf[k] = p[k]
        if p.get("sasl.password"):
            conf["sasl.password"] = self.resolve(p["sasl.password"])
        self.consumer = Consumer(conf)
        self.consumer.subscribe(p["topics"])

    def poll(self, limit: int = 1000) -> list[RawRecord]:
        msgs = self.consumer.consume(num_messages=limit, timeout=1.0)
        out = []
        for m in msgs:
            if m.error():
                continue
            out.append(self.rec(m.value().decode("utf-8", "replace"), raw_id=f"{m.topic()}:{m.partition()}:"
                                f"{m.offset()}"))
        self._staged = bool(msgs)
        return out

    def commit(self) -> None:
        if self._staged:
            self.consumer.commit(asynchronous=False)
        self._staged = None


class PcapFolderConnector(Connector):
    """Analyses completed capture files in a folder (dumpcap ring buffer or Wireshark exports)."""
    kind = "pcap"

    def poll(self, limit: int = 100000) -> list[RawRecord]:
        from ..pcap import PcapAnalyzer
        folder = Path(self.cfg.params["path"])
        done = set((self.checkpoint or {}).get("done", []))
        files = sorted([f for f in folder.glob("*") if f.suffix in (".pcap", ".pcapng", ".cap")],
                       key=lambda f: f.stat().st_mtime)
        if self.cfg.params.get("ring_buffer", True) and files:
            files = files[:-1]  # newest file is still being written
        out: list[RawRecord] = []
        for f in files:
            if f.name in done:
                continue
            analyzer = PcapAnalyzer(self.cfg.params.get("sensor", self.cfg.id))
            try:
                events = analyzer.analyze_file(f)
            except Exception as exc:  # noqa: BLE001
                log.warning("pcap %s skipped: %s", f, exc)
                events = []
            out.extend(analyzer.records(events, self.cfg.tenant, self.cfg.id))
            done.add(f.name)
            if len(out) >= limit:
                break
        self._staged = {"done": sorted(done)[-5000:]}
        return out


def build_connector(cfg: ConnectorConfig, store, resolve=None, transport=None,  # noqa: ANN001
                    outputs: list[Any] | None = None) -> Connector:
    conn = _build_connector(cfg, store, resolve, transport)
    conn.exclude = own_output_indexes(outputs, cfg.tenant)
    return conn


def _build_connector(cfg: ConnectorConfig, store, resolve=None, transport=None) -> Connector:  # noqa: ANN001
    t = cfg.type.lower()
    if t == "file":
        return FileConnector(cfg, store, resolve)
    if t == "syslog":
        return SyslogListener(cfg, store, resolve)
    if t == "splunk":
        return SplunkConnector(cfg, store, resolve, transport)
    if t in ("elastic", "opensearch"):
        return IndexerConnector(cfg, store, resolve, transport)
    if t == "wazuh":
        return WazuhConnector(cfg, store, resolve, transport)
    if t == "kafka":
        return KafkaConnector(cfg, store, resolve)
    if t == "pcap":
        return PcapFolderConnector(cfg, store, resolve)
    from ..cloud.connectors import CLOUD_CONNECTORS
    if t in CLOUD_CONNECTORS:
        return CLOUD_CONNECTORS[t](cfg, store, resolve, transport)
    raise ValueError(f"unknown connector type {cfg.type}")


class Runner:
    """Drives connectors into the engine; backpressure comes from processing each batch before the next."""

    def __init__(self, ctx: Any, connectors: list[Connector], *, checkpoint: bool = True,
                 graph_seconds: float = 10.0, snapshot_seconds: float = 300.0, integrations: bool = False) -> None:
        self.ctx = ctx
        self.connectors = connectors
        self._stop = threading.Event()
        self.checkpoint = checkpoint
        self.graph_seconds, self.snapshot_seconds = graph_seconds, snapshot_seconds
        # pull connectors that organisations define in the GUI (Integrations page), rebuilt when they change
        self.integrations = integrations and getattr(ctx, "integrations", None) is not None
        self.dynamic: dict[str, tuple[str, Connector]] = {}
        self._broken: dict[str, str] = {}          # integration connectors that cannot start -> settings digest
        self._refreshed = 0.0

    def refresh_integrations(self, force: bool = False) -> None:
        if not self.integrations:
            return
        every = float(getattr(getattr(self.ctx.settings, "integrations", None), "connector_refresh_seconds", 30.0))
        if not force and time.monotonic() - self._refreshed < every:
            return
        self._refreshed = time.monotonic()
        try:
            wanted = self.ctx.integrations.connector_configs()
            outputs = self.ctx.store.list_integrations(None, "out.")      # switched off or not: the alerts are still there
        except Exception as exc:  # noqa: BLE001 - a store hiccup must not stop the static connectors
            log.warning("cannot load integration connectors: %s", exc)
            return
        seen = set()
        for cfg, secrets in wanted:
            seen.add(cfg.id)
            digest = hashlib.sha256(json.dumps([cfg.model_dump(mode="json"), secrets], sort_keys=True,
                                               default=str).encode()).hexdigest()
            old = self.dynamic.get(cfg.id)
            if old and old[0] == digest:
                continue
            if old:
                old[1].close()
            try:
                verify = tls_context(None, cfg.params.get("verify_tls", True))
                conn = build_connector(cfg, self.ctx.store, lambda ref, s=secrets: s.get(ref, ref) if ref else ref,
                                       self.ctx.integrations.transport(verify))
            except Exception as exc:  # noqa: BLE001
                self.dynamic.pop(cfg.id, None)
                if self._broken.get(cfg.id) != digest:       # say it once per settings change, also in Health
                    self._broken[cfg.id] = digest
                    log.warning("integration connector %s cannot start: %s", cfg.id, exc)
                    why = str(exc) if isinstance(exc, NotALog) else type(exc).__name__
                    self.ctx.store.add_quarantine([{
                        "tenant_id": cfg.tenant, "source_id": cfg.id, "source_type": cfg.source_type or cfg.type,
                        "received_at": to_iso(utcnow()), "reason": f"refused to start: {why}"[:500], "raw": None}])
                continue
            self._broken.pop(cfg.id, None)
            self.dynamic[cfg.id] = (digest, conn)
            log.info("integration connector %s (%s, tenant %s) %s", cfg.id, cfg.type, cfg.tenant,
                     "updated" if old else "started")
        for cid in set(self.dynamic) - seen:
            self.dynamic.pop(cid)[1].close()
            log.info("integration connector %s stopped", cid)
        for c in [*self.connectors, *(conn for _, conn in self.dynamic.values())]:
            c.exclude = own_output_indexes([*self.ctx.settings.outputs, *(o for o in outputs if o["tenant_id"] == c.cfg.tenant)],
                                           c.cfg.tenant)

    def run_once(self, limit: int = 2000) -> int:
        total = 0
        self.refresh_integrations()
        for c in [*self.connectors, *(conn for _, conn in self.dynamic.values())]:
            try:
                records = c.poll(limit)
            except Exception as exc:  # noqa: BLE001 - one broken source must not stop the others
                log.warning("connector %s poll failed: %s", c.cfg.id, exc)
                continue
            records = self._admit(c, records)
            if records:
                self.ctx.engine.process(records)
                total += len(records)
            self._report_refused(c)
            c.commit()
        return total

    @staticmethod
    def _admit(c: Connector, records: list[RawRecord]) -> list[RawRecord]:
        """The last check before the engine, whatever the connector type."""
        if isinstance(c, PcapFolderConnector):
            return records                             # built by ALA's own packet analyser
        out = []
        for r in records:
            try:
                out.append(gate.admit(r))
            except NotALog as exc:
                c.refuse(str(exc))
        return out

    def _report_refused(self, c: Connector) -> None:
        """One Health entry per reason. The refused content itself is deliberately not kept."""
        st = c.cfg.source_type or c.kind
        problems = c.take_problems()
        if problems:                                   # each is said once, until it changes
            now = to_iso(utcnow())
            self.ctx.store.add_quarantine([{"tenant_id": c.cfg.tenant, "source_id": c.cfg.id, "source_type": st,
                                            "received_at": now, "reason": p[:500], "raw": None} for p in problems])
            self.ctx.store.bump_source_health(c.cfg.tenant, c.cfg.id, st, events_n=0, failures_n=len(problems),
                                              last_event_at=None)
        refused = c.take_refused()
        if not refused:
            return
        rows = [{"tenant_id": c.cfg.tenant, "source_id": c.cfg.id, "source_type": st, "received_at": to_iso(utcnow()),
                 "reason": f"refused {n} record(s): {why}"[:500], "raw": None} for why, n in refused.items()]
        self.ctx.store.add_quarantine(rows)
        self.ctx.store.bump_source_health(c.cfg.tenant, c.cfg.id, st, events_n=0, failures_n=sum(refused.values()),
                                          last_event_at=None)
        log.warning("connector %s: %s", c.cfg.id, "; ".join(r["reason"] for r in rows))

    def run_forever(self, interval: float = 2.0) -> None:
        for c in self.connectors:
            if isinstance(c, SyslogListener):
                c.start()
        last_graph = last_snap = time.monotonic()
        while not self._stop.is_set():
            if self.run_once() == 0:
                self._stop.wait(interval)
            now = time.monotonic()
            if self.checkpoint and now - last_graph >= self.graph_seconds:
                snap = now - last_snap >= self.snapshot_seconds
                self.ctx.engine.checkpoint(snapshot=snap)
                last_graph = now
                if snap:
                    last_snap = now
        self.ctx.engine.flush()
        for _, conn in self.dynamic.values():
            conn.close()

    def stop(self) -> None:
        self._stop.set()
