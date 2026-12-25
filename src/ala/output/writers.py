"""SIEM writers with retries, backoff and a disk spool (no alert lost during an outage).

* Splunk: HTTP Event Collector (``/services/collector/event``), sourcetype ``ala:alert``
* Elastic / OpenSearch / Wazuh indexer: ``_bulk`` with the alert ID as ``_id`` (idempotent)
* Wazuh manager: RFC 5424 syslog line the shipped decoder understands
* Webhook: JSON body signed with HMAC-SHA256 (``X-ALA-Signature``)
* File: NDJSON (stand-alone mode, demos, dead letters)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Protocol

import httpx

from ..config import ConfigError, need_file
from ..security.netguard import pinned_transport, validate_outbound_url
from ..security.sanitize import syslog_param
from ..util.jsonutil import dumps
from .alerts import doc_id, epoch

log = logging.getLogger("ala.output")


class WriteError(RuntimeError):
    pass


def tls_context(ca_file: str | None = None, verify: bool = True) -> ssl.SSLContext | bool:
    if not verify:
        return False
    if ca_file:
        need_file("ca_file", ca_file)
    try:
        ctx = ssl.create_default_context(cafile=ca_file)
    except ssl.SSLError as exc:
        raise ConfigError(f"ca_file: {ca_file} holds no certificate that can be read") from exc
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def tenant_part(tenant: str) -> str:
    """The organisation in an index name."""
    return "".join(ch for ch in tenant.lower() if ch.isalnum() or ch in "-_") or "default"


class AlertWriter(Protocol):
    name: str

    def write(self, docs: list[dict[str, Any]]) -> None: ...


class _HTTPWriter:
    def __init__(self, name: str, url: str, *, verify: bool = True, ca_file: str | None = None,
                 headers: dict[str, str] | None = None, timeout: float = 15.0,
                 transport: httpx.BaseTransport | None = None, auth: tuple[str, str] | None = None) -> None:
        self.name = name
        self.url = url.rstrip("/")
        kw: dict[str, Any] = {"timeout": timeout, "headers": headers or {}, "verify": tls_context(ca_file, verify)}
        if transport is not None:
            kw["transport"] = transport
        if auth:
            kw["auth"] = auth
        self.client = httpx.Client(**kw)


class SplunkHECWriter(_HTTPWriter):
    def __init__(self, name: str, url: str, token: str, index: str = "ala", **kw: Any) -> None:
        super().__init__(name, url, headers={"Authorization": f"Splunk {token}"}, **kw)
        self.index = index

    def write(self, docs: list[dict[str, Any]]) -> None:
        body = "\n".join(json.dumps({"time": epoch(d), "host": (d.get("host") or {}).get("name", "ala"),
                                     "source": "ala", "sourcetype": "ala:alert", "index": self.index,
                                     "fields": {"ala_id": doc_id(d), "ala_tenant": d["ala"]["tenant"]},
                                     "event": d}, default=str) for d in docs)
        r = self.client.post(f"{self.url}/services/collector/event", content=body)
        if r.status_code >= 300:
            raise WriteError(f"Splunk HEC {r.status_code}: {r.text[:200]}")
        try:
            if r.json().get("code", 0) != 0:
                raise WriteError(f"Splunk HEC error: {r.text[:200]}")
        except ValueError:
            pass


class BulkWriter(_HTTPWriter):
    """Elasticsearch, OpenSearch and the Wazuh indexer share the _bulk API."""

    def __init__(self, name: str, url: str, index_prefix: str = "ala-alerts", *, api_key: str | None = None,
                 **kw: Any) -> None:
        headers = {"Content-Type": "application/x-ndjson"}
        if api_key:
            headers["Authorization"] = f"ApiKey {api_key}"
        super().__init__(name, url, headers=headers, **kw)
        self.index_prefix = index_prefix

    def index_for(self, d: dict[str, Any]) -> str:
        """``<prefix>-<tenant>-<yyyy.mm>`` by creation month: lifecycle policies can expire old months,
        and later updates of an alert land in the same index (same ``_id``), so nothing duplicates."""
        tenant = tenant_part(d["ala"]["tenant"])
        created = str((d.get("event") or {}).get("created") or d.get("@timestamp") or "")
        month = f"{created[:4]}.{created[5:7]}" if len(created) >= 7 and created[4] == "-" else "undated"
        return f"{self.index_prefix}-{tenant}-{month}"

    def write(self, docs: list[dict[str, Any]]) -> None:
        lines = []
        for d in docs:
            lines.append(json.dumps({"index": {"_index": self.index_for(d), "_id": doc_id(d)}}))
            lines.append(json.dumps(d, default=str))
        r = self.client.post(f"{self.url}/_bulk", content="\n".join(lines) + "\n")
        if r.status_code >= 300:
            raise WriteError(f"bulk {r.status_code}: {r.text[:200]}")
        body = r.json()
        if body.get("errors"):
            failed = [i for i in body.get("items", []) if (i.get("index") or {}).get("status", 200) >= 300]
            if failed:
                raise WriteError(f"bulk had {len(failed)} failed items: {json.dumps(failed[0])[:200]}")


class WazuhSyslogWriter:
    """Sends a compact alert line to the Wazuh manager's remote syslog listener."""

    def __init__(self, name: str, host: str, port: int = 514, protocol: str = "udp") -> None:
        self.name = name
        self.host, self.port, self.protocol = host, port, protocol

    @staticmethod
    def format(d: dict[str, Any]) -> bytes:
        a = d["ala"]
        compact = {"id": doc_id(d), "tenant": a["tenant"], "type": a["type"], "score": a["score"],
                   "severity": a["severity"], "title": d["rule"]["name"],
                   "techniques": d["threat"]["technique"]["id"], "summary": (a.get("explanation") or {}).get(
                       "summary", d.get("message", ""))[:400], "incident": a.get("incident_id")}
        sd = (f'[ala@32473 id="{syslog_param(compact["id"])}" score="{compact["score"]}" '
              f'severity="{compact["severity"]}"]')
        line = f"<{13 * 8 + 4}>1 {d['@timestamp']} ala ala - alert {sd} ala_alert: {dumps(compact)}"
        return line.encode("utf-8")

    def write(self, docs: list[dict[str, Any]]) -> None:
        if self.protocol == "tcp":
            # newline framing: Wazuh remoted (and rsyslog / syslog-ng) split TCP syslog on LF; the
            # message is one line of JSON, so a newline can never occur inside it
            with socket.create_connection((self.host, self.port), timeout=10) as s:
                for d in docs:
                    s.sendall(self.format(d) + b"\n")
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for d in docs:
                    s.sendto(self.format(d)[:8192], (self.host, self.port))


class WebhookWriter(_HTTPWriter):
    def __init__(self, name: str, url: str, secret: str | None = None, *, allow_private: bool = False,
                 **kw: Any) -> None:
        validate_outbound_url(url, allow_private=allow_private)  # also with a custom transport
        if kw.get("transport") is None:   # every connection re-checked against the resolved address
            kw["transport"] = pinned_transport(allow_private=allow_private,
                                               verify=tls_context(kw.get("ca_file"), kw.get("verify", True)))
        super().__init__(name, url, headers={"Content-Type": "application/json"}, **kw)
        self.secret = secret.encode() if secret else None

    def write(self, docs: list[dict[str, Any]]) -> None:
        body = dumps({"alerts": docs}).encode()
        headers = {}
        if self.secret:
            ts = str(int(time.time()))
            sig = hmac.new(self.secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            headers = {"X-ALA-Timestamp": ts, "X-ALA-Signature": f"sha256={sig}"}
        r = self.client.post(self.url, content=body, headers=headers)
        if r.status_code >= 300:
            raise WriteError(f"webhook {r.status_code}")


class FileWriter:
    def __init__(self, name: str, path: str | Path) -> None:
        self.name = name
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, docs: list[dict[str, Any]]) -> None:
        with self._lock, open(self.path, "a", encoding="utf-8") as fh:
            for d in docs:
                fh.write(dumps(d) + "\n")


class WriterPool:
    """Background delivery with retries; failed batches go to a spool and are retried later."""

    def __init__(self, writers: list[Any], spool_dir: str | Path, *, max_attempts: int = 5, batch: int = 200,
                 backoff: float = 0.5, synchronous: bool = False) -> None:
        self.writers = writers
        self.spool_dir = Path(spool_dir)
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self.max_attempts = max_attempts
        self.batch = batch
        self.backoff = backoff
        self.synchronous = synchronous
        self.stats = {w.name: {"sent": 0, "failed_batches": 0, "spooled": 0} for w in writers}
        self._queues: dict[str, queue.Queue] = {w.name: queue.Queue(maxsize=50_000) for w in writers}
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        if not synchronous:
            for w in writers:
                t = threading.Thread(target=self._run, args=(w,), daemon=True, name=f"ala-writer-{w.name}")
                t.start()
                self._threads.append(t)

    def submit(self, docs: list[dict[str, Any]]) -> None:
        if not docs:
            return
        for w in self.writers:
            mine = docs
            allowed = getattr(w, "tenants", None)
            if allowed is not None:    # outputs[].tenants: never send one organisation's alerts to another's SIEM
                mine = [d for d in docs if (d.get("ala") or {}).get("tenant") in allowed]
                if not mine:
                    continue
            if self.synchronous:
                self._deliver(w, mine)
                continue
            q = self._queues[w.name]
            for d in mine:
                try:
                    q.put(d, timeout=5)
                except queue.Full:  # backpressure exhausted: never drop, spool instead
                    self._spool(w, [d])

    def _deliver(self, w: Any, docs: list[dict[str, Any]]) -> bool:
        delay = self.backoff
        for attempt in range(1, self.max_attempts + 1):
            try:
                w.write(docs)
                self.stats[w.name]["sent"] += len(docs)
                return True
            except Exception as exc:  # noqa: BLE001
                log.warning("writer %s attempt %d failed: %s", w.name, attempt, exc)
                if attempt < self.max_attempts and not self._stop.is_set():
                    time.sleep(min(delay, 30))
                    delay *= 2
        self.stats[w.name]["failed_batches"] += 1
        self._spool(w, docs)
        return False

    def _spool(self, w: Any, docs: list[dict[str, Any]]) -> None:
        path = self.spool_dir / f"{w.name}.ndjson"
        with open(path, "a", encoding="utf-8") as fh:
            for d in docs:
                fh.write(dumps(d) + "\n")
        self.stats[w.name]["spooled"] += len(docs)

    def replay_spool(self) -> int:
        """Retry spooled alerts (called periodically by pipeline.maintenance). Never loses a document:
        leftovers of an interrupted replay are merged, failures go back to the spool."""
        sent = 0
        for w in self.writers:
            path = self.spool_dir / f"{w.name}.ndjson"
            tmp = path.with_suffix(".replaying")
            if path.exists():
                if tmp.exists():   # an earlier replay was interrupted: merge, never overwrite
                    grab = path.with_suffix(f".{os.getpid()}.grab")
                    path.replace(grab)
                    with open(tmp, "a", encoding="utf-8") as out:
                        out.write(grab.read_text(encoding="utf-8"))
                    grab.unlink()
                else:
                    path.replace(tmp)
            if not tmp.exists():
                continue
            docs = []
            for line in tmp.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    docs.append(json.loads(line))
                except ValueError:   # a torn write from a crash: keep it aside for inspection
                    with open(self.spool_dir / f"{w.name}.corrupt", "a", encoding="utf-8") as bad:
                        bad.write(line + "\n")
            ok = True
            for i in range(0, len(docs), self.batch):
                chunk = docs[i:i + self.batch]
                if not ok:
                    self._spool(w, chunk)
                    continue
                try:
                    w.write(chunk)
                    sent += len(chunk)
                    self.stats[w.name]["sent"] += len(chunk)
                except Exception:  # noqa: BLE001
                    ok = False
                    self._spool(w, chunk)
            tmp.unlink(missing_ok=True)
        return sent

    def _run(self, w: Any) -> None:
        q = self._queues[w.name]
        while not self._stop.is_set():
            try:
                first = q.get(timeout=0.5)
            except queue.Empty:
                continue
            docs = [first]
            while len(docs) < self.batch:
                try:
                    docs.append(q.get_nowait())
                except queue.Empty:
                    break
            self._deliver(w, docs)
            for _ in docs:
                q.task_done()

    def drain(self, timeout: float = 30.0) -> None:
        if self.synchronous:
            return
        deadline = time.monotonic() + timeout
        for q in self._queues.values():
            while q.unfinished_tasks and time.monotonic() < deadline:
                time.sleep(0.05)

    def close(self) -> None:
        self.drain()
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2)


def build_writers(outputs: list[Any], resolve, data_dir: str | Path, *, allow_private_webhooks: bool = False,
                  transport: httpx.BaseTransport | None = None) -> list[Any]:  # noqa: ANN001
    writers: list[Any] = []
    for o in outputs:
        token = resolve(o.token) if o.token else None
        pw = resolve(o.password) if o.password else None
        auth = (o.username, pw) if o.username and pw else None
        common = {"verify": o.verify_tls, "ca_file": o.ca_file, "transport": transport}
        if o.type == "splunk_hec":
            writers.append(SplunkHECWriter(o.name, o.url, token or "", index=o.index or "ala", **common))
        elif o.type in ("elastic", "opensearch"):
            writers.append(BulkWriter(o.name, o.url, o.index or "ala-alerts", api_key=token, auth=auth, **common))
        elif o.type == "wazuh":
            if o.url:
                writers.append(BulkWriter(o.name, o.url, o.index or "ala-alerts", auth=auth, **common))
            if o.options.get("syslog_host"):
                writers.append(WazuhSyslogWriter(f"{o.name}-syslog", o.options["syslog_host"],
                                                 int(o.options.get("syslog_port", 514)),
                                                 o.options.get("syslog_protocol", "udp")))
        elif o.type == "webhook":
            writers.append(WebhookWriter(o.name, o.url, token, allow_private=allow_private_webhooks, **common))
        elif o.type == "file":
            writers.append(FileWriter(o.name, o.options.get("path") or Path(data_dir) / "alerts.ndjson"))
    for w in writers:
        o = next((x for x in outputs if w.name in (x.name, f"{x.name}-syslog")), None)
        w.tenants = frozenset(o.tenants) if o is not None and o.tenants is not None else None
    return writers
