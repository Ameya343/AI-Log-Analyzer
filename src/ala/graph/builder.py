"""Turns events and detections into entity nodes and relationship edges.

Deltas are aggregated in memory and flushed in batches, so building the graph costs a few
dictionary updates per event even at high ingest rates.
"""
from __future__ import annotations

import threading
from typing import Any

from ..cloud.actions import CLOUD_PRODUCTS
from ..enrich.assets import canonical_host
from ..schema.event import as_list, get
from ..util.net import is_internal
from ..util.text import base_domain


def node_key(etype: str, value: Any) -> str:
    return f"{etype}:{str(value).lower()}"


class GraphBuilder:
    def __init__(self, store, *, host_for_ip=None, flush_every: int = 5000) -> None:  # noqa: ANN001
        self.store = store
        self.host_for_ip = host_for_ip or (lambda ip: None)
        self.flush_every = flush_every
        self._nodes: dict[tuple[str, str], dict[str, Any]] = {}
        self._edges: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._pending = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------- recording
    def _node(self, tenant: str, etype: str, value: Any, ts: str, attrs: dict | None = None) -> str | None:
        if value in (None, "", "-"):
            return None
        key = node_key(etype, value)
        n = self._nodes.get((tenant, key))
        if n is None:
            n = self._nodes[(tenant, key)] = {"key": key, "type": etype, "value": str(value), "first_seen": ts,
                                              "last_seen": ts, "count": 0, "attrs": {}}
        n["count"] += 1
        n["last_seen"] = max(n["last_seen"], ts)
        n["first_seen"] = min(n["first_seen"], ts)
        if attrs:
            n["attrs"].update(attrs)
        return key

    def _edge(self, tenant: str, src: str | None, dst: str | None, rel: str, ts: str, attrs: dict | None = None) -> None:
        if not src or not dst or src == dst:
            return
        e = self._edges.get((tenant, src, dst, rel))
        if e is None:
            e = self._edges[(tenant, src, dst, rel)] = {"src": src, "dst": dst, "relation": rel, "first_seen": ts,
                                                        "last_seen": ts, "count": 0, "attrs": {}}
        e["count"] += 1
        e["last_seen"] = max(e["last_seen"], ts)
        for k, v in (attrs or {}).items():
            if k.endswith("bytes"):
                e["attrs"][k] = e["attrs"].get(k, 0) + (v or 0)
            elif k == "ports":
                ports = e["attrs"].setdefault("ports", [])
                for p in v:
                    if p not in ports and len(ports) < 20:
                        ports.append(p)
            else:
                e["attrs"][k] = v

    def _ip_node(self, tenant: str, ip: Any, ts: str) -> str | None:
        if not ip:
            return None
        host = self.host_for_ip(str(ip))
        if host:
            return self._node(tenant, "host", host, ts, {"ip": str(ip)})
        return self._node(tenant, "ip", ip, ts, {"internal": is_internal(ip)})

    def observe(self, events: list[dict]) -> None:
        with self._lock:
            for ev in events:
                try:
                    self._observe(ev)
                except (TypeError, ValueError):
                    continue
            if self._pending >= self.flush_every:
                self._flush_locked()

    def _observe(self, ev: dict) -> None:
        tenant = get(ev, "ala.tenant", "default")
        ts = ev.get("@timestamp")
        cats = as_list(get(ev, "event.category"))
        host = canonical_host(get(ev, "host.name"))
        host_k = self._node(tenant, "host", host, ts, {"os": get(ev, "host.os.type")} if host else None) if host \
            else None
        user = get(ev, "ala.user.canonical")
        user_k = self._node(tenant, "user", user, ts, {"privileged": bool(get(ev, "ala.user.privileged"))}) \
            if user and not get(ev, "ala.user.noisy") else None
        src, dst = get(ev, "source.ip"), get(ev, "destination.ip")
        outcome = get(ev, "event.outcome")
        self._pending += 1
        if "authentication" in cats and user_k:
            target = host_k or (self._node(tenant, "cloud", get(ev, "cloud.provider"), ts)
                                if get(ev, "cloud.provider") else None)
            self._edge(tenant, user_k, target, "logon" if outcome == "success" else "logon_failed", ts,
                       {"logon_type": get(ev, "winlog.logon.type")})
            if src and not str(src).startswith("127."):
                src_k = self._ip_node(tenant, src, ts)
                self._edge(tenant, src_k, user_k, "auth_from" if outcome == "success" else "auth_failed_from", ts,
                           {"country": get(ev, "source.geo.country_iso_code")})
        if get(ev, "dns.question.name"):
            client = host_k if get(ev, "ala.category") == "dns_query" else self._ip_node(tenant, src, ts)
            dom = get(ev, "dns.question.registered_domain") or base_domain(get(ev, "dns.question.name"))
            dom_k = self._node(tenant, "domain", dom, ts)
            self._edge(tenant, client, dom_k, "resolves", ts)
            for ip in as_list(get(ev, "dns.resolved_ip"))[:4]:
                self._edge(tenant, dom_k, self._ip_node(tenant, ip, ts), "resolves_to", ts)
        elif "network" in cats and src and dst:
            s_k = self._ip_node(tenant, src, ts)
            d_k = self._ip_node(tenant, dst, ts)
            port = get(ev, "destination.port")
            denied = "denied" in as_list(get(ev, "event.type"))
            self._edge(tenant, s_k, d_k, "blocked" if denied else "connects", ts,
                       {"ports": [port] if port else [], "out_bytes": get(ev, "source.bytes") or 0,
                        "protocol": get(ev, "network.protocol")})
            sni = get(ev, "tls.client.server_name") or get(ev, "url.domain")
            if sni:
                self._edge(tenant, d_k, self._node(tenant, "domain", base_domain(sni), ts), "serves", ts)
            obs = get(ev, "observer.hostname") or get(ev, "observer.name")
            if get(ev, "event.kind") == "alert" and obs:
                sensor = self._node(tenant, "sensor", obs, ts, {"product": get(ev, "observer.product")})
                self._edge(tenant, sensor, s_k, "alerted_on", ts, {"signature": get(ev, "rule.name")})
        if "process" in cats and host_k:
            pid = get(ev, "process.entity_id") or (f"{get(ev, 'process.pid')}" if get(ev, "process.pid") else None)
            exe = get(ev, "process.name") or str(get(ev, "process.executable") or "").split("\\")[-1].split("/")[-1]
            if pid and exe:
                p_k = self._node(tenant, "process", f"{host}|{pid}", ts, {"name": exe,
                                                                         "command_line": str(get(
                                                                             ev, "process.command_line") or "")[:200]})
                self._edge(tenant, p_k, host_k, "runs_on", ts)
                if user_k:
                    self._edge(tenant, user_k, p_k, "executed", ts)
                ppid = get(ev, "process.parent.entity_id") or (f"{get(ev, 'process.parent.pid')}"
                                                                if get(ev, "process.parent.pid") else None)
                pexe = str(get(ev, "process.parent.executable") or "").split("\\")[-1].split("/")[-1]
                if ppid and pexe:
                    pp_k = self._node(tenant, "process", f"{host}|{ppid}", ts, {"name": pexe})
                    self._edge(tenant, pp_k, p_k, "spawned", ts)
        if get(ev, "ala.product") in CLOUD_PRODUCTS and user_k:
            acct = get(ev, "cloud.account.id") or get(ev, "cloud.project.id") or get(ev, "orchestrator.namespace") \
                or get(ev, "ala.product")
            c_k = self._node(tenant, "cloud", f"{get(ev, 'ala.product')}:{acct}", ts)
            self._edge(tenant, user_k, c_k, "api", ts, {"last_action": get(ev, "event.action")})
            if src:
                self._edge(tenant, self._ip_node(tenant, src, ts), user_k, "api_from", ts)

    def observe_detections(self, detections: list[Any]) -> None:
        with self._lock:
            for d in detections:
                ts = d.last_seen
                for etype in ("host", "user", "ip", "domain", "cloud_identity"):
                    for v in d.entities.get(etype, [])[:20]:
                        key = node_key(etype, v)
                        n = self._nodes.get((d.tenant, key))
                        if n is None:
                            n = self._nodes[(d.tenant, key)] = {"key": key, "type": etype, "value": str(v),
                                                                "first_seen": ts, "last_seen": ts, "count": 0,
                                                                "attrs": {}}
                        n["risk"] = max(int(n.get("risk", 0)), int(d.score))
                        n["risk_mode"] = "max"
                        alerts = n["attrs"].setdefault("alerts", [])
                        if d.id not in alerts and len(alerts) < 20:
                            alerts.append(d.id)
                        n["attrs"]["incident"] = d.incident_id
                        techs = n["attrs"].setdefault("techniques", [])
                        for t in d.techniques:
                            if t not in techs and len(techs) < 20:
                                techs.append(t)
                self._pending += 1
            self._flush_locked()

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        by_tenant_nodes: dict[str, list[dict]] = {}
        for (tenant, _), n in self._nodes.items():
            by_tenant_nodes.setdefault(tenant, []).append(n)
        by_tenant_edges: dict[str, list[dict]] = {}
        for (tenant, *_), e in self._edges.items():
            by_tenant_edges.setdefault(tenant, []).append(e)
        for tenant, rows in by_tenant_nodes.items():
            self.store.upsert_entities(tenant, rows)
        for tenant, rows in by_tenant_edges.items():
            self.store.upsert_edges(tenant, rows)
        self._nodes.clear()
        self._edges.clear()
        self._pending = 0
