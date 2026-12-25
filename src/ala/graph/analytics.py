"""Graph analytics for analysts: risk propagation, attack paths, novel relationships, subgraphs.

* **Risk propagation** (personalised PageRank seeded by detection scores) shows what else is
  close to compromised entities.
* **Attack paths** find observed routes (logons, admin-port connections) from a suspicious
  entity to critical assets: the "blast radius".
* **Novel edges** are relationships first seen recently between entities that are not new
  themselves: a workstation talking to a server it never talked to before.
* Each node and edge is classified ``alerted`` / ``at-risk`` / ``novel`` / ``baseline`` so the
  view shows what is normal as well as what is suspicious.
"""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from typing import Any

from ..enrich.assets import canonical_host
from ..util.timeutil import parse_time, to_iso, utcnow
from .builder import node_key

WEB_CLIENTS = 30          # addresses with alerts whose web requests are looked up for one picture
ADMIN_RELATIONS = {"logon", "connects", "spawned", "executed", "api", "auth_from"}
ADMIN_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}


def _adjacency(edges: list[dict]) -> dict[str, list[tuple[str, dict]]]:
    adj: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for e in edges:
        adj[e["src"]].append((e["dst"], e))
        adj[e["dst"]].append((e["src"], e))
    return adj


def risk_propagation(nodes: dict[str, dict], edges: list[dict], damping: float = 0.6,
                     iterations: int = 25) -> dict[str, float]:
    seeds = {k: float(n.get("risk") or 0) for k, n in nodes.items() if (n.get("risk") or 0) > 0}
    if not seeds:
        return {}
    total = sum(seeds.values())
    p = {k: v / total for k, v in seeds.items()}
    adj = _adjacency(edges)
    deg = {k: len(v) for k, v in adj.items()}
    r = dict(p)
    for _ in range(iterations):
        nxt: dict[str, float] = defaultdict(float)
        for k, v in p.items():
            nxt[k] += (1 - damping) * v
        for k, val in r.items():
            if not deg.get(k):
                nxt[k] += damping * val
                continue
            share = damping * val / deg[k]
            for nb, _ in adj[k]:
                nxt[nb] += share
        r = nxt
    peak = max(seeds.values())
    top = max(r.values()) or 1.0
    return {k: round(min(peak, v / top * peak), 1) for k, v in r.items()}


def attack_paths(edges: list[dict], source: str, targets: set[str], max_depth: int = 4, limit: int = 5) -> list[list]:
    adj: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for e in edges:
        if e["relation"] in ADMIN_RELATIONS:
            ports = set((e.get("attrs") or {}).get("ports") or [])
            if e["relation"] == "connects" and ports and not ports & ADMIN_PORTS:
                continue
            adj[e["src"]].append((e["dst"], e))
            if e["relation"] in ("logon", "auth_from", "api"):
                adj[e["dst"]].append((e["src"], e))
    paths: list[list] = []
    queue: deque = deque([[source]])
    seen_paths = 0
    while queue and len(paths) < limit and seen_paths < 20000:
        path = queue.popleft()
        seen_paths += 1
        node = path[-1]
        if node in targets and len(path) > 1:
            paths.append(path)
            continue
        if len(path) > max_depth:
            continue
        for nb, _ in adj.get(node, []):
            if nb not in path:
                queue.append(path + [nb])
    return paths


def classify(nodes: dict[str, dict], edges: list[dict], propagated: dict[str, float],
             novel_window_hours: int = 24) -> None:
    horizon = to_iso(utcnow() - timedelta(hours=novel_window_hours))
    newest = max((e["last_seen"] for e in edges), default=None)
    if newest:
        horizon = min(horizon, to_iso(parse_time(newest) - timedelta(hours=novel_window_hours)))
    for k, n in nodes.items():
        own = float(n.get("risk") or 0)
        prop = float(propagated.get(k, 0))
        n["propagated_risk"] = prop
        if own >= 40:
            n["status"] = "alerted"
        elif prop >= 30:
            n["status"] = "at-risk"
        elif n.get("first_seen", "") >= horizon:
            n["status"] = "new"
        else:
            n["status"] = "baseline"
    for e in edges:
        s, d = nodes.get(e["src"], {}), nodes.get(e["dst"], {})
        if s.get("status") == "alerted" and d.get("status") == "alerted":
            e["status"] = "alerted"
        elif e["first_seen"] >= horizon and s.get("first_seen", "") < horizon and d.get("first_seen", "") < horizon:
            e["status"] = "novel"
        elif e.get("count", 0) >= 5 and e["first_seen"] < horizon:
            e["status"] = "baseline"
        else:
            e["status"] = "observed"


def subgraph(nodes: dict[str, dict], edges: list[dict], centers: list[str], depth: int = 2,
             max_nodes: int = 400) -> tuple[dict[str, dict], list[dict]]:
    adj = _adjacency(edges)
    keep = set(c for c in centers if c in nodes)
    frontier = list(keep)
    for _ in range(depth):
        nxt = []
        for k in frontier:
            for nb, _ in sorted(adj.get(k, []), key=lambda p: -(nodes.get(p[0], {}).get("risk") or 0)):
                if nb not in keep and len(keep) < max_nodes:
                    keep.add(nb)
                    nxt.append(nb)
        frontier = nxt
    sub_nodes = {k: nodes[k] for k in keep if k in nodes}
    sub_edges = [e for e in edges if e["src"] in sub_nodes and e["dst"] in sub_nodes]
    return sub_nodes, sub_edges


def add_web_requests(store, tenant: str, nodes: dict[str, dict], edges: list[dict], *, first: Any = (),  # noqa: ANN001
                     since: str | None = None, host_for_ip: Any = None) -> set[str]:
    """Adds the web servers that the addresses with alerts sent requests to, the addresses in ``first`` before others.

    Requests are not kept as relationships, because a public site would get one for every visitor. They are counted
    from the stored events, only for addresses with alerts. Returns the entities whose web requests are in an alert."""
    clients = sorted((n for n in nodes.values() if n["type"] == "ip" and n["risk"] > 0),
                     key=lambda n: (n["key"] not in first, -n["risk"], n["key"]))[:WEB_CLIENTS]
    for n in clients:
        found: dict[str, dict] = {}
        rows, more = store.web_requests(tenant, n["value"], since)
        for r in rows:
            host = canonical_host(r["host"]) or (host_for_ip(r["dst_ip"]) if host_for_ip and r["dst_ip"] else None)
            kind, name = ("host", host) if host else ("ip", r["dst_ip"]) if r["dst_ip"] else ("web_server", r["source_id"])
            key = node_key(kind, name)
            if not name or key == n["key"]:
                continue
            # when the server itself was first seen is not known here, so nothing is claimed about it
            nodes.setdefault(key, {"key": key, "type": kind, "value": name, "first_seen": "", "last_seen": r["last_seen"],
                                   "count": 0, "risk": 0, "attrs": {}})
            e = found.setdefault(key, {"src": n["key"], "dst": key, "relation": "web_request", "first_seen": r["first_seen"],
                                       "last_seen": r["last_seen"], "count": 0, "attrs": {"or_more": True} if more else {}})
            e.update(count=e["count"] + r["count"], first_seen=min(e["first_seen"], r["first_seen"]),
                     last_seen=max(e["last_seen"], r["last_seen"]))
        edges.extend(found.values())
    alerts = {a for n in clients for a in (n["attrs"].get("alerts") or [])[-5:]}
    return {node_key("ip", e.get("src_ip")) for d in store.get_detections(tenant, alerts) for e in d.evidence
            if "web" in (e.get("category") or [])}


def graph_view(store, tenant: str, *, center: list[str] | None = None, depth: int = 2, since: str | None = None,
               critical_hosts: set[str] | None = None, max_nodes: int = 400, host_for_ip: Any = None) -> dict[str, Any]:  # noqa: ANN001
    ent_rows, edge_rows = store.graph_snapshot(tenant, since=since, include=center or ())
    nodes = {r["key"]: {"key": r["key"], "type": r["type"], "value": r["value"], "first_seen": r["first_seen"],
                        "last_seen": r["last_seen"], "count": r["count"], "risk": r["risk"] or 0,
                        "attrs": r["attrs"] or {}} for r in ent_rows}
    edges = [{"src": e["src"], "dst": e["dst"], "relation": e["relation"], "first_seen": e["first_seen"],
              "last_seen": e["last_seen"], "count": e["count"], "attrs": e["attrs"] or {}} for e in edge_rows]
    attackers = add_web_requests(store, tenant, nodes, edges, first=set(center or ()), since=since, host_for_ip=host_for_ip)
    propagated = risk_propagation(nodes, edges)
    classify(nodes, edges, propagated)
    for e in edges:
        if e["relation"] == "web_request":
            e["status"] = "alerted" if e["src"] in attackers else "observed"
            if e["src"] in attackers and nodes[e["dst"]]["status"] != "alerted":
                nodes[e["dst"]]["status"] = "at-risk"                       # the server that the alert is about
    if center:
        nodes, edges = subgraph(nodes, edges, center, depth, max_nodes)
    elif len(nodes) > max_nodes:
        ranked = sorted(nodes.values(), key=lambda n: (-(max(n.get("risk") or 0, n.get("propagated_risk") or 0)),
                                                       -n.get("count", 0)))
        keep = {n["key"] for n in ranked[:max_nodes]}
        nodes = {k: v for k, v in nodes.items() if k in keep}
        edges = [e for e in edges if e["src"] in keep and e["dst"] in keep]
    paths: list[list] = []
    if critical_hosts:
        targets = {f"host:{h}" for h in critical_hosts}
        # incident view: from the incident's entities; overview: from the riskiest alerted entities
        sources = list(center or [])
        if not sources:
            alerted = sorted((n for n in nodes.values() if n.get("status") == "alerted"),
                             key=lambda n: -(n.get("risk") or 0))
            sources = [n["key"] for n in alerted[:5]]
        seen: set[tuple] = set()
        for c in sources:
            for path in attack_paths(edges, c, targets):
                key = tuple(path)
                if key not in seen:
                    seen.add(key)
                    paths.append(path)
        risk = {k: max(n.get("risk") or 0, n.get("propagated_risk") or 0) for k, n in nodes.items()}
        paths.sort(key=lambda p: (len(p), -sum(risk.get(k, 0) for k in p)))
    stats = {"nodes": len(nodes), "edges": len(edges),
             "alerted": sum(1 for n in nodes.values() if n.get("status") == "alerted"),
             "at_risk": sum(1 for n in nodes.values() if n.get("status") == "at-risk"),
             "novel_edges": sum(1 for e in edges if e.get("status") == "novel"),
             "baseline_edges": sum(1 for e in edges if e.get("status") == "baseline")}
    return {"nodes": list(nodes.values()), "edges": edges, "attack_paths": paths[:10], "stats": stats}
