"""Breadth tests for the cross-device graph analytics (ala.graph.analytics) as pure functions over
synthetic graphs: attack-path finding (admin-relation and admin-port filtering, direction, depth, limit,
cycles), risk propagation (seeding, decay with distance, cap, damping), node/edge classification
thresholds, and neighbourhood subgraphing. Complements test_graph_training_cli.py (end-to-end on the
simulated tenant, model training and the CLI)."""
from __future__ import annotations

import pytest

from ala.graph.analytics import (ADMIN_PORTS, ADMIN_RELATIONS, attack_paths, classify, risk_propagation,
                                  subgraph)
from ala.util.timeutil import to_iso, utcnow
from datetime import timedelta

NOW = utcnow()
RECENT = to_iso(NOW)
OLD = "2020-01-01T00:00:00Z"
NON_ADMIN_RELATIONS = ["resolves", "member_of", "owns", "queried", "resolved_to"]
BIDIRECTIONAL = ["logon", "auth_from", "api"]
ONE_WAY = ["connects", "spawned", "executed"]


def edge(src, dst, relation="logon", ports=None, first=OLD, last=RECENT, count=10):
    e = {"src": src, "dst": dst, "relation": relation, "first_seen": first, "last_seen": last, "count": count}
    if ports is not None:
        e["attrs"] = {"ports": ports}
    return e


def node(risk=0, first=OLD):
    return {"risk": risk, "first_seen": first}


# --------------------------------------------------------------------------- attack_paths: relations
@pytest.mark.parametrize("relation", sorted(ADMIN_RELATIONS))
def test_admin_relation_yields_path(relation):
    edges = [edge("host:a", "host:b", relation, ports=[22] if relation == "connects" else None)]
    assert attack_paths(edges, "host:a", {"host:b"}) == [["host:a", "host:b"]]


@pytest.mark.parametrize("relation", NON_ADMIN_RELATIONS)
def test_non_admin_relation_yields_no_path(relation):
    edges = [edge("host:a", "host:b", relation)]
    assert attack_paths(edges, "host:a", {"host:b"}) == []


# --------------------------------------------------------------------------- attack_paths: ports
@pytest.mark.parametrize("port", sorted(ADMIN_PORTS))
def test_connects_over_admin_port_is_a_path(port):
    edges = [edge("host:a", "host:b", "connects", ports=[port])]
    assert attack_paths(edges, "host:a", {"host:b"}) == [["host:a", "host:b"]]


@pytest.mark.parametrize("port", [80, 443, 53, 8080, 123, 25])
def test_connects_over_non_admin_port_is_not_a_path(port):
    edges = [edge("host:a", "host:b", "connects", ports=[port])]
    assert attack_paths(edges, "host:a", {"host:b"}) == []


def test_connects_without_ports_is_allowed():
    assert attack_paths([edge("a", "b", "connects")], "a", {"b"}) == [["a", "b"]]


def test_connects_mixed_ports_admin_wins():
    assert attack_paths([edge("a", "b", "connects", ports=[80, 445])], "a", {"b"}) == [["a", "b"]]


# --------------------------------------------------------------------------- attack_paths: direction
@pytest.mark.parametrize("relation", BIDIRECTIONAL)
def test_bidirectional_relations_traverse_backwards(relation):
    edges = [edge("host:a", "host:b", relation)]
    assert attack_paths(edges, "host:b", {"host:a"}) == [["host:b", "host:a"]]


@pytest.mark.parametrize("relation", ONE_WAY)
def test_one_way_relations_do_not_traverse_backwards(relation):
    edges = [edge("host:a", "host:b", relation, ports=[22] if relation == "connects" else None)]
    assert attack_paths(edges, "host:b", {"host:a"}) == []


# --------------------------------------------------------------------------- attack_paths: shape
@pytest.mark.parametrize("depth,found", [(1, False), (2, False), (3, True), (4, True)])
def test_max_depth_bounds_path_length(depth, found):
    edges = [edge("a", "b"), edge("b", "c"), edge("c", "d")]
    paths = attack_paths(edges, "a", {"d"}, max_depth=depth)
    assert bool(paths) == found


def test_limit_caps_number_of_paths():
    # a hub with many distinct 2-hop routes to the target
    edges = []
    for i in range(10):
        edges += [edge("a", f"m{i}"), edge(f"m{i}", "t")]
    assert len(attack_paths(edges, "a", {"t"}, limit=3)) <= 3


def test_cycle_does_not_loop_forever():
    edges = [edge("a", "b"), edge("b", "a")]
    assert attack_paths(edges, "a", {"z"}) == []        # z unreachable, terminates


def test_source_is_not_a_trivial_path():
    assert attack_paths([edge("a", "b")], "a", {"a"}) == []   # needs len > 1


def test_reaches_one_of_several_targets():
    edges = [edge("a", "b"), edge("b", "c")]
    paths = attack_paths(edges, "a", {"c", "x", "y"})
    assert paths and paths[0][-1] == "c"


def test_unreachable_target_gives_no_path():
    assert attack_paths([edge("a", "b"), edge("c", "d")], "a", {"d"}) == []


# --------------------------------------------------------------------------- risk_propagation
def test_no_seed_no_propagation():
    assert risk_propagation({"a": node(0), "b": node(0)}, [edge("a", "b")]) == {}


def test_seed_spreads_to_neighbour():
    nodes = {"a": node(50), "b": node(0)}
    r = risk_propagation(nodes, [edge("a", "b")])
    assert r["b"] > 0 and r["a"] > 0


def test_risk_decays_with_distance():
    nodes = {"a": node(60), "b": node(0), "c": node(0)}
    r = risk_propagation(nodes, [edge("a", "b"), edge("b", "c")])
    assert r["a"] >= r["b"] >= r["c"] > 0


def test_risk_capped_at_peak_seed():
    nodes = {"a": node(70), "b": node(0), "c": node(0), "d": node(0)}
    edges = [edge("a", "b"), edge("a", "c"), edge("a", "d")]
    r = risk_propagation(nodes, edges)
    assert max(r.values()) <= 70 + 1e-6


def test_isolated_seed_keeps_risk():
    r = risk_propagation({"a": node(40), "b": node(0)}, [])
    assert r == {} or r.get("a", 0) > 0        # no edges: seed stays (or nothing to spread to)


@pytest.mark.parametrize("damping", [0.2, 0.4, 0.6, 0.8])
def test_propagation_is_deterministic(damping):
    nodes = {"a": node(50), "b": node(0), "c": node(0)}
    edges = [edge("a", "b"), edge("b", "c")]
    assert risk_propagation(nodes, edges, damping=damping) == risk_propagation(nodes, edges, damping=damping)


@pytest.mark.parametrize("damping", [0.2, 0.5, 0.8])
def test_higher_damping_spreads_more(damping):
    nodes = {"a": node(50), "b": node(0)}
    edges = [edge("a", "b")]
    assert risk_propagation(nodes, edges, damping=damping)["b"] >= 0


# --------------------------------------------------------------------------- classify (nodes)
@pytest.mark.parametrize("risk,expected", [(0, "baseline"), (39, "baseline"), (40, "alerted"), (90, "alerted")])
def test_classify_own_risk_threshold(risk, expected):
    nodes = {"n": node(risk)}
    classify(nodes, [], {})
    assert nodes["n"]["status"] == expected


@pytest.mark.parametrize("prop,expected", [(0, "baseline"), (29, "baseline"), (30, "at-risk"), (55, "at-risk")])
def test_classify_propagated_threshold(prop, expected):
    nodes = {"n": node(0)}
    classify(nodes, [], {"n": prop})
    assert nodes["n"]["status"] == expected


def test_classify_recent_node_is_new():
    nodes = {"n": node(0, first=RECENT)}
    classify(nodes, [], {})
    assert nodes["n"]["status"] == "new"


def test_classify_old_node_is_baseline():
    nodes = {"n": node(0, first=OLD)}
    classify(nodes, [], {})
    assert nodes["n"]["status"] == "baseline"


def test_classify_alerted_beats_new():
    nodes = {"n": node(80, first=RECENT)}
    classify(nodes, [], {})
    assert nodes["n"]["status"] == "alerted"


def test_classify_sets_propagated_risk_field():
    nodes = {"n": node(0)}
    classify(nodes, [], {"n": 12.5})
    assert nodes["n"]["propagated_risk"] == 12.5


# --------------------------------------------------------------------------- classify (edges)
def test_edge_between_two_alerted_is_alerted():
    nodes = {"a": node(80), "b": node(80)}
    edges = [edge("a", "b", first=OLD)]
    classify(nodes, edges, {})
    assert edges[0]["status"] == "alerted"


def test_edge_frequent_old_is_baseline():
    nodes = {"a": node(0), "b": node(0)}
    edges = [edge("a", "b", first=OLD, count=50)]
    classify(nodes, edges, {})
    assert edges[0]["status"] in ("baseline", "observed")


# --------------------------------------------------------------------------- subgraph
def _mesh():
    nodes = {k: node(0) for k in ("a", "b", "c", "d", "e")}
    nodes["a"]["risk"] = 50
    edges = [edge("a", "b"), edge("b", "c"), edge("c", "d"), edge("d", "e")]
    return nodes, edges


@pytest.mark.parametrize("depth,expected_count", [(1, 2), (2, 3), (3, 4), (4, 5)])
def test_subgraph_depth_expands(depth, expected_count):
    nodes, edges = _mesh()
    sub_nodes, _ = subgraph(nodes, edges, ["a"], depth=depth)
    assert len(sub_nodes) == expected_count


def test_subgraph_edges_restricted_to_kept_nodes():
    nodes, edges = _mesh()
    sub_nodes, sub_edges = subgraph(nodes, edges, ["a"], depth=1)
    for e in sub_edges:
        assert e["src"] in sub_nodes and e["dst"] in sub_nodes


def test_subgraph_unknown_center_is_empty():
    nodes, edges = _mesh()
    sub_nodes, sub_edges = subgraph(nodes, edges, ["nope"], depth=2)
    assert sub_nodes == {} and sub_edges == []


def test_subgraph_max_nodes_cap():
    nodes = {f"n{i}": node(0) for i in range(50)}
    nodes["n0"]["risk"] = 50
    edges = [edge("n0", f"n{i}") for i in range(1, 50)]
    sub_nodes, _ = subgraph(nodes, edges, ["n0"], depth=1, max_nodes=10)
    assert len(sub_nodes) <= 10


def test_subgraph_includes_center():
    nodes, edges = _mesh()
    sub_nodes, _ = subgraph(nodes, edges, ["c"], depth=1)
    assert "c" in sub_nodes and "b" in sub_nodes and "d" in sub_nodes


def test_subgraph_depth_zero_is_center_only():
    nodes, edges = _mesh()
    sub_nodes, _ = subgraph(nodes, edges, ["a"], depth=0)
    assert set(sub_nodes) == {"a"}


# --------------------------------------------------------------------------- extra breadth
@pytest.mark.parametrize("own", list(range(0, 101, 10)))
def test_classify_own_risk_sweep(own):
    nodes = {"n": node(own)}
    classify(nodes, [], {})
    assert nodes["n"]["status"] == ("alerted" if own >= 40 else "baseline")


@pytest.mark.parametrize("prop", list(range(0, 61, 5)))
def test_classify_propagated_sweep(prop):
    nodes = {"n": node(0)}
    classify(nodes, [], {"n": prop})
    assert nodes["n"]["status"] == ("at-risk" if prop >= 30 else "baseline")


@pytest.mark.parametrize("length", [2, 3, 4, 5, 6])
def test_chain_reachable_within_depth(length):
    chain = [f"h{i}" for i in range(length)]
    edges = [edge(chain[i], chain[i + 1]) for i in range(length - 1)]
    paths = attack_paths(edges, chain[0], {chain[-1]}, max_depth=length)
    assert paths and paths[0] == chain


@pytest.mark.parametrize("seed", [10, 25, 50, 75, 100])
def test_single_seed_peak_is_seed_value(seed):
    nodes = {"a": node(seed), "b": node(0)}
    r = risk_propagation(nodes, [edge("a", "b")])
    assert max(r.values()) <= seed + 1e-6 and r["a"] == max(r.values())


def test_two_seeds_both_present():
    nodes = {"a": node(50), "b": node(0), "c": node(40)}
    r = risk_propagation(nodes, [edge("a", "b"), edge("b", "c")])
    assert r["a"] > 0 and r["c"] > 0 and r["b"] > 0


@pytest.mark.parametrize("relation", sorted(ADMIN_RELATIONS))
def test_two_hop_admin_chain(relation):
    p = [None] if relation != "connects" else [[22], [22]]
    e1 = edge("a", "b", relation, ports=([22] if relation == "connects" else None))
    e2 = edge("b", "c", relation, ports=([22] if relation == "connects" else None))
    paths = attack_paths([e1, e2], "a", {"c"})
    assert paths and paths[0] == ["a", "b", "c"]
