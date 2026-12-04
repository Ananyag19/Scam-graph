"""Breadth-first infrastructure pivot engine with anti-decoy guardrails."""

from __future__ import annotations

from collections import Counter, deque
import json
from pathlib import Path
import time
from typing import Any

import networkx as nx

STRENGTH_CONFIDENCE: dict[str, float] = {
    "strong": 0.92,
    "medium": 0.60,
    "weak": 0.15,
}


def _load_graph(data_dir: str | Path) -> tuple[nx.MultiGraph, dict[str, dict[str, Any]]]:
    """Load nodes.json and edges.json into an undirected NetworkX MultiGraph."""
    base = Path(data_dir)
    with (base / "nodes.json").open("r", encoding="utf-8") as f:
        nodes: list[dict[str, Any]] = json.load(f)
    with (base / "edges.json").open("r", encoding="utf-8") as f:
        edges: list[dict[str, Any]] = json.load(f)

    graph = nx.MultiGraph()
    nodes_by_id: dict[str, dict[str, Any]] = {}

    for node in nodes:
        node_id = str(node["id"])
        nodes_by_id[node_id] = node
        graph.add_node(node_id, **node)

    for edge in edges:
        src = str(edge["source"])
        tgt = str(edge["target"])
        if src not in nodes_by_id or tgt not in nodes_by_id:
            continue
        strength = str(edge.get("strength", "weak")).strip().lower()
        if strength not in STRENGTH_CONFIDENCE:
            strength = "weak"
        confidence = STRENGTH_CONFIDENCE[strength]
        graph.add_edge(
            src,
            tgt,
            source=src,
            target=tgt,
            relation=str(edge.get("relation", "")),
            strength=strength,
            confidence=confidence,
            evidence=str(edge.get("evidence", "")),
        )

    return graph, nodes_by_id


def _match_seed_node(
    seed_value: str,
    nodes_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    """Match seed_value case-insensitively against node value first, then id."""
    if not isinstance(seed_value, str):
        return None
    normalized = seed_value.strip().lower()
    if not normalized:
        return None

    for node in nodes_by_id.values():
        if str(node.get("value", "")).strip().lower() == normalized:
            return node

    for node_id, node in nodes_by_id.items():
        if node_id.strip().lower() == normalized:
            return node

    return None


def _format_node_label(node: dict[str, Any]) -> str:
    """Return a concise readable label for reason strings."""
    value = node.get("value")
    node_id = node.get("id")
    return str(value if value is not None else node_id)


def _build_reason(
    strength: str,
    parent_node: dict[str, Any],
    edge_data: dict[str, Any],
) -> str:
    """Build a human-readable explanation (and warning for weak/medium clues)."""
    parent_label = _format_node_label(parent_node)
    relation = edge_data.get("relation", "linked_to")
    evidence = edge_data.get("evidence", "")
    evidence_suffix = f" ({evidence})" if evidence else ""

    if strength == "strong":
        return f"Strong '{relation}' link from {parent_label}{evidence_suffix}."
    if strength == "medium":
        return (
            f"Medium-confidence '{relation}' link from {parent_label}{evidence_suffix}. "
            "Traversal stopped here because this node is not supported by a strong edge."
        )
    return (
        f"WARNING: Low-confidence contextual clue via weak '{relation}' link from "
        f"{parent_label}{evidence_suffix}. Traversal stopped here to avoid pivoting "
        "into unrelated infrastructure."
    )


def _empty_result(seed_value: str, elapsed_ms: float) -> dict[str, Any]:
    """Return a structured empty result when seed_value does not match any node."""
    return {
        "seed": seed_value,
        "matched_node": None,
        "connected_nodes": [],
        "connected_edges": [],
        "summary_stats": {
            "found": False,
            "total_connected_nodes": 0,
            "total_connected_edges": 0,
            "strong_nodes": 0,
            "medium_nodes": 0,
            "weak_nodes": 0,
            "strong_edges": 0,
            "medium_edges": 0,
            "weak_edges": 0,
            "max_hop_distance": 0,
            "nodes_by_type": {},
            "traversal_time_ms": round(elapsed_ms, 3),
        },
    }


def pivot_from_seed(seed_value: str, data_dir: str = "data") -> dict[str, Any]:
    """Perform bounded BFS from seed_value with anti-decoy rules.

    Strong edges (0.92) expand freely. Medium (0.60) and weak (0.15) edges
    attach immediate 1-hop contextual nodes from the strong cluster (or seed)
    without traversing past them unless supported by at least one strong edge.
    """
    start_time = time.perf_counter()
    graph, nodes_by_id = _load_graph(data_dir)
    matched = _match_seed_node(seed_value, nodes_by_id)
    if matched is None:
        return _empty_result(seed_value, (time.perf_counter() - start_time) * 1000.0)

    seed_id = str(matched["id"])

    # Phase 1: BFS along strong edges to identify the core infrastructure cluster.
    strong_hops: dict[str, int] = {seed_id: 0}
    node_records: dict[str, dict[str, Any]] = {}
    queue: deque[str] = deque([seed_id])

    while queue:
        u = queue.popleft()
        u_dist = strong_hops[u]
        u_node = nodes_by_id[u]

        for v, edge_bundle in graph.adj[u].items():
            if v == u:
                continue
            for edge_data in edge_bundle.values():
                if edge_data["strength"] != "strong":
                    continue
                if v not in strong_hops:
                    strong_hops[v] = u_dist + 1
                    v_node = nodes_by_id[v]
                    node_records[v] = {
                        "id": v,
                        "type": v_node.get("type"),
                        "value": v_node.get("value"),
                        "first_seen": v_node.get("first_seen"),
                        "confidence": STRENGTH_CONFIDENCE["strong"],
                        "hop_distance": u_dist + 1,
                        "reason": _build_reason("strong", u_node, edge_data),
                    }
                    queue.append(v)

    # Phase 2: Attach immediate medium (0.60) then weak (0.15) clues from the
    # strong cluster without traversing past them into unrelated infrastructure.
    ordered_strong = sorted(strong_hops.items(), key=lambda item: (item[1], item[0]))
    for target_strength in ("medium", "weak"):
        for u, u_dist in ordered_strong:
            u_node = nodes_by_id[u]
            for v, edge_bundle in graph.adj[u].items():
                if v == u or v in strong_hops or v in node_records:
                    continue
                for edge_data in edge_bundle.values():
                    if edge_data["strength"] != target_strength:
                        continue
                    v_node = nodes_by_id[v]
                    node_records[v] = {
                        "id": v,
                        "type": v_node.get("type"),
                        "value": v_node.get("value"),
                        "first_seen": v_node.get("first_seen"),
                        "confidence": STRENGTH_CONFIDENCE[target_strength],
                        "hop_distance": u_dist + 1,
                        "reason": _build_reason(target_strength, u_node, edge_data),
                    }
                    break

    included_ids = {seed_id} | set(node_records.keys())
    connected_edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str, str, str]] = set()

    # Collect edges among strong nodes and between strong nodes and 1-hop clues.
    for u in strong_hops:
        for v, edge_bundle in graph.adj[u].items():
            if v not in included_ids or v == u:
                continue
            for edge_data in edge_bundle.values():
                sig = (
                    edge_data["source"],
                    edge_data["target"],
                    edge_data["relation"],
                    edge_data["strength"],
                    edge_data["evidence"],
                )
                if sig in seen_edges:
                    continue
                seen_edges.add(sig)
                connected_edges.append(
                    {
                        "source": edge_data["source"],
                        "target": edge_data["target"],
                        "relation": edge_data["relation"],
                        "strength": edge_data["strength"],
                        "confidence": edge_data["confidence"],
                        "evidence": edge_data["evidence"],
                    }
                )

    connected_nodes = sorted(
        node_records.values(),
        key=lambda n: (-n["confidence"], n["hop_distance"], str(n["id"])),
    )
    connected_edges.sort(
        key=lambda e: (-e["confidence"], e["source"], e["target"], e["relation"])
    )

    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    edge_strength_counts = Counter(e["strength"] for e in connected_edges)
    node_type_counts = Counter(str(n.get("type", "unknown")) for n in connected_nodes)

    matched_node = {
        "id": seed_id,
        "type": matched.get("type"),
        "value": matched.get("value"),
        "first_seen": matched.get("first_seen"),
    }

    summary_stats = {
        "found": True,
        "total_connected_nodes": len(connected_nodes),
        "total_connected_edges": len(connected_edges),
        "strong_nodes": sum(
            1 for n in connected_nodes if n["confidence"] == STRENGTH_CONFIDENCE["strong"]
        ),
        "medium_nodes": sum(
            1 for n in connected_nodes if n["confidence"] == STRENGTH_CONFIDENCE["medium"]
        ),
        "weak_nodes": sum(
            1 for n in connected_nodes if n["confidence"] == STRENGTH_CONFIDENCE["weak"]
        ),
        "strong_edges": edge_strength_counts.get("strong", 0),
        "medium_edges": edge_strength_counts.get("medium", 0),
        "weak_edges": edge_strength_counts.get("weak", 0),
        "max_hop_distance": max((n["hop_distance"] for n in connected_nodes), default=0),
        "nodes_by_type": dict(sorted(node_type_counts.items())),
        "traversal_time_ms": round(elapsed_ms, 3),
    }

    return {
        "seed": seed_value,
        "matched_node": matched_node,
        "connected_nodes": connected_nodes,
        "connected_edges": connected_edges,
        "summary_stats": summary_stats,
    }
