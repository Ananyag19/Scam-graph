"""Unsupervised scam campaign clustering and B-cubed evaluation."""

from __future__ import annotations

from collections import Counter
import json
from typing import Any

import networkx as nx

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.pivot import _load_graph

THEME_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    (
        "KYC & Banking Phishing",
        (
            "kyc",
            "pan",
            "aadhar",
            "aadhaar",
            "sbi",
            "hdfc",
            "icici",
            "axis",
            "kotak",
            "yono",
            "rbi",
            "netbank",
            "bank",
            "card",
            "cvv",
            "suspend",
            "unblock",
            "verify",
            "npci",
        ),
    ),
    (
        "Instant Loan Fraud",
        (
            "loan",
            "credit",
            "emi",
            "finance",
            "finserv",
            "mudra",
            "kredit",
            "lend",
            "disburse",
            "approve",
            "cash",
        ),
    ),
    (
        "Investment & Trading Scam",
        (
            "invest",
            "trade",
            "trading",
            "stock",
            "nifty",
            "sensex",
            "sebi",
            "ipo",
            "profit",
            "crypto",
            "btc",
            "usdt",
            "forex",
            "wealth",
            "capital",
            "demat",
            "broker",
            "roi",
        ),
    ),
    (
        "Job & Task Fraud",
        (
            "job",
            "hire",
            "hiring",
            "career",
            "task",
            "salary",
            "earn",
            "parttime",
            "intern",
            "recruit",
            "wfh",
            "freelance",
        ),
    ),
    (
        "E-Commerce & Delivery Scam",
        (
            "parcel",
            "courier",
            "delivery",
            "track",
            "dtdc",
            "bluedart",
            "delhivery",
            "indiapost",
            "customs",
            "order",
            "shop",
            "mart",
            "flipkart",
            "amazon",
            "refund",
            "deal",
            "discount",
        ),
    ),
    (
        "Utility & Government Impersonation",
        (
            "electricity",
            "bijli",
            "bill",
            "power",
            "challan",
            "parivahan",
            "traffic",
            "rto",
            "fastag",
            "tax",
            "gst",
            "epfo",
            "pension",
            "subsidy",
            "pmkisan",
            "gov",
        ),
    ),
    (
        "Tech Support & Helpline Fraud",
        (
            "support",
            "helpline",
            "helpdesk",
            "tollfree",
            "customercare",
            "care",
            "complaint",
            "service",
        ),
    ),
    (
        "Lottery & Gaming Scam",
        (
            "lottery",
            "winner",
            "prize",
            "reward",
            "bonus",
            "jackpot",
            "kbc",
            "casino",
            "rummy",
            "aviator",
            "bet",
        ),
    ),
]


def _infer_scam_theme(cluster_nodes: list[dict[str, Any]]) -> str:
    """Infer a human-readable scam theme from domain and UPI indicator values."""
    text_samples = [
        str(node.get("value", "")).lower()
        for node in cluster_nodes
        if node.get("type") in {"domain", "upi"}
    ]
    if not text_samples:
        text_samples = [str(node.get("value", "")).lower() for node in cluster_nodes]

    combined = " ".join(text_samples)
    best_theme = "General Phishing / Fraud Infrastructure"
    best_score = 0

    for theme_name, keywords in THEME_KEYWORDS:
        score = sum(1 for kw in keywords if kw in combined)
        if score > best_score:
            best_score = score
            best_theme = theme_name

    return best_theme


def _build_campaign_components(
    full_graph: nx.MultiGraph,
) -> tuple[list[set[str]], nx.Graph]:
    """Partition nodes into campaign clusters using strong and guarded medium edges."""
    strong_graph = nx.Graph()
    medium_graph = nx.Graph()

    for u, v, data in full_graph.edges(data=True):
        if u == v:
            continue
        strength = data.get("strength")
        if strength == "strong":
            strong_graph.add_edge(u, v)
        elif strength == "medium":
            medium_graph.add_edge(u, v)

    components: list[set[str]] = [
        set(comp) for comp in nx.connected_components(strong_graph) if len(comp) >= 2
    ]
    node_to_comp: dict[str, int] = {}
    for cid, comp in enumerate(components):
        for nid in comp:
            node_to_comp[nid] = cid

    # Attach non-strong nodes via medium edges only when degree >= 2 inside the
    # same strong component, without merging distinct strong components.
    for nid in sorted(medium_graph.nodes()):
        if nid in node_to_comp:
            continue
        comp_counts: Counter[int] = Counter()
        for nbr in medium_graph.neighbors(nid):
            if nbr in node_to_comp:
                comp_counts[node_to_comp[nbr]] += 1
        qualifying = [cid for cid, deg in comp_counts.items() if deg >= 2]
        if len(qualifying) == 1:
            target_cid = qualifying[0]
            components[target_cid].add(nid)
            node_to_comp[nid] = target_cid

    # Also capture purely medium-linked 2-cores (every node has degree >= 2 inside
    # the same component) while ignoring isolated nodes and degree-1 decoys.
    remaining = [nid for nid in medium_graph.nodes() if nid not in node_to_comp]
    if remaining:
        rem_sub = medium_graph.subgraph(remaining).copy()
        core2 = nx.k_core(rem_sub, k=2)
        for comp in nx.connected_components(core2):
            if len(comp) >= 2:
                cid = len(components)
                comp_set = set(comp)
                components.append(comp_set)
                for nid in comp_set:
                    node_to_comp[nid] = cid

    # Assemble the final cluster graph with strong edges and intra-cluster medium edges.
    campaign_graph = nx.Graph()
    for cid, comp in enumerate(components):
        for nid in comp:
            campaign_graph.add_node(nid)
    for u, v in strong_graph.edges():
        if u in node_to_comp and node_to_comp.get(u) == node_to_comp.get(v):
            campaign_graph.add_edge(u, v, strength="strong")
    for u, v in medium_graph.edges():
        if u in node_to_comp and node_to_comp.get(u) == node_to_comp.get(v):
            campaign_graph.add_edge(u, v, strength="medium")

    return components, campaign_graph


def _extract_fingerprints(
    cluster_nodes: list[dict[str, Any]],
    campaign_graph: nx.Graph,
) -> dict[str, list[str]]:
    """Extract key infrastructure fingerprints prioritized by intra-cluster degree."""
    type_buckets: dict[str, list[tuple[int, str]]] = {
        "certs": [],
        "upis": [],
        "analytics_ids": [],
        "phones": [],
        "kit_hashes": [],
    }
    type_map = {
        "cert": "certs",
        "upi": "upis",
        "analytics_id": "analytics_ids",
        "phone": "phones",
        "kit_hash": "kit_hashes",
    }

    for node in cluster_nodes:
        bucket_key = type_map.get(str(node.get("type", "")))
        if not bucket_key:
            continue
        nid = str(node["id"])
        deg = campaign_graph.degree(nid) if campaign_graph.has_node(nid) else 0
        val = str(node.get("value", nid))
        type_buckets[bucket_key].append((deg, val))

    return {
        key: [val for _, val in sorted(items, key=lambda item: (-item[0], item[1]))]
        for key, items in type_buckets.items()
    }


def unmask_campaigns(data_dir: str = "data") -> dict[str, Any]:
    """Cluster scam infrastructure into campaign profiles without ground truth."""
    full_graph, nodes_by_id = _load_graph(data_dir)
    components, campaign_graph = _build_campaign_components(full_graph)

    raw_profiles: list[dict[str, Any]] = []
    clustered_node_ids: set[str] = set()

    for comp_ids in components:
        clustered_node_ids.update(comp_ids)
        cluster_nodes = sorted(
            (
                {
                    "id": str(nodes_by_id[nid]["id"]),
                    "type": nodes_by_id[nid].get("type"),
                    "value": nodes_by_id[nid].get("value"),
                    "first_seen": nodes_by_id[nid].get("first_seen"),
                }
                for nid in comp_ids
            ),
            key=lambda n: (str(n.get("type", "")), str(n.get("value", "")), n["id"]),
        )

        type_counts = Counter(str(n.get("type", "unknown")) for n in cluster_nodes)
        timestamps = sorted(
            str(n["first_seen"])
            for n in cluster_nodes
            if n.get("first_seen") is not None and str(n.get("first_seen")).strip() != ""
        )

        raw_profiles.append(
            {
                "inferred_scam_theme": _infer_scam_theme(cluster_nodes),
                "indicator_counts_by_type": dict(sorted(type_counts.items())),
                "key_fingerprints": _extract_fingerprints(cluster_nodes, campaign_graph),
                "timeline_start": timestamps[0] if timestamps else None,
                "timeline_end": timestamps[-1] if timestamps else None,
                "nodes": cluster_nodes,
            }
        )

    # Sort deterministically by cluster size descending, then timeline and first node id.
    raw_profiles.sort(
        key=lambda p: (
            -len(p["nodes"]),
            p["timeline_start"] or "",
            p["nodes"][0]["id"] if p["nodes"] else "",
        )
    )

    campaigns: list[dict[str, Any]] = []
    for idx, profile in enumerate(raw_profiles, start=1):
        campaigns.append(
            {
                "campaign_id": f"CAMP-{idx:03d}",
                **profile,
            }
        )

    return {
        "campaigns": campaigns,
        "total_campaigns": len(campaigns),
        "total_clustered_indicators": len(clustered_node_ids),
        "ignored_isolated_nodes": len(nodes_by_id) - len(clustered_node_ids),
        "total_nodes": len(nodes_by_id),
        "total_edges": full_graph.number_of_edges(),
    }


def _extract_cluster_node_ids(cluster: dict[str, Any]) -> set[str]:
    """Normalize node references from a predicted cluster dict into a set of node IDs."""
    raw_nodes = cluster.get("nodes", [])
    ids: set[str] = set()
    for item in raw_nodes:
        if isinstance(item, dict):
            if "id" in item:
                ids.add(str(item["id"]))
        else:
            ids.add(str(item))
    return ids


def evaluate_bcubed(
    predicted_clusters: list[dict[str, Any]],
    answer_key_path: str = "data/answer_key.json",
) -> dict[str, Any]:
    """Compute exact B-cubed Precision, Recall, and F1 over ground-truth indicators."""
    with Path(answer_key_path).open("r", encoding="utf-8") as f:
        answer_key: dict[str, Any] = json.load(f)

    indicator_to_campaign: dict[str, str] = {
        str(k): str(v) for k, v in answer_key.get("indicator_to_campaign", {}).items()
    }
    if not indicator_to_campaign:
        return {
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "ground_truth_count": 0,
            "matched_count": 0,
            "predicted_cluster_count": len(predicted_clusters),
        }

    gt_clusters: dict[str, set[str]] = {}
    for node_id, camp_id in indicator_to_campaign.items():
        gt_clusters.setdefault(camp_id, set()).add(node_id)

    pred_sets: list[set[str]] = [_extract_cluster_node_ids(c) for c in predicted_clusters]
    node_to_pred_set: dict[str, set[str]] = {}
    for pset in pred_sets:
        for nid in pset:
            if nid not in node_to_pred_set:
                node_to_pred_set[nid] = pset
            else:
                node_to_pred_set[nid] = node_to_pred_set[nid] | pset

    total_precision = 0.0
    total_recall = 0.0
    matched_count = 0

    for node_id, camp_id in indicator_to_campaign.items():
        gt_set = gt_clusters[camp_id]
        pred_set = node_to_pred_set.get(node_id)
        if not pred_set:
            continue
        matched_count += 1
        correct = len(pred_set & gt_set)
        total_precision += correct / len(pred_set)
        total_recall += correct / len(gt_set)

    n_gt = len(indicator_to_campaign)
    precision = total_precision / n_gt
    recall = total_recall / n_gt
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "ground_truth_count": n_gt,
        "matched_count": matched_count,
        "predicted_cluster_count": len(predicted_clusters),
    }


if __name__ == "__main__":
    data_dir = Path("data")
    answer_key_file = data_dir / "answer_key.json"
    if not (data_dir / "nodes.json").exists() or not (data_dir / "edges.json").exists():
        print("Missing data/nodes.json or data/edges.json; cannot run campaign unmasking.")
    else:
        result = unmask_campaigns(str(data_dir))
        print(f"Discovered {result['total_campaigns']} campaign(s).")
        if answer_key_file.exists():
            metrics = evaluate_bcubed(result["campaigns"], str(answer_key_file))
            print(f"B-cubed Precision: {metrics['precision']:.4f}")
            print(f"B-cubed Recall:    {metrics['recall']:.4f}")
            print(f"B-cubed F1:        {metrics['f1']:.4f}")
        else:
            print("Missing data/answer_key.json; skipping B-cubed evaluation.")
