"""Scam-Graph Investigation Workbench — 4-Tab Streamlit + PyVis UI."""

from __future__ import annotations

import inspect
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

# Ensure repository root is on sys.path when launched via `streamlit run app/main.py`
_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

try:
    import streamlit as st
    import streamlit.components.v1 as components
except ImportError:  # pragma: no cover - allows clean import checks without streamlit installed
    st = None  # type: ignore[assignment]
    components = None  # type: ignore[assignment]

try:
    from pyvis.network import Network
except ImportError:  # pragma: no cover - allows clean import checks without pyvis installed
    Network = None  # type: ignore[assignment, misc]

try:
    from engine.pivot import pivot_from_seed
except ImportError as _pivot_err:
    pivot_from_seed = None  # type: ignore[assignment]
    _PIVOT_IMPORT_ERROR = str(_pivot_err)
else:
    _PIVOT_IMPORT_ERROR = ""

try:
    from engine.campaigns import evaluate_bcubed, unmask_campaigns
except ImportError as _camp_err:
    unmask_campaigns = None  # type: ignore[assignment]
    evaluate_bcubed = None  # type: ignore[assignment]
    _CAMPAIGNS_IMPORT_ERROR = str(_camp_err)
else:
    _CAMPAIGNS_IMPORT_ERROR = ""

from app.case_file import generate_case_file
from app.kundli import verify_business

NODE_TYPE_COLORS: dict[str, str] = {
    "domain": "#3B82F6",
    "ip": "#8B5CF6",
    "upi": "#EF4444",
    "phone": "#F59E0B",
    "cert": "#10B981",
    "kit_hash": "#EC4899",
    "analytics_id": "#06B6D4",
}

DEFAULT_DATA_DIR = _ROOT_DIR / "data"

SAMPLE_FAKE_SEBI_FORWARD = (
    "EXCLUSIVE SEBI REGISTERED ADVISORY DESK!\n"
    "Zenith Capital Advisory Ltd VIP PMS Desk is now open (SEBI Reg: INA000888888).\n"
    "Guaranteed 45% returns! Register on https://zenith-vip-tips.example and pay "
    "joining fee via UPI: zenith.vip@fakeupi or call +91-9000010001."
)

SAMPLE_SAME_NAME_FIRM = "Noida Logistics Solutions Pvt Ltd"

_DEMO_CASE_PAYLOAD: dict[str, Any] = {
    "name": "Demo Cluster — Deceptive IPO Allotment Portal",
    "scam_type": "Impersonation & Advance-Fee Solicitation",
    "connected_indicators": [
        {
            "id": "demo_dom_1",
            "type": "domain",
            "value": "portal-allotment.example",
            "first_seen": "2026-10-01",
            "confidence": 0.94,
            "reason": "Shares TLS certificate and kit_hash with seed portal",
        },
        {
            "id": "demo_upi_1",
            "type": "upi",
            "value": "allotment.desk@psp.example",
            "first_seen": "2026-10-02",
            "confidence": 0.91,
            "reason": "Embedded directly in checkout page of portal-allotment.example",
        },
        {
            "id": "demo_phone_1",
            "type": "phone",
            "value": "+91-00000-00000",
            "first_seen": "2026-10-03",
            "confidence": 0.82,
            "reason": "Listed as support contact across two linked landing pages",
        },
    ],
}


def _safe_read_json(path: Path, expected_type: type) -> Any:
    if not path.exists():
        return expected_type()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, expected_type) else expected_type()
    except (OSError, json.JSONDecodeError):
        return expected_type()


def _merge_nodes(base_nodes: list[dict[str, Any]], extra_nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for node in base_nodes + extra_nodes:
        if not isinstance(node, dict):
            continue
        nid = str(node.get("id") or "")
        key = nid or f"{node.get('type')}|{node.get('value')}"
        if key in seen_ids:
            continue
        seen_ids.add(key)
        merged.append(node)
    return merged


def _merge_edges(base_edges: list[dict[str, Any]], extra_edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for edge in base_edges + extra_edges:
        if not isinstance(edge, dict):
            continue
        key = (
            str(edge.get("source") or ""),
            str(edge.get("target") or ""),
            str(edge.get("relation") or ""),
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)
        merged.append(edge)
    return merged


def _prepare_runtime_data_dir(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    has_uploads: bool,
) -> Path:
    """Return `data/` directly when unmodified, or a session temp dir containing merged JSON."""
    if not has_uploads and DEFAULT_DATA_DIR.exists():
        return DEFAULT_DATA_DIR

    tmp_root = st.session_state.get("_runtime_data_dir")
    if not tmp_root or not Path(tmp_root).exists():
        tmp_root = tempfile.mkdtemp(prefix="scamgraph_data_")
        st.session_state["_runtime_data_dir"] = tmp_root

    out_dir = Path(tmp_root)
    (out_dir / "nodes.json").write_text(json.dumps(nodes, indent=2), encoding="utf-8")
    (out_dir / "edges.json").write_text(json.dumps(edges, indent=2), encoding="utf-8")

    for passthrough in ("businesses.json", "answer_key.json"):
        src = DEFAULT_DATA_DIR / passthrough
        if src.exists():
            (out_dir / passthrough).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    return out_dir


def _invoke_with_flexible_args(func: Any, candidate_kwargs: dict[str, Any], positional_fallback: tuple[Any, ...] = ()) -> Any:
    """Invoke an engine function matching only the parameters it declares."""
    sig = inspect.signature(func)
    params = sig.parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_var_kw:
        return func(*positional_fallback, **candidate_kwargs)

    filtered = {k: v for k, v in candidate_kwargs.items() if k in params}
    if filtered:
        return func(**filtered)
    return func(*positional_fallback)


def _normalize_pivot_output(raw: Any, seed_text: str, all_nodes: list[dict[str, Any]], all_edges: list[dict[str, Any]]) -> dict[str, Any]:
    """Normalize diverse pivot return shapes into a consistent dictionary."""
    if isinstance(raw, dict):
        data = dict(raw)
        data.setdefault("seed", seed_text)
        return data
    if isinstance(raw, list):
        return {
            "seed": seed_text,
            "connected_indicators": raw,
            "edges": all_edges,
            "nodes": all_nodes,
        }
    return {"seed": seed_text, "connected_indicators": [], "edges": []}


def _extract_pivot_nodes(pivot_data: dict[str, Any], include_seed: bool = False) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    if include_seed and isinstance(pivot_data.get("matched_node"), dict):
        seed_node = dict(pivot_data["matched_node"])
        seed_node.setdefault("confidence", 1.0)
        seed_node.setdefault("hop_distance", 0)
        seed_node.setdefault("reason", "Seed indicator initiating traversal.")
        nodes.append(seed_node)

    raw = (
        pivot_data.get("connected_nodes")
        or pivot_data.get("connected_indicators")
        or pivot_data.get("indicators")
        or pivot_data.get("nodes")
        or pivot_data.get("results")
        or []
    )
    nodes.extend(item for item in raw if isinstance(item, dict))
    return nodes


def _render_pyvis_graph(pivot_data: dict[str, Any], seed_text: str) -> None:
    if Network is None:
        st.info("PyVis is not installed in this environment (`pip install pyvis`). Showing table view only.")
        return

    indicators = _extract_pivot_nodes(pivot_data, include_seed=True)
    edges = pivot_data.get("connected_edges") or pivot_data.get("edges") or []

    if not indicators and not edges:
        st.info("No graph nodes or edges returned for this seed yet.")
        return

    net = Network(height="480px", width="100%", bgcolor="#0F172A", font_color="#F8FAFC", directed=False)
    net.barnes_hut()

    added_ids: set[str] = set()
    for item in indicators:
        if not isinstance(item, dict):
            continue
        nid = str(item.get("id") or item.get("node_id") or item.get("value") or "")
        if not nid or nid in added_ids:
            continue
        added_ids.add(nid)
        n_type = str(item.get("type") or "unknown").lower()
        val = str(item.get("value") or nid)
        conf = item.get("confidence", item.get("score", "N/A"))
        reason = item.get("reason") or item.get("evidence") or ""
        color = NODE_TYPE_COLORS.get(n_type, "#94A3B8")
        is_seed = val.lower() == seed_text.lower() or nid.lower() == seed_text.lower()
        net.add_node(
            nid,
            label=val if len(val) <= 28 else val[:25] + "...",
            title=f"Type: {n_type}\nValue: {val}\nConfidence: {conf}\nReason: {reason}",
            color=color,
            size=28 if is_seed else 18,
            borderWidth=3 if is_seed else 1,
        )

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        src = str(edge.get("source") or "")
        tgt = str(edge.get("target") or "")
        if not src or not tgt:
            continue
        if src not in added_ids:
            added_ids.add(src)
            net.add_node(src, label=src, color="#94A3B8", size=14)
        if tgt not in added_ids:
            added_ids.add(tgt)
            net.add_node(tgt, label=tgt, color="#94A3B8", size=14)
        rel = str(edge.get("relation") or "")
        strength = str(edge.get("strength") or "")
        ev = str(edge.get("evidence") or "")
        width = 3 if strength == "strong" else (2 if strength == "medium" else 1)
        net.add_edge(src, tgt, title=f"{rel} ({strength}): {ev}", label=rel, width=width)

    html = net.generate_html()
    components.html(html, height=500, scrolling=True)

    legend_items = " &nbsp;|&nbsp; ".join(
        f"<span style='color:{col};font-weight:600;'>&#9679; {ntype}</span>"
        for ntype, col in NODE_TYPE_COLORS.items()
    )
    st.markdown(legend_items, unsafe_allow_html=True)


def _render_narrator(pivot_data: dict[str, Any]) -> None:
    st.subheader("AI Step-by-Step Investigator Narrator")
    steps = (
        pivot_data.get("narrator_steps")
        or pivot_data.get("steps")
        or pivot_data.get("trace")
        or pivot_data.get("decisions")
    )
    if isinstance(steps, list) and steps:
        for idx, step in enumerate(steps, start=1):
            if isinstance(step, str):
                st.markdown(f"**Step {idx}:** {step}")
            elif isinstance(step, dict):
                action = str(step.get("action") or step.get("decision") or step.get("status") or "evaluated").upper()
                hop = step.get("hop", idx)
                node_label = step.get("node") or step.get("target") or step.get("value") or step.get("node_id") or ""
                why = step.get("reason") or step.get("explanation") or step.get("evidence") or ""
                badge = "TRUSTED" if "trust" in action.lower() or "accept" in action.lower() or "keep" in action.lower() else (
                    "PRUNED" if "prun" in action.lower() or "drop" in action.lower() or "reject" in action.lower() else action
                )
                st.markdown(f"**Hop {hop} [{badge}]** `{node_label}` — {why}")
        return

    indicators = _extract_pivot_nodes(pivot_data, include_seed=False)
    pruned = pivot_data.get("pruned") or pivot_data.get("pruned_nodes") or []

    if not indicators and not pruned:
        st.caption("Run a seed pivot to view hop-by-hop trust and pruning explanations.")
        return

    for idx, ind in enumerate(indicators, start=1):
        hop = ind.get("hop_distance", ind.get("hop", 1))
        val = ind.get("value") or ind.get("id") or "indicator"
        conf = ind.get("confidence", ind.get("score", "N/A"))
        reason = ind.get("reason") or ind.get("evidence") or "Correlated via graph edge strength."
        is_stopped = (
            "traversal stopped here" in str(reason).lower()
            or str(reason).upper().startswith("WARNING:")
            or (isinstance(conf, (int, float)) and conf < 0.7)
        )
        status_label = "CONTEXTUAL / STOPPED" if is_stopped else "TRUSTED"
        st.markdown(f"**Step {idx} (Hop {hop} — {status_label}):** `{val}` (confidence: `{conf}`) — {reason}")

    for p_item in pruned:
        if isinstance(p_item, dict):
            val = p_item.get("value") or p_item.get("id") or "node"
            why = p_item.get("reason") or "Pruned due to weak edge / high hub degree / low confidence."
            st.markdown(f"**PRUNED:** `{val}` — {why}")
        elif isinstance(p_item, str):
            st.markdown(f"**PRUNED:** `{p_item}`")


def _render_sidebar(base_nodes: list[dict[str, Any]], base_edges: list[dict[str, Any]], businesses_count: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]], Path]:
    st.sidebar.header("Graph Data & Extensions")

    if "uploaded_nodes" not in st.session_state:
        st.session_state["uploaded_nodes"] = []
    if "uploaded_edges" not in st.session_state:
        st.session_state["uploaded_edges"] = []

    nodes_file = st.sidebar.file_uploader("Upload New Nodes JSON", type=["json"], key="upload_nodes_json")
    edges_file = st.sidebar.file_uploader("Upload New Edges JSON", type=["json"], key="upload_edges_json")

    if nodes_file is not None:
        try:
            payload = json.loads(nodes_file.getvalue().decode("utf-8"))
            new_nodes = payload.get("nodes", []) if isinstance(payload, dict) else payload
            if isinstance(new_nodes, list):
                st.session_state["uploaded_nodes"] = _merge_nodes(st.session_state["uploaded_nodes"], new_nodes)
                st.sidebar.success(f"Loaded {len(new_nodes)} node record(s) into session.")
            else:
                st.sidebar.error("Nodes JSON must be a list of node objects (or {'nodes': [...]}).")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            st.sidebar.error(f"Invalid Nodes JSON: {exc}")

    if edges_file is not None:
        try:
            payload = json.loads(edges_file.getvalue().decode("utf-8"))
            new_edges = payload.get("edges", []) if isinstance(payload, dict) else payload
            if isinstance(new_edges, list):
                st.session_state["uploaded_edges"] = _merge_edges(st.session_state["uploaded_edges"], new_edges)
                st.sidebar.success(f"Loaded {len(new_edges)} edge record(s) into session.")
            else:
                st.sidebar.error("Edges JSON must be a list of edge objects (or {'edges': [...]}).")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            st.sidebar.error(f"Invalid Edges JSON: {exc}")

    if (st.session_state["uploaded_nodes"] or st.session_state["uploaded_edges"]) and st.sidebar.button(
        "Reset Uploaded Graph Data"
    ):
        st.session_state["uploaded_nodes"] = []
        st.session_state["uploaded_edges"] = []
        st.rerun()

    merged_nodes = _merge_nodes(base_nodes, st.session_state["uploaded_nodes"])
    merged_edges = _merge_edges(base_edges, st.session_state["uploaded_edges"])
    has_uploads = bool(st.session_state["uploaded_nodes"] or st.session_state["uploaded_edges"])
    runtime_data_dir = _prepare_runtime_data_dir(merged_nodes, merged_edges, has_uploads)

    st.sidebar.divider()
    st.sidebar.metric("Active Graph Nodes", len(merged_nodes))
    st.sidebar.metric("Active Graph Edges", len(merged_edges))
    st.sidebar.metric("Registry Businesses", businesses_count)

    if not DEFAULT_DATA_DIR.exists():
        st.sidebar.warning("`data/` directory not found yet. Using uploaded/fallback mode.")
    if _PIVOT_IMPORT_ERROR or _CAMPAIGNS_IMPORT_ERROR:
        st.sidebar.info("`engine/` modules partially unavailable; fallback messages active in Tabs 1-2.")

    return merged_nodes, merged_edges, runtime_data_dir


def _render_tab1_pivot(merged_nodes: list[dict[str, Any]], merged_edges: list[dict[str, Any]], runtime_data_dir: Path) -> None:
    st.header("Tab 1: Seed Pivot Explorer (Part A)")

    if pivot_from_seed is None:
        st.warning(
            f"`engine.pivot.pivot_from_seed` is not merged yet ({_PIVOT_IMPORT_ERROR}). "
            "Once `engine/pivot.py` is available, enter or pick a seed indicator here to trace connected infrastructure."
        )
        return

    sample_seeds = [
        str(n.get("value"))
        for n in merged_nodes[:6]
        if isinstance(n, dict) and n.get("value")
    ] or ["zerodha-ipo-vip.xyz", "zerodha.ipo@ybl", "+919876543210"]

    if "pivot_seed_input" not in st.session_state:
        st.session_state["pivot_seed_input"] = sample_seeds[0]

    st.caption("Quick-select sample seeds:")
    quick_clicked = False
    btn_cols = st.columns(min(4, len(sample_seeds)))
    for idx, sample_val in enumerate(sample_seeds[:4]):
        if btn_cols[idx].button(sample_val, key=f"quick_seed_{idx}"):
            st.session_state["pivot_seed_input"] = sample_val
            quick_clicked = True

    seed_input = st.text_input(
        "Seed Indicator (domain, UPI, phone, IP, cert, kit_hash, or node ID)",
        key="pivot_seed_input",
    )

    if (st.button("Run Seed Pivot", type="primary") or quick_clicked) and seed_input.strip():
        try:
            raw_res = _invoke_with_flexible_args(
                pivot_from_seed,
                {
                    "seed": seed_input.strip(),
                    "seed_value": seed_input.strip(),
                    "nodes": merged_nodes,
                    "edges": merged_edges,
                    "data_dir": str(runtime_data_dir),
                },
                positional_fallback=(seed_input.strip(),),
            )
            pivot_data = _normalize_pivot_output(raw_res, seed_input.strip(), merged_nodes, merged_edges)
            st.session_state["last_pivot_result"] = pivot_data
        except TypeError:
            raw_res = pivot_from_seed(seed_input.strip())
            pivot_data = _normalize_pivot_output(raw_res, seed_input.strip(), merged_nodes, merged_edges)
            st.session_state["last_pivot_result"] = pivot_data
        except (ValueError, KeyError, RuntimeError, OSError) as exc:
            st.error(f"Pivot engine error: {exc}")
            return

    pivot_data = st.session_state.get("last_pivot_result")
    if not pivot_data:
        return

    indicators = _extract_pivot_nodes(pivot_data, include_seed=False)
    summary_stats = pivot_data.get("summary_stats")
    if isinstance(summary_stats, dict) and summary_stats.get("found"):
        s1, s2, s3, s4 = st.columns(4)
        s1.metric("Connected Nodes", summary_stats.get("total_connected_nodes", len(indicators)))
        s2.metric("Connected Edges", summary_stats.get("total_connected_edges", 0))
        s3.metric("Strong Nodes", summary_stats.get("strong_nodes", 0))
        s4.metric("Max Hop Distance", summary_stats.get("max_hop_distance", 0))

    st.subheader("Connected Indicators")
    if indicators:
        st.dataframe(indicators, use_container_width=True)
    else:
        st.info("No connected indicators matched this seed.")

    st.subheader("Interactive Infrastructure Network")
    _render_pyvis_graph(pivot_data, seed_input)
    _render_narrator(pivot_data)


def _render_tab2_campaigns(merged_nodes: list[dict[str, Any]], merged_edges: list[dict[str, Any]], runtime_data_dir: Path) -> None:
    st.header("Tab 2: Campaign Unmasker (Part B)")

    if unmask_campaigns is None or evaluate_bcubed is None:
        st.warning(
            f"`engine.campaigns` is not merged yet ({_CAMPAIGNS_IMPORT_ERROR}). "
            "Once `engine/campaigns.py` is available, recovered campaigns and B-cubed Precision / Recall / F1 metrics will render here."
        )
        return

    answer_key_file = Path(runtime_data_dir) / "answer_key.json"
    answer_key_path = str(answer_key_file)
    has_answer_key = bool(_safe_read_json(answer_key_file, dict))

    if st.button("Unmask Campaigns & Evaluate", type="primary") or "last_campaigns" not in st.session_state:
        try:
            raw_campaigns = _invoke_with_flexible_args(
                unmask_campaigns,
                {
                    "nodes": merged_nodes,
                    "edges": merged_edges,
                    "data_dir": str(runtime_data_dir),
                },
            )
        except (ValueError, TypeError, KeyError, RuntimeError, OSError) as exc:
            st.error(f"Campaign unmasking failed: {exc}")
            return

        campaigns_list = (
            raw_campaigns.get("campaigns", [])
            if isinstance(raw_campaigns, dict)
            else (raw_campaigns if isinstance(raw_campaigns, list) else [])
        )
        st.session_state["last_campaigns"] = campaigns_list

        if has_answer_key:
            try:
                metrics = _invoke_with_flexible_args(
                    evaluate_bcubed,
                    {
                        "predicted_clusters": campaigns_list,
                        "answer_key_path": answer_key_path,
                    },
                    positional_fallback=(campaigns_list, answer_key_path),
                )
            except TypeError:
                metrics = evaluate_bcubed(campaigns_list, answer_key_path)
            except (ValueError, KeyError, RuntimeError, OSError) as exc:
                st.warning(f"Could not compute B-cubed metrics: {exc}")
                metrics = None
            st.session_state["last_bcubed_metrics"] = metrics
        else:
            st.session_state["last_bcubed_metrics"] = None

    metrics = st.session_state.get("last_bcubed_metrics")
    st.subheader("Live B-Cubed Clustering Metrics")
    if isinstance(metrics, dict):
        c1, c2, c3 = st.columns(3)
        c1.metric("B-Cubed Precision", f"{float(metrics.get('precision', 0.0)):.3f}")
        c2.metric("B-Cubed Recall", f"{float(metrics.get('recall', 0.0)):.3f}")
        c3.metric("B-Cubed F1", f"{float(metrics.get('f1', 0.0)):.3f}")
    elif not has_answer_key:
        st.info("`data/answer_key.json` not present yet; B-cubed Precision / Recall / F1 evaluation skipped.")

    campaigns = st.session_state.get("last_campaigns", [])
    st.subheader(f"Recovered Campaigns ({len(campaigns)})")
    if not campaigns:
        st.info("No campaigns recovered yet.")
        return

    for idx, camp in enumerate(campaigns, start=1):
        if not isinstance(camp, dict):
            continue
        title = camp.get("name") or camp.get("campaign_name") or camp.get("campaign_id") or f"Campaign {idx}"
        scam_type = camp.get("scam_type") or camp.get("inferred_scam_theme") or "Unspecified"
        inds = camp.get("indicators") or camp.get("nodes") or camp.get("members") or []
        with st.expander(f"{title} — {scam_type} ({len(inds)} indicators)", expanded=(idx == 1)):
            counts = camp.get("indicator_counts_by_type") or {}
            if not counts:
                counts = {}
                for ind in inds:
                    if isinstance(ind, dict):
                        t = str(ind.get("type") or "unknown")
                        counts[t] = counts.get(t, 0) + 1
            if counts:
                st.write("Indicator Breakdown:", counts)
            if camp.get("timeline_start") or camp.get("timeline_end"):
                st.caption(f"Timeline: {camp.get('timeline_start', '?')} to {camp.get('timeline_end', '?')}")
            st.dataframe(inds, use_container_width=True)


def _render_tab3_case_file() -> None:
    st.header("Tab 3: Police Case File (Part C)")

    options: dict[str, dict[str, Any]] = {}
    if isinstance(st.session_state.get("last_pivot_result"), dict):
        pivot_res = st.session_state["last_pivot_result"]
        options[f"Tab 1 Pivot: {pivot_res.get('seed', 'Current Seed')}"] = pivot_res

    for idx, camp in enumerate(st.session_state.get("last_campaigns", []), start=1):
        if isinstance(camp, dict):
            c_id = camp.get("name") or camp.get("campaign_id") or f"Campaign {idx}"
            c_theme = camp.get("scam_type") or camp.get("inferred_scam_theme") or ""
            label = f"Tab 2 Campaign: {c_id} ({c_theme})" if c_theme else f"Tab 2 Campaign: {c_id}"
            options[label] = camp

    options["Demo Case Payload (Fallback Sample)"] = _DEMO_CASE_PAYLOAD

    selected_label = st.selectbox("Select Investigation Cluster / Pivot Source", list(options.keys()))
    selected_payload = options[selected_label]

    if st.button("Generate One-Click Case File", type="primary"):
        try:
            json_str, pdf_bytes = generate_case_file(selected_payload)
            st.session_state["case_file_json"] = json_str
            st.session_state["case_file_pdf"] = pdf_bytes
        except ImportError as exc:
            st.error(str(exc))
            return
        except (ValueError, TypeError, KeyError, RuntimeError, OSError) as exc:
            st.error(f"Failed to generate case file: {exc}")
            return

    if "case_file_json" not in st.session_state:
        st.info("Click **Generate One-Click Case File** to build the JSON & PDF police dossier.")
        return

    json_str = st.session_state["case_file_json"]
    pdf_bytes = st.session_state["case_file_pdf"]
    parsed = json.loads(json_str)

    dl1, dl2 = st.columns(2)
    dl1.download_button(
        "Download JSON Case File",
        data=json_str.encode("utf-8"),
        file_name="police_case_file.json",
        mime="application/json",
    )
    dl2.download_button(
        "Download PDF Case File",
        data=pdf_bytes,
        file_name="police_case_file.pdf",
        mime="application/pdf",
    )

    st.subheader("Executive Summary (Plain Language)")
    st.info(parsed.get("executive_summary", ""))

    col_a, col_b = st.columns(2)
    with col_a:
        st.subheader("Connected Indicators")
        st.dataframe(parsed.get("connected_indicators", []), use_container_width=True)
    with col_b:
        st.subheader("Chronological Timeline (by First Seen)")
        st.dataframe(parsed.get("chronological_timeline", []), use_container_width=True)

    st.subheader("Actionable Next Steps by Agency")
    for agency, steps in parsed.get("actionable_next_steps", {}).items():
        with st.expander(agency, expanded=True):
            for step in steps:
                st.markdown(f"- {step}")

    st.subheader("Pre-Drafted Takedown Request Emails (.example)")
    for email in parsed.get("takedown_emails", []):
        with st.expander(f"{email['agency']} — {email['subject']}", expanded=True):
            st.markdown(f"**To:** `{email['to']}` &nbsp;|&nbsp; **CC:** `{email.get('cc', '')}`")
            st.code(email["body"], language="text")


def _render_tab4_kundli(runtime_data_dir: Path) -> None:
    st.header("Tab 4: Business Kundli (Part D)")

    if "kundli_query_input" not in st.session_state:
        st.session_state["kundli_query_input"] = ""

    b1, b2 = st.columns(2)
    if b1.button("Sample: Fake SEBI Forward"):
        st.session_state["kundli_query_input"] = SAMPLE_FAKE_SEBI_FORWARD
    if b2.button("Sample: Same-Name Firm"):
        st.session_state["kundli_query_input"] = SAMPLE_SAME_NAME_FIRM

    query_text = st.text_area(
        "Paste a business name, CIN/GSTIN/SEBI registration, or suspicious WhatsApp/Telegram message",
        key="kundli_query_input",
        height=130,
    )

    if st.button("Verify Business", type="primary"):
        if not query_text.strip():
            st.warning("Enter a business name or message to verify.")
            return
        res = verify_business(query_text, data_dir=str(runtime_data_dir))
        st.session_state["last_kundli_result"] = res

    res = st.session_state.get("last_kundli_result")
    if not res:
        return

    if res.get("prompt_injection_detected"):
        st.warning(
            f"Suspicious instruction-injection patterns detected and stripped: {', '.join(res.get('injection_flags', []))}"
        )

    for warn in res.get("data_warnings", []):
        st.info(warn)

    m1, m2 = st.columns([2, 1])
    m1.metric("Verdict", res["verdict"])
    m2.metric("Trust Score (0-100)", f"{res['trust_score']} / 100")
    st.progress(res["trust_score"] / 100.0)

    st.subheader("Verification Checklist")
    checklist_rows = [
        {
            "Check": field,
            "Status": info["status"],
            "Detail": info["detail"],
            "Citation": info["citation"] or "-",
        }
        for field, info in res.get("checklist", {}).items()
    ]
    st.dataframe(checklist_rows, use_container_width=True)

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Findings & Citations")
        for f in res.get("findings", []):
            st.markdown(f"- {f}")
        if res.get("citations"):
            st.caption("Citations: " + " | ".join(res["citations"]))
    with c2:
        st.subheader("Trust Score Deductions")
        st.dataframe(res.get("score_breakdown", []), use_container_width=True)

    with st.expander("Extracted Entities & Raw Verification Details"):
        st.json(
            {
                "extracted_entities": res.get("extracted_entities"),
                "matched_businesses": res.get("matched_businesses"),
                "matched_scam_nodes": res.get("matched_scam_nodes"),
            }
        )


def main() -> None:
    if st is None:
        return

    st.set_page_config(page_title="Scam-Graph Investigator Workbench", layout="wide")
    st.title("Scam-Graph Investigation & Business Kundli Workbench")

    base_nodes = _safe_read_json(DEFAULT_DATA_DIR / "nodes.json", list)
    base_edges = _safe_read_json(DEFAULT_DATA_DIR / "edges.json", list)
    businesses = _safe_read_json(DEFAULT_DATA_DIR / "businesses.json", list)

    merged_nodes, merged_edges, runtime_data_dir = _render_sidebar(
        base_nodes, base_edges, len(businesses)
    )

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "1. Seed Pivot Explorer",
            "2. Campaign Unmasker",
            "3. Police Case File",
            "4. Business Kundli",
        ]
    )

    with tab1:
        _render_tab1_pivot(merged_nodes, merged_edges, runtime_data_dir)
    with tab2:
        _render_tab2_campaigns(merged_nodes, merged_edges, runtime_data_dir)
    with tab3:
        _render_tab3_case_file()
    with tab4:
        _render_tab4_kundli(runtime_data_dir)


if __name__ == "__main__":
    main()
