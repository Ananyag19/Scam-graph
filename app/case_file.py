"""Part C: One-Click Police Case File Generator.

Produces a structured JSON report and an actionable PDF dossier using fpdf2.
Uses cautious, legally responsible language and safe `.example` placeholders
in pre-drafted takedown emails. Never uses the word "fraud".
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

try:
    from fpdf import FPDF
except ImportError:  # pragma: no cover - handled gracefully when fpdf2 is not yet installed
    FPDF = None  # type: ignore[assignment]

_TYPE_PLAIN_LABELS: dict[str, str] = {
    "domain": "website domain",
    "ip": "server IP address",
    "upi": "UPI payment address",
    "phone": "phone number",
    "cert": "TLS/SSL certificate",
    "kit_hash": "web kit fingerprint",
    "analytics_id": "analytics tracking ID",
}


def _scrub_prohibited_word(text: str) -> str:
    """Ensure the word 'fraud' (and its derivatives) never appears in generated output."""
    return re.sub(r"\b(?:de)?fraud\w*\b", "scam-related", text, flags=re.IGNORECASE)


def _pdf_safe(text: Any) -> str:
    """Sanitize text for standard Latin-1 PDF core fonts and wrap unbroken long tokens."""
    s = _scrub_prohibited_word(str(text or ""))
    replacements = {
        "\u20b9": "INR ",
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "-",
        "\u2192": "->",
        "\u00a0": " ",
    }
    for src, dst in replacements.items():
        s = s.replace(src, dst)
    s = s.encode("latin-1", "replace").decode("latin-1")
    # Insert soft breaks into extra-long unbroken tokens (hashes, URLs) so fpdf2 wraps cleanly
    s = re.sub(r"(\S{38})(?=\S)", r"\1 ", s)
    return s


def _normalize_confidence(raw_conf: Any) -> tuple[float, str]:
    if raw_conf is None or raw_conf == "":
        return 0.0, "N/A"
    try:
        val = float(raw_conf)
    except (TypeError, ValueError):
        return 0.0, str(raw_conf)
    pct = val * 100.0 if val <= 1.0 else val
    pct = max(0.0, min(100.0, pct))
    return pct, f"{pct:.0f}%"


def _extract_indicators_and_edges(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize indicators and edges from either Part A (pivot) or Part B (campaign) payloads."""
    raw_edges = (
        data.get("connected_edges")
        if isinstance(data.get("connected_edges"), list)
        else (data.get("edges") if isinstance(data.get("edges"), list) else [])
    )
    edges = [e for e in raw_edges if isinstance(e, dict)]

    # Edge evidence lookup by node id
    edge_reasons: dict[str, list[str]] = {}
    for edge in edges:
        src = str(edge.get("source") or "")
        tgt = str(edge.get("target") or "")
        rel = str(edge.get("relation") or "linked")
        strength = str(edge.get("strength") or "")
        ev = str(edge.get("evidence") or "")
        desc = f"{rel} ({strength}): {ev}".strip(": ") if ev else f"{rel} ({strength})".strip(" ()")
        if src:
            edge_reasons.setdefault(src, []).append(desc)
        if tgt:
            edge_reasons.setdefault(tgt, []).append(desc)

    raw_nodes: list[dict[str, Any]] = []
    matched_seed = data.get("matched_node")
    if isinstance(matched_seed, dict):
        seed_entry = dict(matched_seed)
        seed_entry.setdefault("confidence", 1.0)
        seed_entry.setdefault("reason", "Seed indicator initiating investigation.")
        raw_nodes.append(seed_entry)

    for key in ("connected_nodes", "connected_indicators", "indicators", "nodes", "results", "members"):
        val = data.get(key)
        if isinstance(val, list) and val:
            raw_nodes.extend(v for v in val if isinstance(v, dict))
            break

    indicators: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    if raw_nodes:
        for idx, item in enumerate(raw_nodes):
            if not isinstance(item, dict):
                continue
            node_id = str(item.get("id") or item.get("node_id") or f"ind_{idx + 1}")
            n_type = str(item.get("type") or "unknown").lower()
            value = str(item.get("value") or item.get("indicator") or node_id)
            dedup_key = f"{node_id}|{n_type}|{value}"
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            first_seen = str(item.get("first_seen") or "Unknown")
            conf_raw = (
                item.get("confidence")
                if item.get("confidence") is not None
                else item.get("confidence_score", item.get("score"))
            )
            conf_pct, conf_disp = _normalize_confidence(conf_raw)

            reason_val = (
                item.get("reason")
                or item.get("reasons")
                or item.get("evidence")
                or item.get("explanation")
                or item.get("path_reason")
            )
            if isinstance(reason_val, list):
                reason = "; ".join(_scrub_prohibited_word(str(r)) for r in reason_val if r)
            elif reason_val:
                reason = _scrub_prohibited_word(str(reason_val))
            elif node_id in edge_reasons:
                reason = _scrub_prohibited_word("; ".join(dict.fromkeys(edge_reasons[node_id])))
            else:
                reason = "Linked via infrastructure graph correlation."

            indicators.append(
                {
                    "id": node_id,
                    "type": n_type,
                    "value": value,
                    "first_seen": first_seen,
                    "confidence_pct": round(conf_pct, 1),
                    "confidence": conf_disp,
                    "reason": reason,
                }
            )

    return indicators, edges


def _build_executive_summary(
    subject: str,
    scam_type: str,
    indicators: list[dict[str, Any]],
    timeline: list[dict[str, Any]],
) -> str:
    """Create a plain-language 3-sentence executive summary for a non-technical police officer."""
    total = len(indicators)
    type_counts: dict[str, int] = {}
    for ind in indicators:
        label = _TYPE_PLAIN_LABELS.get(ind["type"], ind["type"])
        type_counts[label] = type_counts.get(label, 0) + 1

    if type_counts:
        top_assets = ", ".join(
            f"{cnt} {lbl}{'s' if cnt > 1 else ''}"
            for lbl, cnt in sorted(type_counts.items(), key=lambda x: -x[1])[:4]
        )
        sentence1 = (
            f"This case dossier summarizes suspected {scam_type} activity linked to {subject}, "
            f"covering {total} connected digital asset{'s' if total != 1 else ''} ({top_assets})."
        )
    else:
        sentence1 = (
            f"This case dossier summarizes suspected {scam_type} activity linked to {subject}, "
            "prepared from currently available investigative records."
        )

    dated = [t for t in timeline if t["first_seen"] not in ("", "Unknown", "N/A")]
    earliest = dated[0]["first_seen"] if dated else "an unrecorded date"
    scored = [ind["confidence_pct"] for ind in indicators if ind["confidence"] != "N/A"]
    if scored:
        avg_conf = sum(scored) / len(scored)
        sentence2 = (
            f"Recorded technical activity begins around {earliest}, and the linked websites, payment handles, "
            f"and contact numbers show an average connection confidence of {avg_conf:.0f}% based on shared infrastructure evidence."
        )
    else:
        sentence2 = (
            f"Recorded technical activity begins around {earliest}, linking the identified websites, payment handles, "
            "and contact numbers through shared hosting, registration, or tracking infrastructure."
        )

    sentence3 = (
        "Officers are advised to log this package on the National Cyber Crime Portal (I4C), "
        "request immediate UPI account freezes through NPCI and partner banks, and issue domain suspension requests via registrars and CERT-In."
    )
    return _scrub_prohibited_word(f"{sentence1} {sentence2} {sentence3}")


def _build_timeline(indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort indicators chronologically by first_seen (undated entries placed last)."""

    def sort_key(ind: dict[str, Any]) -> tuple[int, str, str]:
        fs = ind.get("first_seen") or ""
        is_unknown = 1 if fs in ("", "Unknown", "N/A", "None") else 0
        return (is_unknown, fs, ind.get("value", ""))

    ordered = sorted(indicators, key=sort_key)
    return [
        {
            "first_seen": ind["first_seen"],
            "id": ind["id"],
            "type": ind["type"],
            "value": ind["value"],
            "confidence": ind["confidence"],
            "event": (
                f"First observed {_TYPE_PLAIN_LABELS.get(ind['type'], ind['type'])}: "
                f"{ind['value']} ({ind['reason']})"
            ),
        }
        for ind in ordered
    ]


def _build_agency_next_steps(indicators: list[dict[str, Any]]) -> dict[str, list[str]]:
    domains = [i["value"] for i in indicators if i["type"] == "domain"]
    upis = [i["value"] for i in indicators if i["type"] == "upi"]
    phones = [i["value"] for i in indicators if i["type"] == "phone"]
    ips = [i["value"] for i in indicators if i["type"] == "ip"]

    dom_note = ", ".join(domains[:5]) if domains else "identified deceptive domains"
    upi_note = ", ".join(upis[:5]) if upis else "identified suspect UPI handles"
    phone_note = ", ".join(phones[:5]) if phones else "linked contact numbers"
    ip_note = ", ".join(ips[:5]) if ips else "associated hosting IP addresses"

    return {
        "I4C / National Cyber Crime Portal": [
            "File or update an incident dossier on the National Cyber Crime Reporting Portal (1930 / cybercrime.gov.in) attaching the JSON and PDF indicator annexures.",
            f"Submit cross-state correlation request to I4C Joint Cyber Coordination Team (JCCT) for phone numbers ({phone_note}) and infrastructure ({ip_note}).",
            "Issue preservation notices under Section 94 BNSS to relevant telecom, hosting, and analytics providers to retain logs and subscriber KYC.",
        ],
        "NPCI / Banks for UPI Freeze": [
            f"Raise urgent debit-freeze and lien-marking requests via the Citizen Financial Cyber Crime Reporting System (1930) for UPI handle(s): {upi_note}.",
            "Request NPCI and the respective Payment Service Provider (PSP) banks to furnish linked bank account numbers, IFSC codes, and beneficiary KYC records.",
            "Trace inward and outward settlement trails for mule-account clusters and flag downstream beneficiary accounts for temporary hold pending investigation.",
        ],
        "Domain Registrar / CERT-In for Takedown": [
            f"Send urgent abuse suspension requests to the sponsoring domain registrar(s) and CERT-In for deceptive domain(s): {dom_note}.",
            f"Request DNS suspension (clientHold/serverHold), WHOIS/registration payment logs, and hosting takedown for associated server IP(s): {ip_note}.",
            "Coordinate with CERT-In / DoT for ISP-level access restriction if the registrar does not respond within 24 hours.",
        ],
    }


def _build_takedown_emails(
    subject: str,
    scam_type: str,
    indicators: list[dict[str, Any]],
) -> list[dict[str, str]]:
    domains = [i["value"] for i in indicators if i["type"] == "domain"] or ["suspicious-portal.example"]
    ips = [i["value"] for i in indicators if i["type"] == "ip"] or ["198.51.100.10"]
    upis = [i["value"] for i in indicators if i["type"] == "upi"] or ["suspect-handle@psp.example"]

    domain_list = "\n".join(f"  - {d}" for d in domains[:10])
    ip_list = "\n".join(f"  - {ip}" for ip in ips[:10])
    upi_list = "\n".join(f"  - {u}" for u in upis[:10])

    return [
        {
            "agency": "Domain Registrar & CERT-In",
            "to": "abuse-desk@registrar.example, incident@cert-in.example",
            "cc": "cyber-coord@i4c-desk.example",
            "subject": f"Urgent Suspension & Log Preservation Request: Suspected Impersonation Infrastructure ({subject})",
            "body": _scrub_prohibited_word(
                f"Dear Abuse & Incident Response Team,\n\n"
                f"Our cyber crime investigation unit is reviewing a suspected {scam_type} operation "
                f"linked to '{subject}'. Technical correlation indicates the following domain(s) and hosting "
                f"endpoint(s) are being used for unauthorized solicitation and impersonation:\n\n"
                f"Domains:\n{domain_list}\n\n"
                f"Associated IP Addresses:\n{ip_list}\n\n"
                f"We respectfully request immediate:\n"
                f"1. Emergency suspension (clientHold / serverHold) of the above domain(s) pending investigation.\n"
                f"2. Preservation of registration records, DNS change history, billing metadata, and access logs "
                f"under applicable legal process.\n\n"
                f"Please confirm action taken and provide an acknowledgement reference to:\n"
                f"Investigating Officer Desk | Email: officer.desk@cyberpolice.example | Tel: +91-00000-00000\n\n"
                f"Sincerely,\nCyber Investigation Unit (Reference Case: {subject})"
            ),
        },
        {
            "agency": "NPCI / PSP Banks",
            "to": "nodal-officer@psp-bank.example, upi-compliance@npci-desk.example",
            "cc": "cfc-1930@i4c-desk.example",
            "subject": f"Urgent UPI Handle Freeze & Beneficiary KYC Request ({subject})",
            "body": _scrub_prohibited_word(
                f"Dear Nodal Officer / Compliance Team,\n\n"
                f"In connection with an active inquiry into suspected {scam_type} solicitation linked to "
                f"'{subject}', the following UPI Virtual Payment Address(es) have been observed collecting public funds:\n\n"
                f"UPI Handles:\n{upi_list}\n\n"
                f"Under lawful cyber-financial reporting procedures, we request:\n"
                f"1. Immediate temporary debit freeze / lien marking on the mapped beneficiary bank account(s).\n"
                f"2. Preservation and sharing of underlying account number(s), IFSC, KYC documents, and recent "
                f"transaction settlement logs upon formal Section 94 BNSS requisition.\n\n"
                f"Point of Contact:\n"
                f"Investigating Officer Desk | Email: officer.desk@cyberpolice.example | Tel: +91-00000-00000\n\n"
                f"Sincerely,\nCyber Investigation Unit (Reference Case: {subject})"
            ),
        },
    ]


def _render_pdf_bytes(case_payload: dict[str, Any]) -> bytes:
    """Render the case dossier to PDF bytes using fpdf2."""
    if FPDF is None:
        raise ImportError(
            "fpdf2 is required to generate PDF case files. Install it with: pip install fpdf2"
        )

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Title Banner
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _pdf_safe("CYBER CRIME INVESTIGATION - ONE-CLICK CASE FILE"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(
        0,
        6,
        _pdf_safe(
            f"Subject: {case_payload['subject']}  |  Classification: {case_payload['scam_type']}  |  "
            f"Generated: {case_payload['generated_at_utc']}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(3)

    def section_heading(title: str) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_fill_color(235, 240, 248)
        pdf.cell(0, 8, _pdf_safe(title), fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)

    # (a) Executive Summary
    section_heading("1. Executive Summary (Plain Language)")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 5.5, _pdf_safe(case_payload["executive_summary"]), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # (b) Connected Indicators Table
    section_heading("2. Connected Indicators & Evidence")
    indicators = case_payload["connected_indicators"]
    if not indicators:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "I", 9)
        pdf.cell(0, 6, "No connected indicators supplied.", new_x="LMARGIN", new_y="NEXT")
    else:
        col_widths = [24, 54, 22, 80]  # sum = 180mm (A4 usable width ~ 190mm)
        headers = ["Type", "Indicator Value", "Conf.", "Evidence / Reason"]
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        for w, h in zip(col_widths, headers, strict=True):
            pdf.cell(w, 7, _pdf_safe(h), border=1)
        pdf.ln()

        pdf.set_font("Helvetica", "", 8.5)
        for ind in indicators:
            row_vals = [
                _pdf_safe(ind["type"].upper()),
                _pdf_safe(ind["value"]),
                _pdf_safe(ind["confidence"]),
                _pdf_safe(ind["reason"]),
            ]
            # Render wrapped row cleanly using line height estimation
            pdf.set_x(pdf.l_margin)
            x_start = pdf.get_x()
            y_start = pdf.get_y()
            line_counts = []
            for w, txt in zip(col_widths, row_vals, strict=True):
                lines = pdf.multi_cell(w - 2, 4.5, txt, dry_run=True, output="LINES")
                line_counts.append(max(1, len(lines)))
            row_h = max(line_counts) * 4.5 + 2

            if y_start + row_h > pdf.h - pdf.b_margin:
                pdf.add_page()
                pdf.set_x(pdf.l_margin)
                y_start = pdf.get_y()
                x_start = pdf.get_x()

            curr_x = x_start
            for w, txt in zip(col_widths, row_vals, strict=True):
                pdf.rect(curr_x, y_start, w, row_h)
                pdf.set_xy(curr_x + 1, y_start + 1)
                pdf.multi_cell(w - 2, 4.5, txt, new_x="LMARGIN", new_y="NEXT")
                curr_x += w
            pdf.set_xy(x_start, y_start + row_h)
    pdf.ln(4)

    # (c) Chronological Timeline
    section_heading("3. Chronological Timeline (Sorted by First Seen)")
    timeline = case_payload["chronological_timeline"]
    if not timeline:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "I", 9)
        pdf.cell(0, 6, "No timeline entries available.", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_font("Helvetica", "", 9)
        for item in timeline:
            line = f"[{item['first_seen']}] ({item['type'].upper()}, Conf: {item['confidence']}) {item['event']}"
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(0, 5, _pdf_safe(f"- {line}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # (d) Actionable Next Steps by Agency
    section_heading("4. Actionable Next Steps by Agency")
    for agency, steps in case_payload["actionable_next_steps"].items():
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 6, _pdf_safe(agency), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        for step in steps:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(0, 5, _pdf_safe(f"  * {step}"), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)
    pdf.ln(2)

    # (e) Pre-drafted Takedown Emails
    section_heading("5. Pre-Drafted Takedown & Freeze Request Emails (.example)")
    for email in case_payload["takedown_emails"]:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.multi_cell(0, 5.5, _pdf_safe(f"[{email['agency']}] To: {email['to']}"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(0, 5, _pdf_safe(f"Subject: {email['subject']}"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.multi_cell(0, 4.5, _pdf_safe(email["body"]), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(3)

    return bytes(pdf.output())


def generate_case_file(pivot_or_campaign_data: dict[str, Any]) -> tuple[str, bytes]:
    """Generate a police-ready case dossier as `(json_string, pdf_bytes)`.

    Accepts output dictionaries from either Part A (`pivot_from_seed`) or
    Part B (`unmask_campaigns`), normalizing indicators, timeline, executive summary,
    agency next steps, and pre-drafted `.example` takedown emails.
    """
    data = pivot_or_campaign_data if isinstance(pivot_or_campaign_data, dict) else {}

    seed_obj = data.get("seed")
    if isinstance(seed_obj, dict):
        seed_label = str(seed_obj.get("value") or seed_obj.get("id") or "Unknown Seed")
    elif seed_obj:
        seed_label = str(seed_obj)
    else:
        seed_label = ""

    default_camp_label = (
        f"{data['campaign_id']}: {data['inferred_scam_theme']}"
        if data.get("campaign_id") and data.get("inferred_scam_theme")
        else ""
    )
    subject = _scrub_prohibited_word(
        str(
            data.get("name")
            or data.get("campaign_name")
            or default_camp_label
            or seed_label
            or data.get("campaign_id")
            or "Unlabeled Infrastructure Cluster"
        )
    )
    scam_type = _scrub_prohibited_word(
        str(
            data.get("scam_type")
            or data.get("inferred_scam_theme")
            or data.get("type")
            or "Financial Impersonation / Cyber Solicitation"
        )
    )

    indicators, edges = _extract_indicators_and_edges(data)
    timeline = _build_timeline(indicators)
    executive_summary = _build_executive_summary(subject, scam_type, indicators, timeline)
    next_steps = _build_agency_next_steps(indicators)
    takedown_emails = _build_takedown_emails(subject, scam_type, indicators)

    case_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subject": subject,
        "scam_type": scam_type,
        "executive_summary": executive_summary,
        "indicator_count": len(indicators),
        "edge_count": len(edges),
        "connected_indicators": indicators,
        "chronological_timeline": timeline,
        "actionable_next_steps": next_steps,
        "takedown_emails": takedown_emails,
    }

    json_string = json.dumps(case_payload, indent=2, ensure_ascii=False)
    pdf_bytes = _render_pdf_bytes(case_payload)
    return json_string, pdf_bytes
