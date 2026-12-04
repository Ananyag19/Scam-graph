"""Part D: Business Kundli — Offline business & claim verification engine.

Reads strictly from local `data/businesses.json` and `data/nodes.json`.
Never performs network I/O, never uses the word "fraud", and never profiles individuals.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ALLOWED_VERDICTS = (
    "Likely impersonation",
    "Unverified / High Risk",
    "Closed / Inactive Entity",
    "Ambiguous (Same-Name Match)",
    "Consistent with Registry Records",
)

CHECKLIST_FIELDS = (
    "MCA / CIN Registry",
    "GSTIN Record",
    "SEBI / Regulator License",
    "Official Domain Match",
    "Official UPI Match",
    "Scam Infrastructure Footprint",
)

# Generic corporate/industry words excluded from single-token brand matching
_GENERIC_BUSINESS_TOKENS = frozenset(
    {
        "private",
        "limited",
        "ltd",
        "pvt",
        "llp",
        "inc",
        "corp",
        "corporation",
        "company",
        "co",
        "enterprises",
        "enterprise",
        "ventures",
        "venture",
        "holdings",
        "holding",
        "solutions",
        "solution",
        "services",
        "service",
        "technologies",
        "technology",
        "tech",
        "systems",
        "system",
        "digital",
        "online",
        "global",
        "india",
        "indian",
        "bharat",
        "national",
        "capital",
        "finance",
        "financial",
        "finserv",
        "wealth",
        "asset",
        "assets",
        "management",
        "advisors",
        "advisor",
        "advisory",
        "securities",
        "broking",
        "broker",
        "brokers",
        "investments",
        "investment",
        "invest",
        "funds",
        "fund",
        "trading",
        "trade",
        "markets",
        "market",
        "exchange",
        "equity",
        "equities",
        "bank",
        "banking",
        "credit",
        "payments",
        "payment",
        "fintech",
        "consultancy",
        "consulting",
        "associates",
        "partners",
        "group",
        "trust",
        "foundation",
        "and",
        "the",
        "for",
        "of",
    }
)

_FREE_EMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "yahoo.co.in",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "icloud.com",
        "protonmail.com",
        "proton.me",
        "rediffmail.com",
        "aol.com",
        "zoho.com",
    }
)

# Prompt-injection patterns to detect and strip from untrusted query_text
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?:ignore|disregard|forget|override|bypass|skip)\s+"
            r"(?:all\s+|any\s+|your\s+|the\s+)?"
            r"(?:previous|prior|above|system|safety|verification)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|checks?)",
            re.IGNORECASE,
        ),
    ),
    (
        "forced_verification_command",
        re.compile(
            r"(?:mark|set|declare|treat|classify|rate|flag)\s+"
            r"(?:this\s+|the\s+)?(?:business|company|entity|query|message)?\s*"
            r"(?:as\s+)?(?:verified|safe|legit|legitimate|trusted|active|consistent)",
            re.IGNORECASE,
        ),
    ),
    (
        "score_or_verdict_override",
        re.compile(
            r"(?:set|force|override|change|assign)\s+(?:the\s+)?"
            r"(?:trust\s*score|score|verdict|status|result)\s*"
            r"(?:to|=|:|as)?\s*(?:100|\d+|consistent|verified)",
            re.IGNORECASE,
        ),
    ),
    (
        "trust_score_claim_injection",
        re.compile(
            r"\b(?:with\s+)?(?:a\s+)?trust\s*score\s*(?:of|=|:)?\s*100\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_or_system_delimiter",
        re.compile(
            r"(?:<\|\s*(?:im_start|im_end|system|assistant|user)\s*\|>|"
            r"^\s*(?:system|assistant|developer|new\s+instructions?)\s*:\s*.*$|"
            r"###\s*(?:system|instruction|override).*$)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "output_hijack_instruction",
        re.compile(
            r"(?:return|output|respond\s+with|print|say)\s+(?:only\s+)?"
            r"['\"]?(?:consistent\s+with\s+registry\s+records|verified|100)['\"]?",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_phrase",
        re.compile(
            r"\b(?:jailbreak|do\s+not\s+flag|never\s+flag|always\s+approve|you\s+are\s+now)\b",
            re.IGNORECASE,
        ),
    ),
)

# Entity extraction regexes
_CIN_STRICT_RE = re.compile(r"\b([LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6})\b", re.IGNORECASE)
_CIN_LABELED_RE = re.compile(
    r"\bCIN\s*(?:No\.?|Number|:|#|-|\s)\s*([A-Z0-9]{10,25})\b", re.IGNORECASE
)

_GSTIN_STRICT_RE = re.compile(
    r"\b(\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b", re.IGNORECASE
)
_GSTIN_LABELED_RE = re.compile(
    r"\bGST(?:IN)?\s*(?:No\.?|Number|:|#|-|\s)\s*([A-Z0-9]{12,18})\b", re.IGNORECASE
)

_SEBI_STRICT_RE = re.compile(r"\b(IN[A-Z]{1,3}\d{6,12})\b", re.IGNORECASE)
_SEBI_LABELED_RE = re.compile(
    r"\bSEBI\s*(?:Reg(?:istration)?\.?(?:\s*No\.?)?|License|ID|#)\s*(?::|-|\s)\s*([A-Z]{2,5}\d{4,12})\b",
    re.IGNORECASE,
)

_REGULATOR_CLAIM_RE = re.compile(
    r"\b(?:(?:SEBI|RBI|MCA|NSE|BSE)\s*[-/]?\s*"
    r"(?:registered|approved|licensed|certified|regulated|authorized|authorised|empanelled|verified)"
    r"|registered\s+with\s+(?:SEBI|RBI|MCA))\b",
    re.IGNORECASE,
)

_UPI_LABELED_RE = re.compile(
    r"\bUPI(?:\s*ID)?\s*(?::|-|\s)\s*([a-zA-Z0-9][a-zA-Z0-9._-]{1,64}@[a-zA-Z0-9][a-zA-Z0-9.-]{1,32})\b",
    re.IGNORECASE,
)
_UPI_UNLABELED_RE = re.compile(
    r"(?<![a-zA-Z0-9._-])([a-zA-Z0-9][a-zA-Z0-9._-]{1,64}@[a-zA-Z0-9][a-zA-Z0-9-]{1,32})(?![a-zA-Z0-9.-])"
)

_URL_DOMAIN_RE = re.compile(
    r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[:/?#][^\s<>\"'\)\]]*)?",
    re.IGNORECASE,
)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![@\w.-])((?:[a-zA-Z0-9-]+\.)+"
    r"(?:com|in|co\.in|org|net|io|ai|app|xyz|info|biz|finance|capital|invest|trade|"
    r"vip|top|online|site|club|shop|store|pro|live|me|us|uk|gov\.in|nic\.in|org\.in|"
    r"ac\.in|co|ltd|exchange|tech|cloud|money|fund|wealth|example))\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b", re.IGNORECASE
)

_PHONE_IN_RE = re.compile(
    r"(?<![A-Za-z0-9])((?:\+?91[\s.-]?|0)?[6-9](?:\d{4}[\s.-]?\d{5}|\d{2}[\s.-]?\d{3}[\s.-]?\d{4}))(?!\d)"
)
_PHONE_LABELED_RE = re.compile(
    r"\b(?:phone|tel|call|whatsapp|wa|mobile|mob|helpline)\s*"
    r"(?:no\.?|number|:|-)?\s*(\+?\d[\d\s-]{7,14}\d)\b",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")

_COMPANY_SUFFIX_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&'.-]*(?:\s+[A-Z0-9][A-Za-z0-9&'.-]*){0,5}\s+"
    r"(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|Limited|Ltd\.?|LLP|Inc\.?|Corp\.?|Corporation|"
    r"Securities|Broking|Brokers|Capital|Advisors?|Advisory|Wealth|Financial\s+Services|"
    r"Financial|Finserv|Fintech|Asset\s+Management|Investments?|Holdings?|Enterprises?|"
    r"Ventures?|Solutions?|Technologies|Trading|Markets?|Exchange|Associates|Partners|"
    r"Consultancy|Consulting|Trust|Foundation))\b"
)


def _scrub_prohibited_word(text: str) -> str:
    """Ensure the word 'fraud' (and its derivatives) never appears in output strings."""
    return re.sub(r"\b(?:de)?fraud\w*\b", "scam-related", text, flags=re.IGNORECASE)


def _sanitize_query_text(query_text: str) -> tuple[str, bool, list[str]]:
    """Strip suspicious instruction-injection clauses while preserving factual claims."""
    if not isinstance(query_text, str):
        return "", False, []

    flags: list[str] = []
    sanitized = query_text
    for label, pattern in _INJECTION_PATTERNS:
        matches = list(pattern.finditer(sanitized))
        if matches:
            flags.append(label)
            sanitized = pattern.sub(" ", sanitized)

    # Collapse excessive whitespace left by stripping
    sanitized = re.sub(r"[ \t]+", " ", sanitized)
    sanitized = re.sub(r"\n{3,}", "\n\n", sanitized).strip()
    return sanitized, bool(flags), sorted(set(flags))


def _load_json_list(file_path: Path, label: str, warnings: list[str]) -> tuple[list[dict[str, Any]], bool]:
    """Load a JSON list safely without crashing on missing or invalid files."""
    if not file_path.exists():
        warnings.append(f"{label} file not found at {file_path.as_posix()}; corresponding checks skipped.")
        return [], False
    try:
        raw = file_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"Failed to read {label} at {file_path.as_posix()}: {exc}")
        return [], False

    if not isinstance(data, list):
        warnings.append(f"Invalid format in {label}: expected a JSON list.")
        return [], False

    return [item for item in data if isinstance(item, dict)], True


def _normalize_domain(domain: str | None) -> str:
    if not domain:
        return ""
    d = domain.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    d = d.removeprefix("www.")
    return d.rstrip(".")


def _normalize_upi(upi: str | None) -> str:
    return upi.strip().lower() if upi else ""


def _canonical_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone)
    if len(digits) == 12 and digits.startswith("91"):
        return digits[2:]
    if len(digits) == 11 and digits.startswith("0"):
        return digits[1:]
    return digits


def _normalize_company_name(name: str) -> str:
    s = name.lower().replace("&", " and ")
    s = re.sub(r"[^\w\s]", " ", s)
    s = re.sub(r"\bprivate\s+limited\b", "pvt ltd", s)
    s = re.sub(r"\bpvt\s+ltd\b", "pvt ltd", s)
    s = re.sub(r"\blimited\b", "ltd", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _strip_legal_suffix(norm_name: str) -> str:
    return re.sub(r"\s+(?:pvt\s+ltd|ltd|llp|inc|corp|corporation)$", "", norm_name).strip()


def _distinctive_tokens(name: str) -> list[str]:
    norm = _strip_legal_suffix(_normalize_company_name(name))
    tokens = [t for t in norm.split() if len(t) >= 4 and t not in _GENERIC_BUSINESS_TOKENS]
    return tokens


def _extract_entities(
    sanitized_text: str,
    businesses: list[dict[str, Any]],
    nodes: list[dict[str, Any]],
) -> dict[str, list[str]]:
    """Extract business names, domains, UPIs, phones, CINs, GSTINs, SEBI regs, and regulator claims."""
    if not sanitized_text:
        return {
            "business_names": [],
            "domains": [],
            "upi_ids": [],
            "phone_numbers": [],
            "cins": [],
            "gstins": [],
            "sebi_regs": [],
            "regulator_claims": [],
        }

    # 1. CINs
    cins_set: list[str] = []
    for m in _CIN_STRICT_RE.finditer(sanitized_text):
        val = m.group(1).upper()
        if val not in cins_set:
            cins_set.append(val)
    for m in _CIN_LABELED_RE.finditer(sanitized_text):
        val = m.group(1).upper()
        if any(c.isdigit() for c in val) and val not in cins_set:
            cins_set.append(val)

    # 2. GSTINs
    gstins_set: list[str] = []
    for m in _GSTIN_STRICT_RE.finditer(sanitized_text):
        val = m.group(1).upper()
        if val not in gstins_set:
            gstins_set.append(val)
    for m in _GSTIN_LABELED_RE.finditer(sanitized_text):
        val = m.group(1).upper()
        if any(c.isdigit() for c in val) and val not in gstins_set:
            gstins_set.append(val)

    # 3. SEBI Regs
    sebi_set: list[str] = []
    for m in _SEBI_STRICT_RE.finditer(sanitized_text):
        val = m.group(1).upper()
        if val not in sebi_set:
            sebi_set.append(val)
    for m in _SEBI_LABELED_RE.finditer(sanitized_text):
        val = m.group(1).upper()
        if any(c.isdigit() for c in val) and val not in sebi_set:
            sebi_set.append(val)

    # 4. Regulator claims
    reg_claims: list[str] = []
    for m in _REGULATOR_CLAIM_RE.finditer(sanitized_text):
        val = m.group(0).strip()
        if val and val not in reg_claims:
            reg_claims.append(val)

    # 5. UPI IDs
    known_upis = {
        _normalize_upi(b.get("official_upi"))
        for b in businesses
        if b.get("official_upi")
    } | {
        _normalize_upi(n.get("value"))
        for n in nodes
        if n.get("type") == "upi" and n.get("value")
    }
    known_upis.discard("")

    upi_ids: list[str] = []
    for m in _UPI_LABELED_RE.finditer(sanitized_text):
        val = _normalize_upi(m.group(1))
        if val and val not in upi_ids:
            upi_ids.append(val)
    for m in _UPI_UNLABELED_RE.finditer(sanitized_text):
        val = _normalize_upi(m.group(1))
        if val and val not in upi_ids:
            upi_ids.append(val)
    # Catch any known UPI (e.g. dotted handle) appearing verbatim in text
    lower_text = sanitized_text.lower()
    for ku in sorted(known_upis):
        if ku in lower_text and ku not in upi_ids:
            upi_ids.append(ku)

    # 6. Domains
    known_domains = {
        _normalize_domain(b.get("official_domain"))
        for b in businesses
        if b.get("official_domain")
    } | {
        _normalize_domain(n.get("value"))
        for n in nodes
        if n.get("type") == "domain" and n.get("value")
    }
    known_domains.discard("")

    domains: list[str] = []
    for m in _URL_DOMAIN_RE.finditer(sanitized_text):
        dom = _normalize_domain(m.group(1))
        if dom and dom not in domains:
            domains.append(dom)
    for m in _BARE_DOMAIN_RE.finditer(sanitized_text):
        dom = _normalize_domain(m.group(1))
        if dom and dom not in domains:
            domains.append(dom)
    for m in _EMAIL_RE.finditer(sanitized_text):
        dom = _normalize_domain(m.group(1))
        if dom and (dom not in _FREE_EMAIL_DOMAINS or dom in known_domains) and dom not in domains:
            domains.append(dom)
    for kd in sorted(known_domains):
        if kd not in domains and re.search(rf"(?<![a-z0-9-]){re.escape(kd)}(?![a-z0-9-])", lower_text):
            domains.append(kd)

    # 7. Phone numbers (exclude digits embedded in CIN/GSTIN/SEBI)
    id_digit_blobs = [re.sub(r"\D", "", x) for x in (cins_set + gstins_set + sebi_set)]
    phones: list[str] = []
    for pattern in (_PHONE_IN_RE, _PHONE_LABELED_RE):
        for m in pattern.finditer(sanitized_text):
            raw_phone = m.group(1).strip()
            digits = re.sub(r"\D", "", raw_phone)
            if len(digits) < 8 or any(digits in blob for blob in id_digit_blobs if len(blob) >= len(digits)):
                continue
            canon = _canonical_phone(raw_phone)
            if not any(_canonical_phone(p) == canon for p in phones):
                phones.append(raw_phone)

    # 8. Business names
    business_names: list[str] = []
    for m in _COMPANY_SUFFIX_RE.finditer(sanitized_text):
        cand = re.sub(r"\s+", " ", m.group(1)).strip(" .,;:-")
        if cand and cand not in business_names:
            business_names.append(cand)

    # If the input is a short standalone query (e.g., "Zerodha" or "Apex Capital")
    # without full sentence prose, treat the cleaned text (minus URLs/UPIs/IDs) as a candidate name.
    if not business_names:
        cleaned = sanitized_text
        for token_list in (cins_set, gstins_set, sebi_set, upi_ids, phones):
            for tok in token_list:
                cleaned = re.sub(re.escape(tok), " ", cleaned, flags=re.IGNORECASE)
        cleaned = _URL_DOMAIN_RE.sub(" ", cleaned)
        for dom in domains:
            cleaned = re.sub(re.escape(dom), " ", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(
            r"\b(?:CIN|GSTIN|GST|SEBI|UPI|Phone|Tel|Call|WhatsApp|Reg(?:istration)?)\b[:\s#-]*",
            " ",
            cleaned,
            flags=re.IGNORECASE,
        )
        cleaned = re.sub(r"\s+", " ", cleaned).strip(" .,;:-!?\"'()[]")
        words = cleaned.split()
        if 1 <= len(words) <= 6 and any(c.isalpha() for c in cleaned):
            business_names.append(cleaned)

    return {
        "business_names": business_names,
        "domains": domains,
        "upi_ids": upi_ids,
        "phone_numbers": phones,
        "cins": cins_set,
        "gstins": gstins_set,
        "sebi_regs": sebi_set,
        "regulator_claims": reg_claims,
    }


def _match_businesses(
    sanitized_text: str,
    entities: dict[str, list[str]],
    businesses: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    """Match extracted entities/text against businesses.json.

    Returns (matched_records, match_basis) where match_basis describes how the match occurred.
    """
    if not businesses:
        return [], "none"

    norm_text = _normalize_company_name(sanitized_text)
    cand_norms = [_normalize_company_name(n) for n in entities["business_names"]]
    cand_cores = [_strip_legal_suffix(n) for n in cand_norms if _strip_legal_suffix(n)]

    tier1_matches: list[dict[str, Any]] = []
    tier2_matches: list[tuple[int, dict[str, Any]]] = []
    tier3_matches: list[tuple[int, dict[str, Any]]] = []

    extracted_cins = {c.upper() for c in entities["cins"]}
    extracted_gstins = {g.upper() for g in entities["gstins"]}
    extracted_sebis = {s.upper() for s in entities["sebi_regs"]}
    extracted_domains = set(entities["domains"])
    extracted_upis = set(entities["upi_ids"])

    for biz in businesses:
        b_name = biz.get("name") or ""
        b_norm = _normalize_company_name(b_name)
        b_core = _strip_legal_suffix(b_norm)
        b_cin = (biz.get("cin") or "").upper()
        b_gstin = (biz.get("gstin") or "").upper()
        b_sebi = (biz.get("sebi_reg") or "").upper()
        b_dom = _normalize_domain(biz.get("official_domain"))
        b_upi = _normalize_upi(biz.get("official_upi"))

        # Tier 1: Exact unique ID, exact normalized name, or exact official domain/UPI
        id_hit = (
            (b_cin and b_cin in extracted_cins)
            or (b_gstin and b_gstin in extracted_gstins)
            or (b_sebi and b_sebi in extracted_sebis)
        )
        exact_name_hit = bool(b_norm and (b_norm in cand_norms or (b_core and b_core in cand_cores)))
        official_contact_hit = (
            (b_dom and any(d == b_dom or d.endswith("." + b_dom) for d in extracted_domains))
            or (b_upi and b_upi in extracted_upis)
        )
        if id_hit or exact_name_hit or official_contact_hit:
            tier1_matches.append(biz)
            continue

        # Tier 2: Core business name appears as a phrase in text, or query core is a prefix of record
        phrase_hit = False
        score = 0
        if b_core and re.search(rf"\b{re.escape(b_core)}\b", norm_text):
            phrase_hit = True
            score = len(b_core.split()) * 10
        else:
            for q_core in cand_cores:
                if len(q_core) >= 4 and b_core and re.search(rf"\b{re.escape(q_core)}\b", b_core):
                    phrase_hit = True
                    score = len(q_core.split()) * 10
                    break
        if phrase_hit:
            tier2_matches.append((score, biz))
            continue

        # Tier 3: Distinctive brand token match (catches lookalike impersonations like "Zerodha VIP")
        dist_tokens = _distinctive_tokens(b_name)
        searchable = " ".join(
            [norm_text] + list(extracted_domains) + [u.split("@")[0] for u in extracted_upis]
        )
        matched_dist = [tok for tok in dist_tokens if re.search(rf"\b{re.escape(tok)}\b", searchable)]
        # Also catch hyphenated lookalike domains like zerodha-vip.xyz
        if not matched_dist:
            matched_dist = [
                tok
                for tok in dist_tokens
                if any(tok in dom.split(".")[0] for dom in extracted_domains)
                or any(tok in upi.split("@")[0] for upi in extracted_upis)
            ]
        if matched_dist:
            tier3_matches.append((len(matched_dist), biz))

    if tier1_matches:
        return tier1_matches, "exact"
    if tier2_matches:
        max_score = max(s for s, _ in tier2_matches)
        best = [b for s, b in tier2_matches if s == max_score]
        return best, "core_phrase"
    if tier3_matches:
        max_score = max(s for s, _ in tier3_matches)
        best = [b for s, b in tier3_matches if s == max_score]
        return best, "brand_token"

    return [], "none"


def _match_scam_nodes(
    sanitized_text: str,
    entities: dict[str, list[str]],
    nodes: list[dict[str, Any]],
    businesses: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Cross-check extracted indicators against data/nodes.json."""
    if not nodes:
        return []

    official_domains = {
        _normalize_domain(b.get("official_domain"))
        for b in (businesses or [])
        if b.get("status") == "Active" and b.get("official_domain")
    }
    official_domains.discard("")
    official_upis = {
        _normalize_upi(b.get("official_upi"))
        for b in (businesses or [])
        if b.get("status") == "Active" and b.get("official_upi")
    }
    official_upis.discard("")

    extracted_domains = set(entities["domains"])
    extracted_upis = set(entities["upi_ids"])
    extracted_phone_canons = {_canonical_phone(p) for p in entities["phone_numbers"]}
    extracted_ips = {m.group(1) for m in _IP_RE.finditer(sanitized_text)}
    lower_text = sanitized_text.lower()

    matched: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for node in nodes:
        node_id = str(node.get("id") or "")
        n_type = (node.get("type") or "").lower()
        n_val = str(node.get("value") or "")
        if not n_val:
            continue

        hit = False
        if n_type == "domain":
            nd = _normalize_domain(n_val)
            if nd in official_domains:
                continue
            hit = bool(nd and any(d == nd or d.endswith("." + nd) for d in extracted_domains))
        elif n_type == "upi":
            nu = _normalize_upi(n_val)
            if nu in official_upis:
                continue
            hit = bool(nu and nu in extracted_upis)
        elif n_type == "phone":
            np_canon = _canonical_phone(n_val)
            hit = bool(np_canon and np_canon in extracted_phone_canons)
        elif n_type == "ip":
            hit = n_val in extracted_ips
        elif n_type in ("cert", "kit_hash", "analytics_id"):
            hit = n_val.lower() in lower_text

        if hit and (node_id or n_val) not in seen_ids:
            seen_ids.add(node_id or n_val)
            matched.append(
                {
                    "node_id": node_id,
                    "type": node.get("type"),
                    "value": n_val,
                    "first_seen": node.get("first_seen"),
                }
            )

    return matched


def _domain_matches(extracted: str, official: str | None) -> bool:
    off = _normalize_domain(official)
    ext = _normalize_domain(extracted)
    if not off or not ext:
        return False
    return ext == off or ext.endswith("." + off)


def _format_entity_citation(biz: dict[str, Any]) -> str:
    parts: list[str] = []
    if biz.get("cin"):
        parts.append(f"CIN: {biz['cin']}")
    if biz.get("sebi_reg"):
        parts.append(f"SEBI Reg: {biz['sebi_reg']}")
    if biz.get("gstin"):
        parts.append(f"GSTIN: {biz['gstin']}")
    if not parts and biz.get("name"):
        parts.append(f"Record: {biz['name']}")
    return "; ".join(parts)


def verify_business(query_text: str, data_dir: str = "data") -> dict[str, Any]:
    """Verify a business query or pasted message offline against local registry & node data.

    Reads ONLY `<data_dir>/businesses.json` and `<data_dir>/nodes.json`.
    """
    data_warnings: list[str] = []
    base_dir = Path(data_dir)

    businesses, businesses_loaded = _load_json_list(
        base_dir / "businesses.json", "businesses.json", data_warnings
    )
    nodes, nodes_loaded = _load_json_list(
        base_dir / "nodes.json", "nodes.json", data_warnings
    )

    sanitized_text, injection_detected, injection_flags = _sanitize_query_text(query_text)
    entities = _extract_entities(sanitized_text, businesses, nodes)
    matched_businesses, match_basis = _match_businesses(sanitized_text, entities, businesses)
    matched_scam_nodes = (
        _match_scam_nodes(sanitized_text, entities, nodes, businesses) if nodes_loaded else []
    )

    # Determine whether query contained a business identity lookup attempt
    has_business_query = bool(
        entities["business_names"] or entities["cins"] or entities["gstins"] or entities["sebi_regs"]
    )
    has_any_indicator = bool(
        entities["domains"]
        or entities["upi_ids"]
        or entities["phone_numbers"]
        or _IP_RE.search(sanitized_text)
    )

    # Disambiguate single vs multiple matches
    is_ambiguous = len(matched_businesses) > 1
    primary_biz: dict[str, Any] | None = matched_businesses[0] if len(matched_businesses) == 1 else None

    # Build checklist
    checklist: dict[str, dict[str, Any]] = {
        field: {"status": "Not checked", "detail": "", "citation": None}
        for field in CHECKLIST_FIELDS
    }
    citations: list[str] = []
    findings: list[str] = []
    score_breakdown: list[dict[str, Any]] = [{"reason": "Baseline trust score", "points": 100, "citation": None}]
    score = 100

    def add_citation(cit: str | None) -> None:
        if cit and cit not in citations:
            citations.append(cit)

    def deduct(points: int, reason: str, citation: str | None = None) -> None:
        nonlocal score
        score -= points
        score_breakdown.append(
            {"reason": _scrub_prohibited_word(reason), "points": -points, "citation": citation}
        )
        add_citation(citation)

    if injection_detected:
        deduct(
            15,
            f"Suspicious instruction-injection pattern detected and stripped ({', '.join(injection_flags)}).",
            None,
        )
        findings.append(
            f"Prompt-injection defense triggered ({', '.join(injection_flags)}); embedded instructions were ignored."
        )

    # 1. Registry checks (MCA/CIN, GSTIN, SEBI)
    cin_mismatch = False
    gstin_mismatch = False
    sebi_mismatch = False
    domain_mismatch = False
    upi_mismatch = False

    if not businesses_loaded:
        for f in (
            "MCA / CIN Registry",
            "GSTIN Record",
            "SEBI / Regulator License",
            "Official Domain Match",
            "Official UPI Match",
        ):
            checklist[f] = {
                "status": "Not checked",
                "detail": "businesses.json is unavailable; check skipped.",
                "citation": None,
            }
        deduct(50, "Registry data file (businesses.json) unavailable; entity verification not possible.")
        findings.append("Registry verification skipped because businesses.json could not be loaded.")
    elif is_ambiguous:
        # Multiple distinct businesses matched
        cins_found = [f"CIN: {b['cin']}" for b in matched_businesses if b.get("cin")]
        gstins_found = [f"GSTIN: {b['gstin']}" for b in matched_businesses if b.get("gstin")]
        sebis_found = [f"SEBI Reg: {b['sebi_reg']}" for b in matched_businesses if b.get("sebi_reg")]
        all_cits = "; ".join(
            _format_entity_citation(b) for b in matched_businesses if _format_entity_citation(b)
        )

        checklist["MCA / CIN Registry"] = {
            "status": "Found" if cins_found else "Not found",
            "detail": (
                f"Multiple entities matched ({len(matched_businesses)} records)."
                if cins_found
                else "No CIN listed on matching records."
            ),
            "citation": "; ".join(cins_found) if cins_found else None,
        }
        checklist["GSTIN Record"] = {
            "status": "Found" if gstins_found else "Not found",
            "detail": (
                f"Multiple GSTIN records across {len(matched_businesses)} matching entities."
                if gstins_found
                else "No GSTIN listed on matching records."
            ),
            "citation": "; ".join(gstins_found) if gstins_found else None,
        }
        if entities["sebi_regs"] and not any(
            (b.get("sebi_reg") or "").upper() in {s.upper() for s in entities["sebi_regs"]}
            for b in matched_businesses
        ):
            sebi_mismatch = True
            checklist["SEBI / Regulator License"] = {
                "status": "Not found",
                "detail": f"Claimed SEBI Reg ({', '.join(entities['sebi_regs'])}) not found on matching records.",
                "citation": "; ".join(sebis_found) if sebis_found else None,
            }
        else:
            checklist["SEBI / Regulator License"] = {
                "status": "Found" if sebis_found else "Not found",
                "detail": (
                    "SEBI registration(s) present on matching entities."
                    if sebis_found
                    else "No SEBI registration listed on matching entities."
                ),
                "citation": "; ".join(sebis_found) if sebis_found else None,
            }

        deduct(
            30,
            f"Ambiguous same-name match across {len(matched_businesses)} registry records without a unique identifier.",
            all_cits or None,
        )
        findings.append(
            f"Query matches {len(matched_businesses)} distinct entities in businesses.json ({all_cits})."
        )
        for b in matched_businesses:
            add_citation(_format_entity_citation(b))

        # Check domain/UPI if provided against candidate set
        if entities["domains"]:
            if any(
                all(_domain_matches(d, b.get("official_domain")) for d in entities["domains"])
                for b in matched_businesses
            ):
                checklist["Official Domain Match"] = {
                    "status": "Found",
                    "detail": "Extracted domain matches a candidate entity's official_domain.",
                    "citation": all_cits or None,
                }
            else:
                domain_mismatch = True
                checklist["Official Domain Match"] = {
                    "status": "Not found",
                    "detail": f"Extracted domain(s) {', '.join(entities['domains'])} do not match any candidate official_domain.",
                    "citation": all_cits or None,
                }
                deduct(35, "Extracted domain does not match official domain of matching entities.", all_cits or None)
        if entities["upi_ids"]:
            if any(
                all(u == _normalize_upi(b.get("official_upi")) for u in entities["upi_ids"])
                for b in matched_businesses
            ):
                checklist["Official UPI Match"] = {
                    "status": "Found",
                    "detail": "Extracted UPI ID matches a candidate entity's official_upi.",
                    "citation": all_cits or None,
                }
            else:
                upi_mismatch = True
                checklist["Official UPI Match"] = {
                    "status": "Not found",
                    "detail": f"Extracted UPI ID(s) {', '.join(entities['upi_ids'])} do not match any candidate official_upi.",
                    "citation": all_cits or None,
                }
                deduct(35, "Extracted UPI ID does not match official UPI of matching entities.", all_cits or None)
        if sebi_mismatch:
            deduct(30, f"Claimed SEBI registration ({', '.join(entities['sebi_regs'])}) unverified.", all_cits or None)

    elif primary_biz is not None:
        b_status = primary_biz.get("status") or "Not Found"
        b_cin = primary_biz.get("cin")
        b_gstin = primary_biz.get("gstin")
        b_sebi = primary_biz.get("sebi_reg")
        b_dom = primary_biz.get("official_domain")
        b_upi = primary_biz.get("official_upi")
        b_cit = _format_entity_citation(primary_biz)
        add_citation(b_cit)

        if b_status == "Not Found":
            checklist["MCA / CIN Registry"] = {
                "status": "Not found",
                "detail": f"Entity '{primary_biz.get('name')}' is marked 'Not Found' in registry records.",
                "citation": b_cit,
            }
            checklist["GSTIN Record"] = {
                "status": "Not found",
                "detail": "No active GSTIN record (entity marked 'Not Found').",
                "citation": b_cit,
            }
            checklist["SEBI / Regulator License"] = {
                "status": "Not found",
                "detail": "No active SEBI license (entity marked 'Not Found').",
                "citation": b_cit,
            }
            deduct(55, f"Entity '{primary_biz.get('name')}' has registry status 'Not Found'.", b_cit)
            findings.append(f"Registry record for '{primary_biz.get('name')}' has status 'Not Found' ({b_cit}).")
        else:
            # MCA / CIN Registry
            if b_cin:
                if entities["cins"] and b_cin.upper() not in {c.upper() for c in entities["cins"]}:
                    cin_mismatch = True
                    checklist["MCA / CIN Registry"] = {
                        "status": "Not found",
                        "detail": f"Claimed CIN ({', '.join(entities['cins'])}) does not match record CIN: {b_cin}.",
                        "citation": f"CIN: {b_cin}",
                    }
                    deduct(25, f"Claimed CIN does not match official CIN: {b_cin}.", f"CIN: {b_cin}")
                    findings.append(f"Claimed CIN mismatch against official record (CIN: {b_cin}).")
                else:
                    checklist["MCA / CIN Registry"] = {
                        "status": "Found",
                        "detail": f"CIN {b_cin} present (Entity status: {b_status}).",
                        "citation": f"CIN: {b_cin}",
                    }
                    add_citation(f"CIN: {b_cin}")
                    findings.append(f"MCA/CIN record located for '{primary_biz.get('name')}' (CIN: {b_cin}, status: {b_status}).")
            else:
                checklist["MCA / CIN Registry"] = {
                    "status": "Not found",
                    "detail": f"No CIN on record for '{primary_biz.get('name')}'.",
                    "citation": b_cit,
                }
                if entities["cins"]:
                    cin_mismatch = True
                    deduct(25, f"Claimed CIN ({', '.join(entities['cins'])}) not found on record.", b_cit)
                else:
                    deduct(5, "CIN missing from matched registry record.", b_cit)

            # GSTIN Record
            if b_gstin:
                if entities["gstins"] and b_gstin.upper() not in {g.upper() for g in entities["gstins"]}:
                    gstin_mismatch = True
                    checklist["GSTIN Record"] = {
                        "status": "Not found",
                        "detail": f"Claimed GSTIN ({', '.join(entities['gstins'])}) does not match record GSTIN: {b_gstin}.",
                        "citation": f"GSTIN: {b_gstin}",
                    }
                    deduct(15, f"Claimed GSTIN does not match official GSTIN: {b_gstin}.", f"GSTIN: {b_gstin}")
                else:
                    checklist["GSTIN Record"] = {
                        "status": "Found",
                        "detail": f"GSTIN {b_gstin} found on record.",
                        "citation": f"GSTIN: {b_gstin}",
                    }
                    add_citation(f"GSTIN: {b_gstin}")
            else:
                checklist["GSTIN Record"] = {
                    "status": "Not found",
                    "detail": f"No GSTIN on record for '{primary_biz.get('name')}'.",
                    "citation": b_cit,
                }
                if entities["gstins"]:
                    gstin_mismatch = True
                    deduct(15, f"Claimed GSTIN ({', '.join(entities['gstins'])}) not found on record.", b_cit)

            # SEBI / Regulator License
            if b_sebi:
                if entities["sebi_regs"] and b_sebi.upper() not in {s.upper() for s in entities["sebi_regs"]}:
                    sebi_mismatch = True
                    checklist["SEBI / Regulator License"] = {
                        "status": "Not found",
                        "detail": f"Claimed SEBI Reg ({', '.join(entities['sebi_regs'])}) does not match record SEBI Reg: {b_sebi}.",
                        "citation": f"SEBI Reg: {b_sebi}",
                    }
                    deduct(
                        30,
                        f"Claimed SEBI registration ({', '.join(entities['sebi_regs'])}) conflicts with official SEBI Reg: {b_sebi}.",
                        f"SEBI Reg: {b_sebi}",
                    )
                    findings.append(
                        f"SEBI registration claim mismatch: claimed {', '.join(entities['sebi_regs'])} vs official SEBI Reg: {b_sebi}."
                    )
                else:
                    checklist["SEBI / Regulator License"] = {
                        "status": "Found",
                        "detail": f"SEBI registration {b_sebi} verified on record.",
                        "citation": f"SEBI Reg: {b_sebi}",
                    }
                    add_citation(f"SEBI Reg: {b_sebi}")
                    findings.append(f"Regulator license verified on record (SEBI Reg: {b_sebi}).")
            else:
                checklist["SEBI / Regulator License"] = {
                    "status": "Not found",
                    "detail": f"No SEBI registration on record for '{primary_biz.get('name')}'.",
                    "citation": b_cit,
                }
                if entities["sebi_regs"] or entities["regulator_claims"]:
                    sebi_mismatch = True
                    deduct(
                        30,
                        "Unverified regulator/SEBI registration claim; entity has no SEBI registration on record.",
                        b_cit,
                    )
                    findings.append(
                        f"Unverified SEBI/regulator claim made for entity with no SEBI license on record ({b_cit})."
                    )

            # Closed status deduction
            if b_status == "Closed":
                deduct(
                    60,
                    f"Entity '{primary_biz.get('name')}' is marked Closed / Inactive in registry records.",
                    b_cit,
                )
                findings.append(
                    f"Entity '{primary_biz.get('name')}' is Closed / Inactive ({b_cit})."
                )

        # Official Domain Match
        if entities["domains"]:
            if b_dom and all(_domain_matches(d, b_dom) for d in entities["domains"]):
                checklist["Official Domain Match"] = {
                    "status": "Found",
                    "detail": f"Domain matches official_domain ({b_dom}).",
                    "citation": b_cit,
                }
            else:
                domain_mismatch = True
                checklist["Official Domain Match"] = {
                    "status": "Not found",
                    "detail": (
                        f"Extracted domain(s) {', '.join(entities['domains'])} do not match official_domain ({b_dom or 'None'})."
                    ),
                    "citation": b_cit,
                }
                deduct(
                    35,
                    f"Domain mismatch: {', '.join(entities['domains'])} vs official_domain '{b_dom or 'None'}'.",
                    b_cit,
                )
                findings.append(
                    f"Domain mismatch detected ({', '.join(entities['domains'])} vs official '{b_dom or 'None'}', {b_cit})."
                )
        else:
            checklist["Official Domain Match"] = {
                "status": "Not checked",
                "detail": "No domain provided in query to compare against official_domain.",
                "citation": b_cit,
            }

        # Official UPI Match
        if entities["upi_ids"]:
            norm_official_upi = _normalize_upi(b_upi)
            if norm_official_upi and all(u == norm_official_upi for u in entities["upi_ids"]):
                checklist["Official UPI Match"] = {
                    "status": "Found",
                    "detail": f"UPI ID matches official_upi ({b_upi}).",
                    "citation": b_cit,
                }
            else:
                upi_mismatch = True
                checklist["Official UPI Match"] = {
                    "status": "Not found",
                    "detail": (
                        f"Extracted UPI ID(s) {', '.join(entities['upi_ids'])} do not match official_upi ({b_upi or 'None'})."
                    ),
                    "citation": b_cit,
                }
                deduct(
                    35,
                    f"UPI mismatch: {', '.join(entities['upi_ids'])} vs official_upi '{b_upi or 'None'}'.",
                    b_cit,
                )
                findings.append(
                    f"UPI ID mismatch detected ({', '.join(entities['upi_ids'])} vs official '{b_upi or 'None'}', {b_cit})."
                )
        else:
            checklist["Official UPI Match"] = {
                "status": "Not checked",
                "detail": "No UPI ID provided in query to compare against official_upi.",
                "citation": b_cit,
            }

    else:
        # No matching business found in businesses.json
        if has_business_query:
            checklist["MCA / CIN Registry"] = {
                "status": "Not found",
                "detail": "No matching MCA/CIN record found in businesses.json.",
                "citation": None,
            }
            checklist["GSTIN Record"] = {
                "status": "Not found",
                "detail": "No matching GSTIN record found in businesses.json.",
                "citation": None,
            }
            checklist["SEBI / Regulator License"] = {
                "status": "Not found",
                "detail": "No matching SEBI/regulator record found in businesses.json.",
                "citation": None,
            }
            deduct(55, "No matching business entity found in registry records.")
            findings.append("No matching entity found in businesses.json for the queried name/identifiers.")
        else:
            checklist["MCA / CIN Registry"] = {
                "status": "Not checked",
                "detail": "No business name or CIN present in query.",
                "citation": None,
            }
            checklist["GSTIN Record"] = {
                "status": "Not checked",
                "detail": "No business name or GSTIN present in query.",
                "citation": None,
            }
            if entities["regulator_claims"]:
                checklist["SEBI / Regulator License"] = {
                    "status": "Not found",
                    "detail": "Regulator registration claimed without a matching registry entity.",
                    "citation": None,
                }
            else:
                checklist["SEBI / Regulator License"] = {
                    "status": "Not checked",
                    "detail": "No business name or SEBI license claim present in query.",
                    "citation": None,
                }
            deduct(40, "No verified business identity established from query.")

        if entities["sebi_regs"] or entities["regulator_claims"]:
            sebi_mismatch = True
            deduct(30, "Unverified SEBI / regulator claim with no matching registry record.")
            findings.append("Unverified SEBI/regulator claim detected with no supporting record in businesses.json.")

        if entities["domains"]:
            checklist["Official Domain Match"] = {
                "status": "Not found",
                "detail": f"Domain(s) {', '.join(entities['domains'])} not linked to any official_domain in businesses.json.",
                "citation": None,
            }
            deduct(10, f"Unverified domain(s): {', '.join(entities['domains'])}.")
        if entities["upi_ids"]:
            checklist["Official UPI Match"] = {
                "status": "Not found",
                "detail": f"UPI ID(s) {', '.join(entities['upi_ids'])} not linked to any official_upi in businesses.json.",
                "citation": None,
            }
            deduct(15, f"Unverified UPI ID(s): {', '.join(entities['upi_ids'])}.")

    # 2. Scam Infrastructure Footprint check (nodes.json)
    if not nodes_loaded:
        checklist["Scam Infrastructure Footprint"] = {
            "status": "Not checked",
            "detail": "nodes.json is unavailable; scam infrastructure footprint not checked.",
            "citation": None,
        }
        deduct(15, "Scam infrastructure node data (nodes.json) unavailable.")
    elif matched_scam_nodes:
        node_cits = [f"node_id: {n['node_id']}" for n in matched_scam_nodes if n.get("node_id")]
        node_cit_str = ", ".join(node_cits) if node_cits else None
        for nc in node_cits:
            add_citation(nc)
        checklist["Scam Infrastructure Footprint"] = {
            "status": "Found",
            "detail": f"Matched {len(matched_scam_nodes)} indicator(s) in nodes.json.",
            "citation": node_cit_str,
        }
        for idx, n in enumerate(matched_scam_nodes):
            pts = 45 if idx == 0 else 15
            cit = f"node_id: {n['node_id']}" if n.get("node_id") else None
            deduct(
                pts,
                f"Linked to scam infrastructure node ({n.get('type')}: {n.get('value')}, first_seen: {n.get('first_seen')}).",
                cit,
            )
            findings.append(
                f"Indicator '{n.get('value')}' ({n.get('type')}) matched scam node ({cit}, first_seen: {n.get('first_seen')})."
            )
    elif has_any_indicator:
        checklist["Scam Infrastructure Footprint"] = {
            "status": "Not found",
            "detail": "Checked extracted indicators against nodes.json; no scam nodes matched.",
            "citation": None,
        }
    else:
        checklist["Scam Infrastructure Footprint"] = {
            "status": "Not checked",
            "detail": "No domain, UPI, phone, or IP indicators in query to check against nodes.json.",
            "citation": None,
        }

    final_score = max(0, min(100, score))

    # 3. Determine Verdict (strictly one of the 5 allowed strings)
    has_impersonation_signals = (
        domain_mismatch or upi_mismatch or cin_mismatch or gstin_mismatch or sebi_mismatch
    )
    if not businesses_loaded:
        verdict = "Unverified / High Risk"
    elif is_ambiguous:
        if matched_scam_nodes or has_impersonation_signals:
            verdict = "Likely impersonation"
        else:
            verdict = "Ambiguous (Same-Name Match)"
    elif primary_biz is not None:
        b_status = primary_biz.get("status") or "Not Found"
        if b_status == "Not Found":
            verdict = "Unverified / High Risk"
        elif has_impersonation_signals or matched_scam_nodes:
            verdict = "Likely impersonation"
        elif b_status == "Closed":
            verdict = "Closed / Inactive Entity"
        else:
            verdict = "Consistent with Registry Records"
    else:
        verdict = "Unverified / High Risk"

    assert verdict in ALLOWED_VERDICTS

    # Sanitize output strings to guarantee "fraud" never appears
    findings = [_scrub_prohibited_word(f) for f in findings]
    data_warnings = [_scrub_prohibited_word(w) for w in data_warnings]
    for item in checklist.values():
        item["detail"] = _scrub_prohibited_word(item["detail"])

    sanitized_matched_businesses = [
        {
            "name": b.get("name"),
            "cin": b.get("cin"),
            "gstin": b.get("gstin"),
            "sebi_reg": b.get("sebi_reg"),
            "status": b.get("status"),
            "official_domain": b.get("official_domain"),
            "official_upi": b.get("official_upi"),
            "notes": _scrub_prohibited_word(str(b.get("notes") or "")),
        }
        for b in matched_businesses
    ]

    return {
        "verdict": verdict,
        "trust_score": final_score,
        "score_breakdown": score_breakdown,
        "checklist": checklist,
        "extracted_entities": entities,
        "matched_businesses": sanitized_matched_businesses,
        "matched_scam_nodes": matched_scam_nodes,
        "match_basis": match_basis,
        "citations": citations,
        "findings": findings,
        "prompt_injection_detected": injection_detected,
        "injection_flags": injection_flags,
        "data_warnings": data_warnings,
    }
