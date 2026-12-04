#!/usr/bin/env python3
"""Deterministic generator for synthetic Indian scam infrastructure datasets.

Generates:
  - data/nodes.json
  - data/edges.json
  - data/businesses.json
  - data/answer_key.json
"""

from __future__ import annotations

import json
import random
from pathlib import Path

SEED = 20261204

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"

CAMPAIGNS = {
    "CAMP-01": {
        "name": "Fake Parivahan e-Challan APK Campaign",
        "scam_type": "Traffic Fine Phishing & Malicious APK",
    },
    "CAMP-02": {
        "name": "India Post & Courier KYC Update Scam",
        "scam_type": "Delivery / KYC Phishing",
    },
    "CAMP-03": {
        "name": "Telegram Prepaid Task & Investment Scam",
        "scam_type": "Prepaid Task Fraud & SEBI Firm Impersonation",
    },
    "CAMP-04": {
        "name": "Instant Loan App Extortion & Collection Ring",
        "scam_type": "Predatory Loan App & Cyber Extortion",
    },
}


def make_date(rng: random.Random, year_start: int, year_end: int) -> str:
    """Return a deterministic YYYY-MM-DD date within the inclusive year range."""
    year = rng.randint(year_start, year_end)
    month = rng.randint(1, 12)
    day = rng.randint(1, 28)
    return f"{year:04d}-{month:02d}-{day:02d}"


def make_recent_date(rng: random.Random) -> str:
    """Return a deterministic recent 2026 date (Aug-Nov 2026) for active scams."""
    month = rng.randint(8, 11)
    day = rng.randint(1, 28)
    return f"2026-{month:02d}-{day:02d}"


def build_businesses() -> list[dict]:
    """Return the 12 fictional businesses conforming to SCHEMA.md."""
    return [
        {
            "name": "Noida Logistics Solutions Pvt Ltd",
            "cin": "U63000UP2018PTC100001",
            "gstin": "09AAACN1001A1Z5",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "noidalogistics-up.example",
            "official_upi": "noidalogistics.up@fakeupi",
            "notes": "Active logistics company registered in Uttar Pradesh (same-name pair 1 of 2).",
        },
        {
            "name": "Noida Logistics Solutions Pvt Ltd",
            "cin": "U63000MH2019PTC200002",
            "gstin": "27AAACN2002B1Z8",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "noidalogistics-mh.example",
            "official_upi": "noidalogistics.mh@fakeupi",
            "notes": "Active freight forwarding company registered in Maharashtra (same-name pair 2 of 2, distinct CIN/GSTIN).",
        },
        {
            "name": "Zenith Capital Advisory Ltd",
            "cin": "U67190MH2015PLC300003",
            "gstin": "27AAACZ3003C1Z1",
            "sebi_reg": "INA000099991",
            "status": "Active",
            "official_domain": "zenithcapital.example",
            "official_upi": "zenith.official@fakeupi",
            "notes": "SEBI-registered investment adviser; actively impersonated by CAMP-03 via zenith-vip-tips.example and zenith.vip@fakeupi.",
        },
        {
            "name": "QuickRupee Finserv Pvt Ltd",
            "cin": "U65999DL2016PTC400004",
            "gstin": "07AAACQ4004D1Z2",
            "sebi_reg": None,
            "status": "Closed",
            "official_domain": None,
            "official_upi": None,
            "notes": "Struck off / closed company on MCA registry; name and old branding abused by CAMP-04 loan app operators.",
        },
        {
            "name": "Bharat Express KYC Desk",
            "cin": None,
            "gstin": None,
            "sebi_reg": None,
            "status": "Not Found",
            "official_domain": None,
            "official_upi": None,
            "notes": "Unregistered fake entity name used in CAMP-02 courier KYC update lures; no MCA, GST, or SEBI record exists.",
        },
        {
            "name": "Kaveri Agro Exports Pvt Ltd",
            "cin": "U51219KA2017PTC500005",
            "gstin": "29AAACK5005E1Z4",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "kaveriagro.example",
            "official_upi": "kaveri.exports@fakeupi",
            "notes": "Legitimate agricultural commodities exporter in Karnataka.",
        },
        {
            "name": "Deccan Cloud Systems Pvt Ltd",
            "cin": "U72900TS2020PTC500006",
            "gstin": "36AAACD5006F1Z7",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "deccancloud.example",
            "official_upi": "deccan.billing@fakeupi",
            "notes": "Legitimate B2B SaaS and managed hosting provider in Telangana.",
        },
        {
            "name": "Sahyadri Precision Tools Ltd",
            "cin": "U28999MH2014PLC500007",
            "gstin": "27AAACS5007G1Z9",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "sahyadritools.example",
            "official_upi": "sahyadri.sales@fakeupi",
            "notes": "Legitimate industrial tooling manufacturer in Pune.",
        },
        {
            "name": "Vindhya Textile Mills Pvt Ltd",
            "cin": "U17111MP2016PTC500008",
            "gstin": "23AAACV5008H1Z3",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "vindhyatextiles.example",
            "official_upi": "vindhya.orders@fakeupi",
            "notes": "Legitimate cotton and technical textile mill in Madhya Pradesh.",
        },
        {
            "name": "Gomti MedTech Diagnostics Pvt Ltd",
            "cin": "U85195UP2021PTC500009",
            "gstin": "09AAACG5009J1Z6",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "gomtimedtech.example",
            "official_upi": "gomti.labs@fakeupi",
            "notes": "Legitimate clinical diagnostics equipment supplier in Lucknow.",
        },
        {
            "name": "Malabar Spice Trading Co Pvt Ltd",
            "cin": "U51226KL2018PTC500010",
            "gstin": "32AAACM5010K1Z1",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "malabarspices.example",
            "official_upi": "malabar.trade@fakeupi",
            "notes": "Legitimate wholesale spice merchant in Kochi.",
        },
        {
            "name": "Aravalli Clean Energy Pvt Ltd",
            "cin": "U40106RJ2019PTC500011",
            "gstin": "08AAACA5011L1Z8",
            "sebi_reg": None,
            "status": "Active",
            "official_domain": "aravallienergy.example",
            "official_upi": "aravalli.power@fakeupi",
            "notes": "Legitimate rooftop solar EPC contractor in Rajasthan.",
        },
    ]


class WorldBuilder:
    """Maintains node/edge registries and enforces uniqueness and schema invariants."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.nodes: list[dict] = []
        self.edges: list[dict] = []
        self.indicator_to_campaign: dict[str, str] = {}
        self._node_seq = 0
        self._seen_values: set[tuple[str, str]] = set()
        self._seen_edges: set[tuple[str, str, str]] = set()

    def add_node(
        self,
        node_type: str,
        value: str,
        first_seen: str,
        campaign_id: str | None = None,
    ) -> str:
        key = (node_type, value)
        if key in self._seen_values:
            raise ValueError(f"Duplicate node value for type={node_type}: {value}")
        self._seen_values.add(key)
        self._node_seq += 1
        prefix = {
            "domain": "dom",
            "ip": "ip",
            "upi": "upi",
            "phone": "ph",
            "cert": "cert",
            "kit_hash": "kit",
            "analytics_id": "ana",
        }[node_type]
        node_id = f"{prefix}-{self._node_seq:04d}"
        self.nodes.append(
            {
                "id": node_id,
                "type": node_type,
                "value": value,
                "first_seen": first_seen,
            }
        )
        if campaign_id is not None:
            self.indicator_to_campaign[node_id] = campaign_id
        return node_id

    def add_edge(
        self,
        source: str,
        target: str,
        relation: str,
        strength: str,
        evidence: str,
    ) -> None:
        if source == target:
            raise ValueError(f"Self-loop detected on {source}")
        key = (source, target, relation)
        if key in self._seen_edges:
            return
        self._seen_edges.add(key)
        self.edges.append(
            {
                "source": source,
                "target": target,
                "relation": relation,
                "strength": strength,
                "evidence": evidence,
            }
        )


def build_campaign_specs() -> dict[str, dict]:
    """Return deterministic node templates for all 4 scam campaigns."""
    return {
        "CAMP-01": {
            "domains": [
                "parivahan-pay-fine.example",
                "echallan-verify-now.example",
                "vahan-challan-apk.example",
                "traffic-fine-portal.example",
                "parivahan-echallan-desk.example",
                "mparivahan-update-apk.example",
                "rto-challan-status.example",
                "echallan-online-clear.example",
                "parivahan-sewa-fine.example",
                "challan-notice-view.example",
                "traffic-notice-pay.example",
                "vahan-fine-receipt.example",
                "echallan-apk-download.example",
                "rto-penalty-portal.example",
                "mparivahan-fine-help.example",
                "parivahan-alert-sms.example",
                "highway-echallan-pay.example",
                "challan-settlement-in.example",
                "dl-rc-challan-check.example",
                "parivahan-fast-clear.example",
                "vahan-notice-apk.example",
                "traffic-court-challan.example",
                "echallan-qr-gateway.example",
                "parivahan-verify-rc.example",
                "rto-echallan-app.example",
                "challan-desk-online.example",
                "motor-fine-support.example",
                "parivahan-bill-pay.example",
                "echallan-pending-alert.example",
                "vahan-sewa-challan.example",
                "traffic-apk-mirror.example",
                "challan-clear-portal.example",
            ],
            "ips": [f"198.51.100.{i}" for i in range(11, 19)],
            "upis": [f"challan.desk{i:02d}@fakeupi" for i in range(1, 15)],
            "phones": [f"+91-90000100{i:02d}" for i in range(1, 15)],
            "certs": [f"cert_sha256_camp01_{i:02d}a1b2c3d4" for i in range(1, 7)],
            "kits": [f"kit_sha256_camp01_{i:02d}9f8e7d" for i in range(1, 5)],
            "analytics": [f"G-FAKE0100{i:02d}" for i in range(1, 5)],
        },
        "CAMP-02": {
            "domains": [
                "indiapost-kyc-help.example",
                "bharatexpress-track.example",
                "speedpost-address-fix.example",
                "courier-kyc-update.example",
                "indiapost-parcel-hold.example",
                "parcel-redelivery-fee.example",
                "bharatexpress-kyc-desk.example",
                "daksewa-address-verify.example",
                "speedpost-customs-pay.example",
                "courier-consignment-kyc.example",
                "indiapost-track-retry.example",
                "express-parcel-confirm.example",
                "postal-kyc-clearance.example",
                "bharatpost-reattempt.example",
                "delivery-pincode-fix.example",
                "indiapost-pan-update.example",
                "parcel-hold-release.example",
                "courier-redelivery-in.example",
                "speedpost-kyc-portal.example",
                "indiapost-fee-checkout.example",
                "bharatexpress-support.example",
                "parcel-address-kyc.example",
                "postal-customs-desk.example",
                "dak-delivery-confirm.example",
                "indiapost-sms-track.example",
                "courier-kyc-gateway.example",
                "speedpost-verify-link.example",
                "parcel-dispatch-hold.example",
                "bharat-courier-kyc.example",
                "indiapost-claim-desk.example",
                "redelivery-upi-verify.example",
                "postal-tracking-kyc.example",
            ],
            "ips": [f"198.51.100.{i}" for i in range(101, 109)],
            "upis": [f"post.kyc{i:02d}@fakeupi" for i in range(1, 15)],
            "phones": [f"+91-90000200{i:02d}" for i in range(1, 15)],
            "certs": [f"cert_sha256_camp02_{i:02d}e5f6a7b8" for i in range(1, 7)],
            "kits": [f"kit_sha256_camp02_{i:02d}6c5b4a" for i in range(1, 5)],
            "analytics": [f"G-FAKE0200{i:02d}" for i in range(1, 5)],
        },
        "CAMP-03": {
            "domains": [
                "zenith-vip-tips.example",
                "zenith-alpha-desk.example",
                "zenith-wealth-club.example",
                "prepaid-task-earn.example",
                "telegram-vip-tasks.example",
                "hotel-review-payout.example",
                "merchant-boost-tasks.example",
                "vip-equity-signals.example",
                "prepaid-order-bonus.example",
                "zenith-pro-mentors.example",
                "task-wallet-withdraw.example",
                "daily-commission-hub.example",
                "block-trade-vipdesk.example",
                "institutional-ipo-vip.example",
                "telegram-task-portal.example",
                "rating-bonus-reward.example",
                "prepaid-crypto-desk.example",
                "zenith-research-vip.example",
                "highyield-task-group.example",
                "vip-intraday-academy.example",
                "merchant-order-refund.example",
                "task-level-upgrade.example",
                "prime-broker-vipdesk.example",
                "telegram-earn-circle.example",
                "zenith-institutional.example",
                "bonus-settlement-hub.example",
                "prepaid-mission-pay.example",
                "equity-club-premium.example",
                "task-merchant-portal.example",
                "vip-wealth-signals.example",
                "order-grab-reward.example",
                "zenith-clone-portal.example",
                "prepaid-vip-recharge.example",
                "telegram-task-cashout.example",
            ],
            "ips": [f"203.0.113.{i}" for i in range(11, 19)],
            "upis": ["zenith.vip@fakeupi"]
            + [f"task.reward{i:02d}@fakeupi" for i in range(1, 14)],
            "phones": [f"+91-90000300{i:02d}" for i in range(1, 15)],
            "certs": [f"cert_sha256_camp03_{i:02d}c9d0e1f2" for i in range(1, 7)],
            "kits": [f"kit_sha256_camp03_{i:02d}3a2b1c" for i in range(1, 5)],
            "analytics": [f"G-FAKE0300{i:02d}" for i in range(1, 5)],
        },
        "CAMP-04": {
            "domains": [
                "quickrupee-instant-loan.example",
                "quickrupee-repay-desk.example",
                "fastcash-7day-apk.example",
                "rupeebasket-loan-app.example",
                "flashcredit-kyc-apk.example",
                "instantpaisa-download.example",
                "easycredit-7day-pay.example",
                "cashmint-loan-support.example",
                "quickrupee-apk-mirror.example",
                "rapidloan-settlement.example",
                "pocketcash-repay-link.example",
                "speedrupee-credit-app.example",
                "loan-noc-clearance.example",
                "instant-microcash-apk.example",
                "payday-rupee-portal.example",
                "creditpulse-7day-app.example",
                "quickloan-overdue-pay.example",
                "cashnow-contact-sync.example",
                "rupeeflow-repay-upi.example",
                "fastcredit-disbursal.example",
                "easyrupee-collection.example",
                "flashloan-apk-update.example",
                "creditbeam-7day-desk.example",
                "instantcash-noc-pay.example",
                "loanapp-repayment-in.example",
                "quickrupee-helpdesk.example",
                "smartpaisa-instant-apk.example",
                "urgentcash-repay-hub.example",
                "microcredit-apk-store.example",
                "rupeewave-recovery.example",
            ],
            "ips": [f"203.0.113.{i}" for i in range(101, 109)],
            "upis": ["quickrupee.repay@fakeupi"]
            + [f"loan.collect{i:02d}@fakeupi" for i in range(1, 15)],
            "phones": [f"+91-90000400{i:02d}" for i in range(1, 16)],
            "certs": [f"cert_sha256_camp04_{i:02d}1234abcd" for i in range(1, 7)],
            "kits": [f"kit_sha256_camp04_{i:02d}5566ee" for i in range(1, 5)],
            "analytics": [f"G-FAKE0400{i:02d}" for i in range(1, 5)],
        },
    }


def populate_campaign(
    wb: WorldBuilder,
    rng: random.Random,
    camp_id: str,
    spec: dict,
) -> dict[str, list[str]]:
    """Create all scam nodes and internal strong/medium edges for a single campaign."""
    created: dict[str, list[str]] = {
        "domains": [],
        "ips": [],
        "upis": [],
        "phones": [],
        "certs": [],
        "kits": [],
        "analytics": [],
    }

    for dom in spec["domains"]:
        created["domains"].append(
            wb.add_node("domain", dom, make_recent_date(rng), camp_id)
        )
    for ip in spec["ips"]:
        created["ips"].append(
            wb.add_node("ip", ip, make_recent_date(rng), camp_id)
        )
    for upi in spec["upis"]:
        created["upis"].append(
            wb.add_node("upi", upi, make_recent_date(rng), camp_id)
        )
    for ph in spec["phones"]:
        created["phones"].append(
            wb.add_node("phone", ph, make_recent_date(rng), camp_id)
        )
    for cert in spec["certs"]:
        created["certs"].append(
            wb.add_node("cert", cert, make_recent_date(rng), camp_id)
        )
    for kit in spec["kits"]:
        created["kits"].append(
            wb.add_node("kit_hash", kit, make_recent_date(rng), camp_id)
        )
    for ana in spec["analytics"]:
        created["analytics"].append(
            wb.add_node("analytics_id", ana, make_recent_date(rng), camp_id)
        )

    doms = created["domains"]
    ips = created["ips"]
    upis = created["upis"]
    phones = created["phones"]
    certs = created["certs"]
    kits = created["kits"]
    analytics = created["analytics"]

    # 1. Domain -> IP (dedicated campaign C2/phishing IPs, medium/strong)
    for idx, d in enumerate(doms):
        primary_ip = ips[idx % len(ips)]
        wb.add_edge(
            d,
            primary_ip,
            "resolves_to",
            "medium",
            f"Passive DNS A-record observed resolving to dedicated {camp_id} server",
        )
        if idx % 3 == 0:
            secondary_ip = ips[(idx + 1) % len(ips)]
            wb.add_edge(
                d,
                secondary_ip,
                "resolves_to",
                "medium",
                f"Secondary DNS failover record within {camp_id} IP block",
            )

    # 2. Domain -> Cert (strong SAN/fingerprint reuse within campaign)
    for idx, d in enumerate(doms):
        cert = certs[idx % len(certs)]
        wb.add_edge(
            d,
            cert,
            "served_cert",
            "strong",
            f"TLS handshake presented shared campaign certificate fingerprint ({camp_id})",
        )

    # 3. Domain -> UPI (strong payment collection links; ensure every UPI is covered)
    for idx, d in enumerate(doms):
        upi = upis[idx % len(upis)]
        wb.add_edge(
            d,
            upi,
            "collects_via",
            "strong",
            f"Checkout/payment page generates UPI intent for {spec['upis'][idx % len(upis)]}",
        )
    # Extra cross-links so multi-UPI rotation is visible
    for idx, u in enumerate(upis):
        d = doms[(idx * 2 + 1) % len(doms)]
        wb.add_edge(
            d,
            u,
            "collects_via",
            "strong",
            f"Rotated mule UPI handle extracted from {camp_id} payment API response",
        )

    # 4. Domain -> Phone (strong embedded contact / WhatsApp / Telegram / recovery line)
    for idx, ph in enumerate(phones):
        d1 = doms[idx % len(doms)]
        d2 = doms[(idx + len(phones)) % len(doms)]
        wb.add_edge(
            d1,
            ph,
            "contacts_via",
            "strong",
            f"Support/WhatsApp/Telegram contact embedded in {camp_id} lure page",
        )
        wb.add_edge(
            d2,
            ph,
            "contacts_via",
            "strong",
            f"Secondary lure domain routes victims to same {camp_id} operator phone",
        )

    # 5. Domain -> Campaign Analytics ID (strong)
    for idx, d in enumerate(doms):
        if idx < 20:
            ana = analytics[idx % len(analytics)]
            wb.add_edge(
                d,
                ana,
                "uses_analytics",
                "strong",
                f"Exact analytics tracker tag found in HTML source of {camp_id} domains",
            )

    # 6. Domain -> Campaign-specific kit_hash (medium)
    for idx, d in enumerate(doms):
        if idx < 20:
            kit = kits[idx % len(kits)]
            wb.add_edge(
                d,
                kit,
                "uses_kit",
                "medium",
                f"DOM structure and JS/APK payload hash matches {camp_id} custom kit",
            )

    # 7. Domain -> Domain redirects (strong)
    for idx in range(0, len(doms) - 1, 4):
        wb.add_edge(
            doms[idx],
            doms[idx + 1],
            "redirects_to",
            "strong",
            f"HTTP 302 / JS redirect chain linking {camp_id} SMS lure to payment/APK portal",
        )

    # 8. Phone -> UPI operator links (strong)
    for idx in range(min(len(phones), len(upis))):
        wb.add_edge(
            phones[idx],
            upis[idx],
            "demands_payment_via",
            "strong",
            f"Victim chat logs show operator phone instructing payment to {camp_id} UPI",
        )

    return created


def plant_decoys(
    wb: WorldBuilder,
    rng: random.Random,
    camp_nodes: dict[str, dict[str, list[str]]],
) -> dict[str, int]:
    """Plant the 3 required realistic decoys."""
    # Decoy 1: Shared CDN/Hosting IP 192.0.2.10 with 45 benign .example business websites
    # alongside 3 domains from CAMP-01 connected via weak edges.
    cdn_ip_id = wb.add_node("ip", "192.0.2.10", "2021-04-12", campaign_id=None)

    benign_business_domains = [
        "noidalogistics-up.example",
        "noidalogistics-mh.example",
        "zenithcapital.example",
        "kaveriagro.example",
        "deccancloud.example",
        "sahyadritools.example",
        "vindhyatextiles.example",
        "gomtimedtech.example",
        "malabarspices.example",
        "aravallienergy.example",
    ]
    benign_extra_prefixes = [
        "indus-packaging",
        "shivalik-dairy",
        "narmada-ceramics",
        "konkan-fisheries",
        "satpura-timber",
        "cauvery-handlooms",
        "chenab-hardware",
        "tapti-polymers",
        "mahanadi-grains",
        "nilgiri-tea-estate",
        "deogarh-granites",
        "chambal-bearings",
        "godavari-paper",
        "brahmaputra-bamboo",
        "sutlej-foundry",
        "penna-cements",
        "betwa-optics",
        "tungabhadra-mills",
        "ghaghara-sugar",
        "kosi-coldstorage",
        "subarnarekha-steel",
        "krishna-pharma-pack",
        "mahisagar-salt",
        "vaigai-cotton",
        "periyar-rubber",
        "mandovi-shipping",
        "teesta-hydel",
        "sabarmati-dyes",
        "damodar-refractory",
        "jhelum-walnuts",
        "beas-orchards",
        "palar-leather",
        "ghatprabha-seeds",
        "bhima-sugarworks",
        "son-minerals",
    ]
    assert len(benign_business_domains) + len(benign_extra_prefixes) == 45

    benign_cdn_domains = benign_business_domains + [
        f"{slug}.example" for slug in benign_extra_prefixes
    ]
    for dom in benign_cdn_domains:
        dom_id = wb.add_node("domain", dom, make_date(rng, 2022, 2025), campaign_id=None)
        wb.add_edge(
            dom_id,
            cdn_ip_id,
            "hosted_on",
            "weak",
            "Shared reverse-proxy / multi-tenant CDN IP (192.0.2.10) hosting legitimate sites",
        )

    # Connect 3 CAMP-01 domains to 192.0.2.10 via weak edges
    for camp1_dom_id in camp_nodes["CAMP-01"]["domains"][:3]:
        wb.add_edge(
            camp1_dom_id,
            cdn_ip_id,
            "hosted_on",
            "weak",
            "Domain proxied behind shared CDN IP 192.0.2.10 alongside unrelated benign sites",
        )

    # Decoy 2: Shared Phishing Kit (kit_sha256_deadbeef01) reused by CAMP-02 and CAMP-03 via medium edges
    shared_kit_id = wb.add_node(
        "kit_hash", "kit_sha256_deadbeef01", "2025-11-05", campaign_id=None
    )
    for camp2_dom_id in camp_nodes["CAMP-02"]["domains"][:4]:
        wb.add_edge(
            camp2_dom_id,
            shared_kit_id,
            "uses_kit",
            "medium",
            "Off-the-shelf commodity phishing kit template reused across unrelated gangs",
        )
    for camp3_dom_id in camp_nodes["CAMP-03"]["domains"][:4]:
        wb.add_edge(
            camp3_dom_id,
            shared_kit_id,
            "uses_kit",
            "medium",
            "Off-the-shelf commodity phishing kit template reused across unrelated gangs",
        )

    # Decoy 3: 15 Recycled Expired Domains with old first_seen dates and zero active scam edges
    expired_slugs = [
        "old-monsoon-books",
        "vintage-jaipur-crafts",
        "archived-pune-events",
        "legacy-surat-looms",
        "former-kochi-bistro",
        "retired-nagpur-motors",
        "classic-bhopal-prints",
        "defunct-patna-tutors",
        "expired-mysore-silks",
        "closed-ranchi-hardware",
        "historic-shimla-trails",
        "past-vadodara-plastics",
        "dormant-cuttack-silver",
        "idle-guwahati-tours",
        "parked-indore-bakery",
    ]
    for slug in expired_slugs:
        wb.add_node(
            "domain",
            f"{slug}.example",
            make_date(rng, 2018, 2020),
            campaign_id=None,
        )

    return {
        "decoy1_benign_domains": len(benign_cdn_domains),
        "decoy1_camp01_links": 3,
        "decoy2_shared_kit_links": 8,
        "decoy3_expired_domains": len(expired_slugs),
    }


def main() -> None:
    rng = random.Random(SEED)
    wb = WorldBuilder(rng)

    specs = build_campaign_specs()
    camp_nodes: dict[str, dict[str, list[str]]] = {}
    for camp_id in sorted(CAMPAIGNS.keys()):
        camp_nodes[camp_id] = populate_campaign(wb, rng, camp_id, specs[camp_id])

    decoy_stats = plant_decoys(wb, rng, camp_nodes)
    businesses = build_businesses()

    answer_key = {
        "indicator_to_campaign": wb.indicator_to_campaign,
        "campaigns": CAMPAIGNS,
    }

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "nodes.json").write_text(
        json.dumps(wb.nodes, indent=2) + "\n", encoding="utf-8"
    )
    (DATA_DIR / "edges.json").write_text(
        json.dumps(wb.edges, indent=2) + "\n", encoding="utf-8"
    )
    (DATA_DIR / "businesses.json").write_text(
        json.dumps(businesses, indent=2) + "\n", encoding="utf-8"
    )
    (DATA_DIR / "answer_key.json").write_text(
        json.dumps(answer_key, indent=2) + "\n", encoding="utf-8"
    )

    # Summary counts
    type_counts: dict[str, int] = {}
    for n in wb.nodes:
        type_counts[n["type"]] = type_counts.get(n["type"], 0) + 1

    strength_counts: dict[str, int] = {}
    for e in wb.edges:
        strength_counts[e["strength"]] = strength_counts.get(e["strength"], 0) + 1

    camp_counts: dict[str, int] = {}
    for cid in wb.indicator_to_campaign.values():
        camp_counts[cid] = camp_counts.get(cid, 0) + 1

    print(f"Generated deterministic synthetic dataset (seed={SEED}):")
    print(f"  Total nodes      : {len(wb.nodes)} (by type: {type_counts})")
    print(f"  Total edges      : {len(wb.edges)} (by strength: {strength_counts})")
    print(f"  Total businesses : {len(businesses)}")
    print(f"  Scam indicators  : {len(wb.indicator_to_campaign)} (by campaign: {camp_counts})")
    print(f"  Decoy summary    : {decoy_stats}")


if __name__ == "__main__":
    main()
