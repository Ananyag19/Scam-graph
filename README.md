# Scam-Graph — Cyber Infrastructure Pivot, Campaign Unmasker & Business Kundli

An offline-first cybercrime investigation workbench built for mapping Indian scam infrastructure, separating real scam rings from noisy decoys, generating police-ready case dossiers, and verifying business/forward claims without network calls or external APIs.

---

## Quick Start (One-Command Startup)

From a clean clone of the repository:

- **Linux / macOS:**
  ```bash
  bash run.sh
  ```
- **Windows:**
  ```bat
  run.bat
  ```

Both startup scripts:
1. Install Python dependencies from [`requirements.txt`](requirements.txt) (`networkx`, `streamlit`, `pyvis`, `fpdf2`, `pydantic`).
2. Run [`engine/campaigns.py`](engine/campaigns.py) to cluster the graph and print Part B B-cubed evaluation metrics.
3. Launch the 4-tab Streamlit investigation workbench (`streamlit run app/main.py`).

To regenerate the synthetic dataset deterministically at any time:
```bash
python scripts/generate_world.py
```

---

## Part B Evaluation Results

Running `python engine/campaigns.py` against [`data/nodes.json`](data/nodes.json), [`data/edges.json`](data/edges.json), and [`data/answer_key.json`](data/answer_key.json):

| Metric | Result |
| :--- | :--- |
| **Discovered Campaigns** | `4` |
| **B-cubed Precision** | `1.0000` |
| **B-cubed Recall** | `1.0000` |
| **B-cubed F1** | `1.0000` |

---

## Synthetic World Generation (`scripts/generate_world.py`)

[`scripts/generate_world.py`](scripts/generate_world.py) uses a fixed PRNG seed (`SEED = 20261204`) to deterministically produce [`data/nodes.json`](data/nodes.json), [`data/edges.json`](data/edges.json), [`data/businesses.json`](data/businesses.json), and [`data/answer_key.json`](data/answer_key.json) conforming to [`schema.md`](schema.md). All indicators use safe, synthetic placeholders (`.example` domains, RFC 5737 documentation IPs `192.0.2.x` / `198.51.100.x` / `203.0.113.x`, fictional `+91-90000*` phone numbers, and `@fakeupi` handles).

### Graph Summary
- **392 nodes** across 7 indicator types: `domain` (188), `ip` (33), `upi` (57), `phone` (57), `cert` (24), `kit_hash` (17), `analytics_id` (16).
- **901 edges** across 3 confidence tiers: `strong` (593), `medium` (260), `weak` (48).
- **4 hidden Indian scam campaigns (330 scam indicator nodes in `data/answer_key.json`):**
  1. `CAMP-01` (82 nodes): Fake Parivahan e-Challan APK/phishing campaign.
  2. `CAMP-02` (82 nodes): India Post / Courier KYC update scam.
  3. `CAMP-03` (84 nodes): Telegram Prepaid Task / Investment scam (impersonating SEBI-registered `Zenith Capital Advisory Ltd` via `zenith-vip-tips.example` and `zenith.vip@fakeupi`).
  4. `CAMP-04` (82 nodes): Instant Loan App extortion/collection scam (abusing closed entity `QuickRupee Finserv Pvt Ltd`).
- **3 planted realistic decoys (excluded from `indicator_to_campaign` ground truth):**
  1. **Decoy 1 — Shared CDN/Hosting IP (`192.0.2.10`):** 45 completely benign `.example` business websites hosted alongside 3 `CAMP-01` domains via `weak` `hosted_on` edges.
  2. **Decoy 2 — Shared Phishing Kit (`kit_sha256_deadbeef01`):** Off-the-shelf kit hash connected via `medium` `uses_kit` edges to 4 `CAMP-02` domains and 4 `CAMP-03` domains, testing that clustering does not falsely merge separate gangs.
  3. **Decoy 3 — Recycled Expired Domains:** 15 benign `.example` domains with old `first_seen` dates (2018–2020) and zero active scam edges.
- **12 fictional businesses in `data/businesses.json`:**
  - Same-name pair: two distinct active `Noida Logistics Solutions Pvt Ltd` entities in UP (`U63000UP2018PTC100001`) and MH (`U63000MH2019PTC200002`) with different GSTINs.
  - Impersonated SEBI firm: `Zenith Capital Advisory Ltd` (`U67190MH2015PLC300003`, SEBI Reg `INA000099991`, `zenithcapital.example`, `zenith.official@fakeupi`).
  - Struck-off company: `QuickRupee Finserv Pvt Ltd` (`U65999DL2016PTC400004`, status `Closed`).
  - Unregistered entity: `Bharat Express KYC Desk` (all registry fields `null`, status `Not Found`).
  - 7 additional active legitimate businesses.

---

## Working Components

### Part A — Bounded Pivot Engine & Anti-Decoy Pruning (`engine/pivot.py`)
- `pivot_from_seed(seed_value, data_dir="data")` builds an undirected NetworkX `MultiGraph` and runs a two-phase bounded BFS:
  - **Phase 1 (Strong Core):** Traverses `strong` (`0.92`) edges freely to map the core scam infrastructure.
  - **Phase 2 (Guarded Context):** Attaches immediate 1-hop `medium` (`0.60`) and `weak` (`0.15`) contextual neighbors from the strong cluster, then stops traversal there with explicit reason/warning strings so weak CDN links (`192.0.2.10`) never pull in unrelated benign sites.

### Part B — Unsupervised Campaign Unmasker (`engine/campaigns.py`)
- `unmask_campaigns(data_dir="data")` clusters scam infrastructure without reading ground truth:
  - Extracts connected components over `strong` edges.
  - Attaches non-strong nodes via `medium` edges only when they have degree `>= 2` into a single strong component (preventing cross-campaign merges across shared off-the-shelf kit `kit_sha256_deadbeef01`), plus `k=2` cores of remaining medium-only nodes while ignoring isolated nodes and degree-1 decoys.
  - Infers scam themes, indicator breakdowns, key fingerprints, and active timelines.
- `evaluate_bcubed(predicted_clusters, answer_key_path="data/answer_key.json")` computes exact B-cubed Precision, Recall, and F1.

### Part C — One-Click Police Case File Generator (`app/case_file.py`)
- `generate_case_file(pivot_or_campaign_data)` accepts outputs from either Part A (`pivot_from_seed`) or Part B (`unmask_campaigns`) and returns `(json_string, pdf_bytes)`:
  - Plain-language 3-sentence executive summary.
  - Connected indicators table with confidence scores and evidence reasons.
  - Chronological timeline sorted by `first_seen`.
  - Agency-specific next steps (**I4C / National Cyber Crime Portal**, **NPCI / Banks for UPI Freeze**, **Domain Registrar / CERT-In for Takedown**).
  - Pre-drafted takedown and freeze request emails using safe `.example` addresses, rendered cleanly to A4 PDF via `fpdf2`.

### Part D — Business Kundli & Prompt-Injection Defense (`app/kundli.py`)
- `verify_business(query_text, data_dir="data")` performs offline entity extraction and cross-checking solely against `data/businesses.json` and `data/nodes.json`:
  - Verifies MCA/CIN, GSTIN, SEBI license, official domain, official UPI, and scam node footprint.
  - Handles edge cases: same-name entity disambiguation (`Ambiguous (Same-Name Match)`), impersonated SEBI firms (`Likely impersonation`), closed entities (`Closed / Inactive Entity`), and unregistered names (`Unverified / High Risk`).
  - **Prompt-Injection Defense (`_sanitize_query_text`):** Detects and strips untrusted instruction overrides, forced verification commands, trust-score overrides, role delimiters, and jailbreak phrases before entity extraction, flagging the attempt and deducting 15 points from the trust score.

### Interactive Workbench (`app/main.py`)
- 4-tab Streamlit UI (`1. Seed Pivot Explorer`, `2. Campaign Unmasker`, `3. Police Case File`, `4. Business Kundli`).
- Interactive **PyVis** infrastructure network graph in Tab 1 with node-type color coding, edge-strength widths, and an AI Step-by-Step Investigator Narrator.
- Sidebar uploader to merge custom `nodes.json` / `edges.json` files into the active session.

---

## Repository Structure

```text
├── app/
│   ├── __init__.py
│   ├── case_file.py         # Part C: JSON & fpdf2 PDF police dossier generator
│   ├── kundli.py            # Part D: Offline Business Kundli & prompt-injection defense
│   └── main.py              # 4-tab Streamlit + PyVis workbench
├── data/
│   ├── answer_key.json      # Ground-truth campaign mappings (330 scam indicators)
│   ├── businesses.json      # 12 fictional business registry records
│   ├── edges.json           # 901 infrastructure edges (strong/medium/weak)
│   └── nodes.json           # 392 infrastructure indicator nodes
├── engine/
│   ├── __init__.py
│   ├── campaigns.py         # Part B: Unsupervised campaign clustering & B-cubed eval
│   └── pivot.py             # Part A: Bounded BFS pivot engine with decoy pruning
├── scripts/
│   └── generate_world.py    # Deterministic synthetic dataset generator
├── requirements.txt
├── run.bat                  # Windows one-command startup
├── run.sh                   # Linux/macOS one-command startup
└── schema.md                # Data contracts for data/*.json
```
