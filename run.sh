#!/usr/bin/env bash
set -e

PY="${PY:-$(command -v python || command -v python3)}"

"$PY" -m pip install -r requirements.txt
"$PY" engine/campaigns.py
"$PY" -m streamlit run app/main.py
