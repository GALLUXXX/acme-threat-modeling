#!/usr/bin/env bash
# Full pipeline, in dependency order. sensitivity.py takes about 20 minutes (assumption-A1 variant).
set -euo pipefail
cd "$(dirname "$0")"
python script/fetch_data.py      # pinned data sources -> data/raw
python script/loader.py          # Task 1 (LOADER)
python script/ag.py              # Task 4 (AG)
python script/mitigate.py        # Task 5 (MITIGATE)
python script/stride.py          # Task 2 (STRIDE), uses the Task 5 plans for the residual columns
python script/mapper.py          # Task 3 (MAPPER)
python script/sensitivity.py     # robustness (Section 7.6)
pytest -q test/                  # sanity tests
python docs/build_report.py ${REPO_URL:+--repo "$REPO_URL"}   # output/HW3_report.pdf (REPO_URL=https://github.com/... ./run_all.sh)
