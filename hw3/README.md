# HW3 – Automated Threat Modeling of ACME Retail Ltd

Security Governance, AY 2026-27. Pipeline that turns `network.json` into a system model, a STRIDE threat table,
a CVE → CWE → CAPEC → ATT&CK mapping, a multi-step attack graph with path risk, and a budget-constrained mitigation plan.

## Group

Valerio Galluzzi (2048581) · Kristian Gjinollari (2046783) · Alessandro Maone (1945149) · Tommaso Dionisi (2079056).
Who owns and who reviews each script, output and report section is in [CONTRIBUTORS.md](CONTRIBUTORS.md).

## Layout

```
data/      network.json (original input, untouched)
           network_v1.1.json (input + documented assumptions A1–A6, extra goals G4–G6)
           raw/  pinned external data (ATT&CK, CAPEC, NVD records, CISA KEV, CTID mapping)
           sources.sha256  checksums of the pinned files
config/    model_params.json  every free parameter of the risk model, with its source
docs/      dfd_context.dot, dfd_level0.dot  hand-written context-level and Level-0 DFDs
           build_report.py  builds output/HW3_report.pdf from the outputs
script/    loader.py  stride.py  mapper.py  ag.py  mitigate.py  (+ model.py shared model,
           fetch_data.py, sensitivity.py)
CONTRIBUTORS.md  roles, ownership and review matrix
test/      test_pipeline.py  sanity tests (pytest)
output/    all generated artefacts (DFDs, matrices, tables, graphs, plans)
```

## Requirements

Python ≥ 3.10 (results produced with 3.13.18), Graphviz (`dot` on PATH, 2.43.0 used), and:

```
pip install -r requirements.txt
```

## Run

```
python script/fetch_data.py          # downloads the pinned sources into data/raw (add --nvd-api to query NVD directly)
python script/loader.py              # Task 1: validation, graph model, DFD L0/L1, reachability matrices
python script/ag.py                  # Task 4: attack graph, all paths, MTAO / likelihood / impact / risk
python script/mitigate.py            # Task 5: greedy vs exact selection at 30% and 60% budgets
python script/stride.py              # Task 2: threat table (run after mitigate.py to get the residual columns)
python script/mapper.py              # Task 3: mapping table, coverage statistics, ATT&CK tactic heatmap
python script/sensitivity.py         # robustness to the parameters and to assumption A1 (about 20 minutes)
pytest -q test/                      # sanity checks
python docs/build_report.py --repo https://github.com/<user>/<repo>   # rebuilds output/HW3_report.pdf
```

or simply `./run_all.sh`.

Useful options:

* `python script/loader.py data/network.json --check-only` – validate any input; malformed input is rejected with
  one explicit message per error and exit code 1.
* `python script/ag.py --mitigations M07,M17` – attack graph and risk with a subset of mitigations applied.
* `python script/mitigate.py --apply M01,M03,M07` – risk per goal and surviving paths for any subset.

## Main outputs (`output/`)

| Task | File |
|---|---|
| 1 | `dfd_context.png`, `dfd_level0.png`, `dfd_level1.png`, `system_model.graphml`, `reachability_matrix.csv/.png`, `reachability_zones.csv`, `loader_report.json` (warnings, assumptions, DFD rule check) |
| 2 | `threat_table.csv` (feasible threats), `threats_excluded.csv` (rejected candidates with the reason) |
| 3 | `mapping_table.csv`, `mapping_chain_per_cve.csv`, `mapping_summary.json`, `attack_tactic_heatmap.png` |
| 4 | `attack_paths.csv`, `attack_summary.json`, `attack_graph.png` (top-3 paths), `attack_graph_distinct_goals.png` |
| 5 | `mitigation_plan.csv` (before/after), `mitigation_report.json`, `critical_elements.csv`, `single_patch_effect.csv`, `residual_60/` (paths and graph after the 60% plan), `sensitivity.json` |
| Report | `HW3_report.pdf` |

## Data sources (pinned)

| Source | Version |
|---|---|
| MITRE ATT&CK Enterprise (STIX 2.1) | 20.1, attack-stix-data commit a8db2f5 |
| MITRE CAPEC (STIX, mitre/cti) | 3.9 (latest release), commit e79c7c5 |
| NVD CVE records (API 2.0 schema, fkie-cad mirror) | commit fec51af (2026-12-10) |
| CISA KEV catalog | 2026.12.09 |
| CTID Mappings Explorer KEV → ATT&CK | KEV 07/28/2025, ATT&CK 16.1, commit 69c2e8e |

The ATT&CK bundle (55 MB) is not stored in the repository: `script/fetch_data.py` downloads it at the pinned commit
and verifies its checksum.
