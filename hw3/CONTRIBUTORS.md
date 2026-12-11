# Roles, responsibilities and contributions

Group of four. Every deliverable has exactly one **owner** (responsible for content, correctness and
defending it at the oral discussion) and one **reviewer** (independent check before submission).
No two members own the same deliverable.

| Member | Matricola | Role | Owns (repository) | Owns (report) | Reviews |
|---|---|---|---|---|---|
| Valerio Galluzzi | 2048581 | Coordinator, system modeller (Task 1) | `script/loader.py`, `docs/dfd_context.dot`, `docs/dfd_level0.dot`, `data/network_v1.1.json` (assumptions A1–A6, goals G4–G6), `README.md`, `run_all.sh`, `docs/build_report.py` | §1 Roles, §3 Task 1, §9 Q1 "What are we building?", report assembly | Task 2 (`stride.py`) |
| Kristian Gjinollari | 2046783 | Threat analyst (Task 2) | `script/stride.py`, `output/threat_table.csv`, `output/threats_excluded.csv` | §4 Task 2 (incl. the five most severe threats), §7.5 residual risk and treatment, §9 Q2 "What can go wrong?" | Task 3 (`mapper.py`) and Task 5 (`mitigate.py`) |
| Alessandro Maone | 1945149 | Threat intelligence and quality assurance (Task 3, tests) | `script/fetch_data.py`, `data/sources.sha256`, `script/mapper.py`, `script/sensitivity.py`, `test/test_pipeline.py` | §2 Data sources, §5 Task 3, §7.6 robustness, §8 Limitations, §9 Q4 "Did we do a good job?" | Task 4 (`ag.py`, `model.py`) |
| Tommaso Dionisi | 2079056 | Risk and optimisation engineer (Tasks 4–5) | `script/model.py`, `script/ag.py`, `script/mitigate.py`, `config/model_params.json` | §6 Task 4, §7.1–7.4 Task 5, §9 Q3 "What should we do about it?" | Task 1 (`loader.py`, DFDs) |

Joint activities (recorded in the report as joint, not as individual contributions): the kick-off
meeting that fixed the scope and the assumptions A1–A6, the final read-through, and the declaration
on the use of generative AI.

Interfaces between owners: `model.py` (T. Dionisi) is consumed by `stride.py` (K. Gjinollari) and
`mitigate.py`; `network_v1.1.json` (V. Galluzzi) is the single input of every script;
`mitigation_report.json` (T. Dionisi) feeds the residual columns of the threat table (K. Gjinollari);
`mapping_*` outputs (A. Maone) are standalone.
