#!/usr/bin/env python3
"""MITIGATE - Task 5: apply mitigations, recompute risk, select under budget.

Objective: minimise the total residual risk
    R(S) = sum over scenarios s and goals g of  max_{paths p of (s,g)} risk(p)
subject to  cost(S) <= budget, for budgets of 30% and 60% of the total cost.

Methods
* greedy baseline: repeatedly add the affordable mitigation with the highest
  marginal risk reduction per euro; stops when no affordable mitigation
  reduces risk;
* exact: exhaustive search over the *pruned* candidate set. A mitigation is
  pruned when it cannot change any path (its element lies on no attack path
  and it does not rescale time) - removing elements never creates new paths,
  so such a mitigation has zero effect in every combination. The remaining
  subsets are all evaluated (exact optimum; ties broken by lower cost).
  An ILP (PuLP + HiGHS) cross-check is run on the path-cover relaxation.
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model import OUT, ROOT, MitigationState, Network  # noqa: E402
from ag import PathEnumerator, goal_risks, scenario_start, draw as ag_draw, run as ag_run  # noqa: E402


class Evaluator:
    def __init__(self, net):
        self.net = net
        self.cost = {m["id"]: m["cost"] for m in net["mitigations"]}
        self.cache = {}

    def risks(self, ids):
        key = frozenset(ids)
        if key not in self.cache:
            model = Network(self.net, MitigationState.from_ids(self.net, key))
            self.cache[key] = goal_risks(model, self.net)
        return self.cache[key]

    def total(self, ids):
        return sum(self.risks(ids).values())

    def paths(self, ids):
        model = Network(self.net, MitigationState.from_ids(self.net, ids))
        en = PathEnumerator(model, prune=False)
        out = {}
        for s in self.net["attacker_scenarios"]:
            st, c = scenario_start(self.net, model, s["id"])
            for g in self.net["goals"]:
                out[(s["id"], g["id"])] = en.enumerate(st, c, g, limit=10 ** 7)
        return out


def relevant_mitigations(ev: Evaluator):
    base = ev.paths(())
    nbase = sum(len(v) for v in base.values())
    rel, irr = [], []
    for m in ev.net["mitigations"]:
        if m["type"] == "scale_time":
            rel.append(m["id"]); continue
        n = sum(len(v) for v in ev.paths((m["id"],)).values())
        (rel if n < nbase else irr).append(m["id"])
    return rel, irr, nbase


def greedy(ev: Evaluator, cands, budget):
    chosen, spent, cur = [], 0, ev.total(())
    trace = []
    while True:
        best = None
        for m in cands:
            if m in chosen or spent + ev.cost[m] > budget:
                continue
            r = ev.total(chosen + [m])
            gain = cur - r
            ratio = gain / ev.cost[m]
            if gain > 1e-9 and (best is None or ratio > best[0] + 1e-15):
                best = (ratio, m, r, gain)
        if best is None:
            break
        chosen.append(best[1]); spent += ev.cost[best[1]]; cur = best[2]
        trace.append({"pick": best[1], "gain": round(best[3], 4), "gain_per_keur": round(best[0] * 1000, 4),
                      "risk_after": round(cur, 4), "spent": spent})
    return chosen, spent, cur, trace


def exact(ev: Evaluator, cands, budget):
    best = (ev.total(()), 0, ())
    n_eval = 0
    for k in range(1, len(cands) + 1):
        for sub in itertools.combinations(cands, k):
            c = sum(ev.cost[m] for m in sub)
            if c > budget:
                continue
            n_eval += 1
            r = ev.total(sub)
            if r < best[0] - 1e-9 or (abs(r - best[0]) <= 1e-9 and c < best[1]):
                best = (r, c, sub)
    return list(best[2]), best[1], best[0], n_eval


def ilp_cover(ev: Evaluator, cands, budget):
    """Cross-check: ILP that maximises the impact-weighted number of
    (scenario, goal) pairs whose *every* path is broken, ignoring the
    time-scaling effect (EDR). x_m binary, y_sg binary,
    y_sg <= sum_{m breaks p} x_m for every path p of (s,g)."""
    import pulp
    base = ev.paths(())
    breaks = {}
    for m in cands:
        if any(x["id"] == m and x["type"] == "scale_time" for x in ev.net["mitigations"]):
            continue
        alive = set()
        for key, plist in ev.paths((m,)).items():
            for p in plist:
                alive.add((key, tuple(a.aid for a, _ in p[1])))
        breaks[m] = alive
    prob = pulp.LpProblem("cover", pulp.LpMaximize)
    x = {m: prob.add_variable(f"x_{m}", cat="Binary") for m in breaks}
    model = Network(ev.net)
    imp = {g["id"]: float(model.hosts[g["host"]]["criticality"]) for g in ev.net["goals"]}
    y = {k: prob.add_variable(f"y_{k[0]}_{k[1]}", cat="Binary") for k in base}
    prob += pulp.lpSum(imp[k[1]] * y[k] for k in base) - 1e-7 * pulp.lpSum(ev.cost[m] * x[m] for m in x)
    prob += pulp.lpSum(ev.cost[m] * x[m] for m in x) <= budget
    for k, plist in base.items():
        for p in plist:
            sig = (k, tuple(a.aid for a, _ in p[1]))
            killers = [x[m] for m in x if sig not in breaks[m]]
            prob += y[k] <= pulp.lpSum(killers)
    prob.solve(pulp.getSolver(pulp.listSolvers(onlyAvailable=True)[0], msg=False))
    sel = sorted(m for m in x if x[m].value() > 0.5)
    closed = sorted(f"{k[0]}/{k[1]}" for k in y if y[k].value() > 0.5)
    return sel, closed


def critical_elements(ev: Evaluator):
    base = ev.paths(())
    total = sum(len(v) for v in base.values())
    cnt = Counter()
    link = Counter()
    for plist in base.values():
        for (nodes, steps, _) in plist:
            for aid in {a.aid for a, _ in steps}:
                cnt[aid] += 1
            for (n0, (a, _), n1) in zip(nodes, steps, nodes[1:]):
                if a.kind in ("remote-exploit", "misconfig"):
                    link[(n0[0], n1[0], a.port)] += 1
    return total, cnt, link


def single_element_removal(net, ev: Evaluator, base_total_risk):
    """Patch each vulnerability instance alone (whether or not a mitigation exists)."""
    rows = []
    model0 = Network(net)
    base = ev.paths(())
    nbase = sum(len(v) for v in base.values())
    for h in net["network"]["hosts"]:
        for v in h["vulnerabilities"]:
            st = MitigationState(patched={(h["id"], v["cve"])})
            model = Network(net, st)
            r = goal_risks(model, net)
            en = PathEnumerator(model, prune=False)
            n = 0
            for s in net["attacker_scenarios"]:
                s0, c = scenario_start(net, model, s["id"])
                for g in net["goals"]:
                    n += len(en.enumerate(s0, c, g, limit=10 ** 7))
            mit = [m["id"] for m in net["mitigations"] if m["type"] == "patch" and [h["id"], v["cve"]] in m["targets"]]
            rows.append({"element": f"{v['cve']}@{h['id']}", "cvss": model0.cve[v["cve"]].base_score,
                         "paths_broken": nbase - n, "paths_broken_pct": round(100 * (nbase - n) / nbase, 1),
                         "risk_reduction": round(base_total_risk - sum(r.values()), 4),
                         "covered_by": ",".join(mit) or "none"})
    return rows


def table_row(label, ev: Evaluator, ids, net):
    r = ev.risks(ids)
    paths = ev.paths(ids)
    row = {"plan": label, "mitigations": "+".join(sorted(ids)) or "-",
           "cost": sum(ev.cost[m] for m in ids), "total_risk": round(sum(r.values()), 3),
           "surviving_paths": sum(len(v) for v in paths.values())}
    for g in net["goals"]:
        row[f"{g['id']}_risk"] = round(max(r[(s['id'], g['id'])] for s in net["attacker_scenarios"]), 3)
        row[f"{g['id']}_paths"] = sum(len(paths[(s['id'], g['id'])]) for s in net["attacker_scenarios"])
    return row


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", nargs="?", default=os.path.join(ROOT, "data", "network_v1.1.json"))
    ap.add_argument("--apply", default=None, help="only apply this comma-separated subset and print risks")
    ap.add_argument("--budgets", default="0.3,0.6")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    from loader import load
    net, _ = load(a.network)
    ev = Evaluator(net)
    if a.apply is not None:
        ids = [m for m in a.apply.split(",") if m]
        print(json.dumps(table_row("custom", ev, ids, net), indent=2))
        return 0
    os.makedirs(a.out, exist_ok=True)
    total_cost = sum(ev.cost.values())
    t0 = time.perf_counter()
    rel, irr, nbase = relevant_mitigations(ev)
    print(f"baseline paths {nbase}; relevant mitigations {rel}; pruned (no effect) {irr}")
    base_risk = ev.total(())
    plans = [table_row("baseline", ev, [], net)]
    report = {"total_cost": total_cost, "baseline_total_risk": round(base_risk, 4),
              "candidates": rel, "pruned_no_effect": irr, "budgets": {}}
    for b in [float(x) for x in a.budgets.split(",")]:
        budget = round(total_cost * b, 2)
        tg = time.perf_counter()
        g_sel, g_cost, g_r, trace = greedy(ev, rel, budget)
        tg = time.perf_counter() - tg
        te = time.perf_counter()
        e_sel, e_cost, e_r, n_eval = exact(ev, rel, budget)
        te = time.perf_counter() - te
        i_sel, i_closed = ilp_cover(ev, rel, budget)
        pct = int(round(b * 100))
        plans.append(table_row(f"greedy {pct}%", ev, g_sel, net))
        plans.append(table_row(f"exact {pct}%", ev, e_sel, net))
        report["budgets"][f"{pct}%"] = {
            "budget": budget,
            "greedy": {"selection": g_sel, "cost": g_cost, "total_risk": round(g_r, 4), "time_s": round(tg, 2),
                       "trace": trace},
            "exact": {"selection": e_sel, "cost": e_cost, "total_risk": round(e_r, 4), "time_s": round(te, 2),
                      "subsets_evaluated": n_eval},
            "ilp_path_cover_crosscheck": {"selection": i_sel, "goals_fully_closed": i_closed}}
        print(f"{pct}% budget {budget}: greedy {g_sel} cost {g_cost} risk {g_r:.3f} | "
              f"exact {e_sel} cost {e_cost} risk {e_r:.3f} ({n_eval} subsets, {te:.1f}s) | ILP {i_sel}")
    allm = [m for m in ev.cost if m not in irr]
    plans.append(table_row("all relevant", ev, rel, net))
    keys = list(plans[0].keys())
    with open(os.path.join(a.out, "mitigation_plan.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader(); w.writerows(plans)
    # critical elements
    total, cnt, link = critical_elements(ev)
    with open(os.path.join(a.out, "critical_elements.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["element", "type", "paths_containing", "pct_of_paths"])
        for e, c in sorted(cnt.items(), key=lambda x: (-x[1], x[0])):
            w.writerow([e, "action", c, round(100 * c / total, 1)])
        for (s, d, p), c in sorted(link.items(), key=lambda x: (-x[1], x[0])):
            w.writerow([f"{s}->{d}:{p}", "network link", c, round(100 * c / total, 1)])
    single = single_element_removal(net, ev, base_risk)
    single.sort(key=lambda r: (-r["paths_broken"], -r["risk_reduction"], r["element"]))
    with open(os.path.join(a.out, "single_patch_effect.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(single[0].keys()))
        w.writeheader(); w.writerows(single)
    report["critical"] = {"total_paths": total,
                          "top_actions": sorted(cnt.items(), key=lambda x: (-x[1], x[0]))[:8],
                          "top_links": [[f"{s}->{d}:{p}", c] for (s, d, p), c in
                                        sorted(link.items(), key=lambda x: (-x[1], x[0]))[:5]]}
    report["single_mitigation_effect"] = {}
    for m in net["mitigations"]:
        r = ev.total([m["id"]])
        report["single_mitigation_effect"][m["id"]] = {"cost": m["cost"], "risk_reduction": round(base_risk - r, 4),
                                                        "per_keur": round(1000 * (base_risk - r) / m["cost"], 4)}
    report["runtime_s"] = round(time.perf_counter() - t0, 1)
    with open(os.path.join(a.out, "mitigation_report.json"), "w") as f:
        json.dump(report, f, indent=2)
    # residual-risk paths for the exact 60% plan: re-run AG on the mitigated model
    sel60 = report["budgets"].get("60%", {}).get("exact", {}).get("selection")
    if sel60 is not None:
        resid = os.path.join(a.out, "residual_60")
        import shutil
        shutil.rmtree(resid, ignore_errors=True)
        rmodel, rrows, _, _ = ag_run(net, sel60, out=resid, quiet=True)
        if rrows:
            ag_draw(rmodel, net, rrows, resid, fname="attack_graph_residual", top=min(3, len(rrows)))
    print(f"done in {report['runtime_s']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
