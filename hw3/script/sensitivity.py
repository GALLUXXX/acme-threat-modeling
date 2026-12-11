#!/usr/bin/env python3
"""Sensitivity of the Task 4/5 results to the model's free parameters and to
assumption A1. For each variant: total paths, baseline total risk, exact
optimum at 30% and 60% budget. Output: output/sensitivity.json"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model as M  # noqa: E402
from loader import load  # noqa: E402
import mitigate  # noqa: E402

REC = ["M01", "M02", "M03", "M04", "M07", "M09", "M11", "M14", "M15", "M16", "M17"]

import copy as _copy


def _harder_trusts(p):
    q = _copy.deepcopy(p)
    for k, v in q["non_cve_steps"].items():
        if not k.startswith("MC"):
            v["vector"] = v["vector"].replace("AC:L", "AC:H")
    return q["non_cve_steps"]


VARIANTS = {
    "baseline (handout formulas, FIRST weights)": {},
    "impact weights of the handout example (H=1.5, L=0.59)": {"cia_weights_v3": {"H": 1.5, "L": 0.589, "N": 0.0}},
    "MTAOmin = 0.5": {"mtao_min": 0.5},
    "MTAOmin = 1.5": {"mtao_min": 1.5},
    "credential reuse harder (trust steps AC:H)": "HARDER_TRUSTS",
    "A1 relaxed: intra-zone traffic allowed": {"intra_zone_allow": True},
}


def main():
    net, _ = load(os.path.join(M.ROOT, "data", "network_v1.1.json"))
    base = M.load_params()
    out = {}
    total = sum(m["cost"] for m in net["mitigations"])
    for name, over in VARIANTS.items():
        if over == "HARDER_TRUSTS":
            over = {"non_cve_steps": _harder_trusts(base)}
        p = {**base, **over}
        M._params_cached = lambda p=p: p  # noqa: E731
        ev = mitigate.Evaluator(net)
        if over.get("intra_zone_allow"):
            # denser graph: exhaustive enumeration and exhaustive search are not needed to answer the
            # governance question "do the baseline plans still hold if A1 is wrong?"
            import time
            from ag import PathEnumerator, scenario_start
            mdl = M.Network(net)
            en = PathEnumerator(mdl, prune=True)
            t = time.perf_counter(); n = 0
            for sc in net["attacker_scenarios"]:
                st, c = scenario_start(net, mdl, sc["id"])
                for g in net["goals"]:
                    n += len(en.enumerate(st, c, g, limit=20000))
            res = {"paths": f">= {n} non-dominated ({time.perf_counter() - t:.1f}s; exhaustive count not attempted)",
                   "baseline_risk": round(ev.total(()), 3), "pruned": "n/a"}
            cands = [m["id"] for m in net["mitigations"] if m["type"] != "detect_only"]
            for b in (30, 60):
                sel, cost, r, nev = mitigate.exact(ev, cands, total * b / 100)
                res[f"optimum_{b}_under_A1_relaxed"] = {"selection": sel, "cost": cost, "risk": round(r, 3),
                                                        "subsets": nev}
            for plan_name, plan in (("recommended_plan", REC), ("recommended_plan_without_M09",
                                                                 [m for m in REC if m != "M09"])):
                rr = ev.risks(plan)
                res[plan_name] = {"selection": plan, "cost": sum(ev.cost[m] for m in plan),
                                  "risk": round(sum(rr.values()), 3),
                                  "open_goals": sorted(f"{k[0]}/{k[1]}" for k, v in rr.items() if v > 0)}
            for b, plan in (("30", out_base["exact_30"]["selection"]), ("60", out_base["exact_60"]["selection"])):
                rr = ev.risks(plan)
                res[f"exact_{b}"] = {"selection": plan, "cost": sum(ev.cost[m] for m in plan),
                                     "risk": round(sum(rr.values()), 3),
                                     "note": "baseline plan re-evaluated under relaxed A1",
                                     "open_goals": sorted(f"{k[0]}/{k[1]}" for k, v in rr.items() if v > 0)}
                gsel, gc, gr, _ = mitigate.greedy(ev, [m["id"] for m in net["mitigations"]
                                                       if m["type"] != "detect_only"], total * int(b) / 100)
                res[f"greedy_{b}"] = {"selection": gsel, "cost": gc, "risk": round(gr, 3)}
            out[name] = res
            print(name, res)
            continue
        rel, irr, n = mitigate.relevant_mitigations(ev)
        res = {"paths": n, "baseline_risk": round(ev.total(()), 3), "pruned": irr}
        for b in (0.3, 0.6):
            sel, cost, r, _ = mitigate.exact(ev, rel, total * b)
            res[f"exact_{int(b*100)}"] = {"selection": sel, "cost": cost, "risk": round(r, 3)}
        if not out:
            out_base = res
            rr = ev.risks(REC)
            res["recommended_plan"] = {"selection": REC, "cost": sum(ev.cost[m] for m in REC),
                                       "risk": round(sum(rr.values()), 3),
                                       "open_goals": sorted(f"{k[0]}/{k[1]}" for k, v in rr.items() if v > 0)}
        out[name] = res
        print(name, res)
    with open(os.path.join(M.OUT, "sensitivity.json"), "w") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
