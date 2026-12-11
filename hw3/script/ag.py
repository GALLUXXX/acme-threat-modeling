#!/usr/bin/env python3
"""AG - Task 4: attack graph, path enumeration and path risk.

Model: privilege-state MultiGraph. Nodes are (host, privilege) states plus
the attacker's entry node; parallel edges are distinct attack actions
(exploits, misconfigurations, trust relations) between the same states.
Credentials acquired along a path (e.g. VPN credentials stolen from H04) are
carried with the path and enable PR:L exploits later in the same path.

Path enumeration (per scenario x goal): depth-first search of simple paths
monotonicity (privilege on a host never decreases, no host revisited unless
the privilege grows) and cycle-freedom. Optional *dominance pruning* drops a
partial path when an earlier state reaches the new state directly with no
greater MTAO, no credential gained in between and (for the goal state) no
lower impact: it never removes the maximum-risk path. The maximum risk over
the enumerated paths is checked against an independent Dijkstra computation
at every run.

Risk per path (handout B3.6): each step k has sojourn rate lambda_k =
AV*AC*PR*UI (CVSS v3) or AV*AC*Au (v2); MTAO = sum_k 1/lambda_k;
Likelihood = -20*log10((MTAO - MTAOmin)/MTAO); Impact = C_n + I_n + A_n of
the last step n; Risk = Likelihood * Impact. The target risk of a goal is the
maximum over its paths, risk(s, t) = max_i risk(AP_i).
"""
from __future__ import annotations

import argparse
import csv
import heapq
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model import (OUT, ROOT, INTERNET, PRIV, PRIV_NAME, MitigationState,  # noqa: E402
                   Network, load_json)

START_PRIV = PRIV["root"]  # the attacker fully controls its own internet node


def scenario_start(net: dict, model: Network, sid: str):
    s = next(x for x in net["attacker_scenarios"] if x["id"] == sid)
    creds = frozenset(model.params["scenario_credentials"].get(sid, []))
    if "entry_host" in s:
        node = (s["entry_host"], PRIV[s["initial_privilege"]])
        creds = creds | model.creds_from(node[0], node[1])
    else:
        node = (INTERNET, START_PRIV)
    return node, creds


def goal_ok(node, goal) -> bool:
    return node[0] == goal["host"] and node[1] >= PRIV[goal["privilege"]]


class PathEnumerator:
    def __init__(self, model: Network, max_len: int | None = None, prune: bool = True):
        self.m = model
        self.prune = prune
        self.max_len = max_len or model.params["max_path_length"]
        self._succ = {}

    def succ(self, node, creds):
        key = (node, creds)
        if key not in self._succ:
            self._succ[key] = list(self.m.successors(node, creds))
        return self._succ[key]

    def enumerate(self, start, creds0, goal, limit=200000):
        paths = []
        # stack frames: nodes list, steps list, cumulative times, creds per position, held dict
        nodes, steps, cum, credl = [start], [], [0.0], [creds0]
        held = {start[0]: start[1]}
        self.pruned = 0

        def dfs():
            if len(paths) >= limit:
                return
            u = nodes[-1]
            cu = credl[-1]
            for (a, v, t) in self.succ(u, cu):
                if held.get(v[0], -1) >= v[1]:
                    continue  # no progress on that host
                tv = cum[-1] + t
                # dominance pruning: earlier state w reaches v (or better) no slower
                dominated = False
                for i in range(len(nodes) - 1 if self.prune else 0):
                    if credl[-1] != credl[i]:
                        # a credential was acquired after position i: skipping would lose it
                        continue
                    for (a2, v2, t2) in self.succ(nodes[i], credl[i]):
                        if v2[0] == v[0] and v2[1] >= v[1] and cum[i] + t2 <= tv + 1e-12 and \
                                (not goal_ok(v, goal) or a2.impact >= a.impact - 1e-12):
                            dominated = True
                            break
                    if dominated:
                        break
                if dominated:
                    self.pruned += 1
                    continue
                cv = cu | frozenset(self.m.creds_from(v[0], v[1]))
                prev = held.get(v[0])
                nodes.append(v); steps.append((a, t)); cum.append(tv); credl.append(cv)
                held[v[0]] = v[1]
                if goal_ok(v, goal):
                    paths.append((list(nodes), list(steps), tv))
                elif len(steps) < self.max_len:
                    dfs()
                nodes.pop(); steps.pop(); cum.pop(); credl.pop()
                if prev is None:
                    del held[v[0]]
                else:
                    held[v[0]] = prev

        dfs()
        return paths


def goal_best(model: Network, start, creds0, goals):
    """Exact maximum path risk per goal, independent of the enumeration.

    For a fixed last edge e = (u -> goal state), risk = L(MTAO_prefix + 1/lambda_e) * I_e
    decreases with the prefix MTAO, so the best path uses the minimum-MTAO prefix to u.
    One Dijkstra per goal over (state, credentials), never expanding goal states.
    Returns {goal_id: (risk, mtao, impact, [action ids])}."""
    out = {}
    for g in goals:
        dist = {(start, creds0): 0.0}
        prev = {}
        pq = [(0.0, 0, start, creds0)]
        tie = 0
        best = None
        while pq:
            d, _, u, cu = heapq.heappop(pq)
            if d > dist.get((u, cu), float("inf")) + 1e-12:
                continue
            for (a, v, t) in model.successors(u, cu):
                nd = d + t
                if goal_ok(v, g):
                    r = model.risk(nd, a.impact)
                    if best is None or r > best[0] + 1e-12:
                        steps, k = [a.aid], (u, cu)
                        while k in prev:
                            pk, pa = prev[k]
                            steps.append(pa.aid)
                            k = pk
                        best = (r, nd, a.impact, list(reversed(steps)))
                    continue
                cv = cu | frozenset(model.creds_from(v[0], v[1]))
                if nd < dist.get((v, cv), float("inf")) - 1e-12:
                    dist[(v, cv)] = nd
                    prev[(v, cv)] = ((u, cu), a)
                    tie += 1
                    heapq.heappush(pq, (nd, tie, v, cv))
        if best is not None:
            out[g["id"]] = best
    return out


def reachable_states(model: Network, start, creds0):
    """All (host, priv) states reachable by the attacker (for STRIDE feasibility)."""
    seen, stack = set(), [(start, creds0)]
    states = {}
    while stack:
        u, cu = stack.pop()
        if (u, cu) in seen:
            continue
        seen.add((u, cu))
        states[u[0]] = max(states.get(u[0], -1), u[1])
        for (a, v, t) in model.successors(u, cu):
            stack.append((v, cu | frozenset(model.creds_from(v[0], v[1]))))
    return states


def goal_risks(model: Network, net: dict):
    """Exact goal risk (max over paths) via goal_best; used by MITIGATE."""
    out = {}
    for s in net["attacker_scenarios"]:
        start, creds = scenario_start(net, model, s["id"])
        best = goal_best(model, start, creds, net["goals"])
        for g in net["goals"]:
            out[(s["id"], g["id"])] = best[g["id"]][0] if g["id"] in best else 0.0
    return out


def path_elements(steps, model: Network):
    """Elements a path depends on: vulnerabilities, misconfigs, trusts and the
    network links (src, dst, port) it traverses."""
    return [a.aid for (a, t) in steps]


def run(net, mit_ids=(), out=None, quiet=False):
    model = Network(net, MitigationState.from_ids(net, mit_ids))
    en = PathEnumerator(model, prune=False)      # exhaustive enumeration
    enp = PathEnumerator(model, prune=True)      # non-dominated subset (scalability option)
    rows, summary = [], []
    t_all = time.perf_counter()
    for s in net["attacker_scenarios"]:
        start, creds = scenario_start(net, model, s["id"])
        best = goal_best(model, start, creds, net["goals"])
        for g in net["goals"]:
            t0 = time.perf_counter()
            paths = en.enumerate(start, creds, g)
            dt = time.perf_counter() - t0
            t1 = time.perf_counter()
            nd = {tuple(a.aid for a, _ in p[1]) for p in enp.enumerate(start, creds, g)}
            dt_nd = time.perf_counter() - t1
            risks = []
            for (nodes, steps, mtao) in paths:
                L = model.likelihood(mtao)
                imp = steps[-1][0].impact
                risks.append(L * imp)
                hops = []
                for (n0, (a, t), n1) in zip(nodes, steps, nodes[1:]):
                    via = ""
                    if a.kind in ("remote-exploit", "misconfig"):
                        r = model.reach(n0[0], n1[0], a.port)
                        via = f"[{r}]" if r and r != "fw" else ""
                    hops.append(f"{n0[0]}={PRIV_NAME[n0[1]] if n0[0] != INTERNET else 'attacker'}"
                                f" --{a.aid}{via}(1/λ={t:.2f})-->")
                hops.append(f"{nodes[-1][0]}={PRIV_NAME[nodes[-1][1]]}")
                rows.append({"scenario": s["id"], "goal": g["id"], "length": len(steps),
                             "non_dominated": tuple(a.aid for a, _ in steps) in nd,
                             "mtao": round(mtao, 3), "likelihood": round(L, 4), "impact": round(imp, 3),
                             "risk": round(L * imp, 4), "steps": ";".join(a.aid for a, _ in steps),
                             "path": " ".join(hops)})
            gr = max(risks) if risks else 0.0
            exact = best[g["id"]][0] if g["id"] in best else 0.0
            assert abs(gr - exact) < 1e-9, f"enumeration/dijkstra mismatch {s['id']} {g['id']}: {gr} vs {exact}"
            summary.append({"scenario": s["id"], "goal": g["id"], "goal_host": g["host"],
                            "paths": len(paths), "non_dominated_paths": len(nd),
                            "time_s": round(dt, 4), "time_non_dominated_s": round(dt_nd, 4),
                            "max_length": max((len(p[1]) for p in paths), default=0),
                            "max_risk_path_mtao": round(best[g["id"]][1], 3) if g["id"] in best else None,
                            "min_mtao": round(min(p[2] for p in paths), 3) if paths else None,
                            "goal_risk": round(gr, 4),
                            "max_risk_path": " -> ".join(best[g["id"]][3]) if g["id"] in best else "unreachable"})
    total_time = time.perf_counter() - t_all
    # rank paths
    rows.sort(key=lambda r: (-r["risk"], r["mtao"], r["scenario"], r["goal"]))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    if out:
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "attack_paths.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["rank", "scenario", "goal", "length", "non_dominated", "mtao", "likelihood",
                                              "impact", "risk", "steps", "path"])
            w.writeheader()
            w.writerows(rows)
        with open(os.path.join(out, "attack_summary.json"), "w") as f:
            json.dump({"mitigations": list(mit_ids), "total_enumeration_time_s": round(total_time, 3),
                       "total_paths": len(rows), "per_goal": summary,
                       "target_risk": {f"{x['scenario']}/{x['goal']}": x["goal_risk"] for x in summary}},
                      f, indent=2)
    if not quiet:
        print(f"{len(rows)} paths in {total_time:.2f}s")
        for x in summary:
            print(f"  {x['scenario']} {x['goal']} ({x['goal_host']}): {x['paths']:5d} paths "
                  f"({x['non_dominated_paths']} non-dominated), "
                  f"risk {x['goal_risk']:.3f}, min MTAO {x['min_mtao']}, {x['time_s']}s")
    return model, rows, summary, total_time


def state_graph(model: Network, net: dict):
    """Full attack graph reachable from any scenario (for visualisation)."""
    import networkx as nx
    G = nx.MultiDiGraph()
    for s in net["attacker_scenarios"]:
        start, creds = scenario_start(net, model, s["id"])
        G.add_node(start, scen=s["id"])
        seen, stack = set(), [(start, creds)]
        while stack:
            u, cu = stack.pop()
            if (u, cu) in seen:
                continue
            seen.add((u, cu))
            for (a, v, t) in model.successors(u, cu):
                if v[0] == u[0] and v[1] <= u[1]:
                    continue
                if not G.has_edge(u, v, key=a.aid):
                    G.add_edge(u, v, key=a.aid, t=t, kind=a.kind)
                stack.append((v, cu | frozenset(model.creds_from(v[0], v[1]))))
    return G


def draw(model: Network, net: dict, rows, out: str, fname="attack_graph", top=3):
    G = state_graph(model, net)
    colors = ["#c0392b", "#8e44ad", "#d35400"]
    top_rows = rows[:top]
    hl = {}
    for k, r in enumerate(top_rows):
        ids = r["steps"].split(";")
        # reconstruct node sequence from the textual path
        toks = [t for t in r["path"].split(" ") if "=" in t and not t.startswith("--")]
        seq = []
        for t in toks:
            h, p = t.split("=")
            seq.append((h, START_PRIV if h == INTERNET else PRIV[p]))
        for (u, v, aid) in zip(seq, seq[1:], ids):
            hl.setdefault((u, v, aid), []).append(k)
    goals = {(g["host"]) for g in net["goals"]}
    name = lambda n: "ATTACKER\\n(internet, S1)" if n[0] == INTERNET else \
        f"{n[0]} {model.hosts[n[0]]['name']}\\n{PRIV_NAME[n[1]]}"
    L = ['digraph AG {', ' graph [rankdir=LR, fontname="Helvetica", splines=true, nodesep=0.15, ranksep=0.7, '
         f'labelloc=t, fontsize=18, label="Attack graph (privilege-state multigraph) - top {top} paths highlighted\\n'
         + "  ".join(f"#{i+1} {r['scenario']}/{r['goal']} risk={r['risk']:.2f} MTAO={r['mtao']:.2f}"
                     for i, r in enumerate(top_rows)) + '"];',
         ' node [shape=box, style="rounded,filled", fillcolor=white, fontname="Helvetica", fontsize=9];',
         ' edge [fontname="Helvetica", fontsize=7, color="#b3b6b7"];']
    ids = {}
    for i, n in enumerate(G.nodes):
        ids[n] = f"n{i}"
        fill = "#f5b7b1" if n[0] == INTERNET else ("#fadbd8" if n[0] == "H10" and n[1] == PRIV["user"] else
                                                     "#f9e79f" if n[0] in goals else "white")
        pen = "2" if n[0] in goals else "1"
        L.append(f' {ids[n]} [label="{name(n)}", fillcolor="{fill}", penwidth={pen}];')
    for (u, v, k, d) in G.edges(keys=True, data=True):
        if (u, v, k) in hl:
            c = colors[hl[(u, v, k)][0]]
            L.append(f' {ids[u]} -> {ids[v]} [label="{k}\\n#{",#".join(str(x+1) for x in hl[(u, v, k)])}", '
                     f'color="{c}", fontcolor="{c}", penwidth=3.2];')
        else:
            style = "dashed" if d["kind"] == "trust" else "solid"
            L.append(f' {ids[u]} -> {ids[v]} [label="{k}", style={style}];')
    L.append('}')
    dot = os.path.join(out, f"{fname}.dot")
    with open(dot, "w") as f:
        f.write("\n".join(L))
    subprocess.run(["dot", "-Tpng", "-Gdpi=90", dot, "-o", os.path.join(out, f"{fname}.png")], check=True)
    return G


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", nargs="?", default=os.path.join(ROOT, "data", "network_v1.1.json"))
    ap.add_argument("--mitigations", default="", help="comma-separated mitigation ids to apply")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    from loader import load
    net, _ = load(a.network)
    mids = [m for m in a.mitigations.split(",") if m]
    model, rows, summary, _ = run(net, mids, out=a.out)
    G = draw(model, net, rows, a.out)
    # complementary view: best path of the three highest-risk *distinct* goals
    seen, distinct = set(), []
    for r in rows:
        if r["goal"] not in seen:
            seen.add(r["goal"]); distinct.append(r)
    draw(model, net, distinct, a.out, fname="attack_graph_distinct_goals")
    print(f"attack graph: {G.number_of_nodes()} states, {G.number_of_edges()} edges")
    return 0


if __name__ == "__main__":
    sys.exit(main())
