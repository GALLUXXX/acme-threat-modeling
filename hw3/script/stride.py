#!/usr/bin/env python3
"""STRIDE - Task 2: automatic threat elicitation per DFD element.

STRIDE-per-element (Microsoft SDL): external entity -> S,R; process ->
S,T,R,I,D,E; data store -> T,I,D (+R for stores holding audit logs);
data flow -> T,I,D (credential/trust flows -> I).

Every candidate threat is kept only if it is *feasible* in this network: a
rule checks the evidence (reachable services, exploitable vulnerabilities,
misconfigurations, trust relations, attacker-reachable privilege computed by
the attack-graph engine for each attacker scenario). Infeasible candidates
are written to a separate file with the reason, so nothing is silently
dropped. Each feasible threat gets a severity = impact (criticality) x
handout likelihood of the minimum-MTAO way for the attacker to obtain the
needed state), and a residual flag after the selected mitigation plans.
"""
from __future__ import annotations

import argparse
import csv
import heapq
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model import OUT, ROOT, INTERNET, PRIV, MitigationState, Network  # noqa: E402
from ag import scenario_start  # noqa: E402

EASIEST_LAMBDA = 0.85 * 0.77 * 0.85 * 0.85  # one AV:N/AC:L/PR:N/UI:N step (availability attack without compromise)

PROPERTY = {"S": "authentication", "T": "integrity", "R": "non-repudiation", "I": "confidentiality",
            "D": "availability", "E": "authorization"}
NAME = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure",
        "D": "Denial of service", "E": "Elevation of privilege"}
AUTH_BYPASS_CWES = {"CWE-287", "CWE-288", "CWE-306", "CWE-1390", "CWE-1391", "CWE-1392"}
PER_ELEMENT = {"external_entity": "SR", "process": "STRIDE", "data_store": "TID", "data_flow": "TID",
               "credential_flow": "I"}


def state_times(model: Network, start, creds):
    """Dijkstra: earliest expected time at which each (host, priv) is held."""
    dist = {(start, creds): 0.0}
    best = {}
    pq = [(0.0, 0, start, creds)]
    k = 0
    while pq:
        d, _, u, cu = heapq.heappop(pq)
        if d > dist.get((u, cu), 1e18) + 1e-12:
            continue
        if u not in best or d < best[u]:
            best[u] = d
        for (a, v, t) in model.successors(u, cu):
            cv = cu | frozenset(model.creds_from(v[0], v[1]))
            if d + t < dist.get((v, cv), 1e18) - 1e-12:
                dist[(v, cv)] = d + t
                k += 1
                heapq.heappush(pq, (d + t, k, v, cv))
    return best


class Ctx:
    """Attacker capabilities for one scenario under a mitigation state."""

    def __init__(self, net, model: Network, sid):
        self.m = model
        start, creds = scenario_start(net, model, sid)
        self.start = start
        self.times = state_times(model, start, creds)
        self.creds = set(creds)
        for (h, p) in self.times:
            if h != INTERNET:
                self.creds |= model.creds_from(h, p)
        self.priv = {}
        for (h, p) in self.times:
            self.priv[h] = max(self.priv.get(h, -1), p)
        self.positions = {INTERNET} if start[0] == INTERNET else set()
        self.positions |= {h for h, p in self.priv.items() if h != INTERNET and p >= PRIV["user"]}

    def t_state(self, host, priv):
        ts = [t for (h, p), t in self.times.items() if h == host and p >= priv]
        return min(ts) if ts else None

    def exposure(self, host):
        """{port: [(src_zone->dst_zone)]} services of host reachable from attacker positions."""
        out = {}
        for s in self.m.hosts[host]["services"]:
            if s["port"] == 0:
                continue
            for pos in self.positions:
                if pos == host:
                    continue
                if self.m.reach(pos, host, s["port"]):
                    out.setdefault(s["port"], set()).add(pos)
        return out


def boundaries(model: Network, srcs, host):
    zs = sorted({f"{model.zone_of[s]}->{model.zone_of[host]}" for s in srcs
                 if model.zone_of[s] != model.zone_of[host]})
    return ", ".join(zs) if zs else "none (intra-host / same zone)"


def elicit(net, model: Network, ctxs: dict):
    """Return (feasible, excluded) candidate threats."""
    feas, excl = [], []
    n = net["network"]

    def add(elem, etype, cat, desc, tb, evidence, sids, host_for_sev, priv_needed):
        rec = {"element": elem, "element_type": etype, "stride": cat, "stride_name": NAME[cat],
               "violated_property": PROPERTY[cat], "description": desc, "trust_boundary_crossed": tb,
               "evidence": "; ".join(sorted(set(evidence))), "scenarios": ",".join(sorted(sids)),
               "_host": host_for_sev, "_priv": priv_needed}
        feas.append(rec)

    def reject(elem, etype, cat, reason):
        excl.append({"element": elem, "element_type": etype, "stride": cat, "stride_name": NAME[cat],
                     "reason_not_feasible": reason})

    vulns = {h["id"]: h["vulnerabilities"] for h in n["hosts"]}
    # ------------------------------------------------------------ processes
    for h in n["hosts"]:
        hid = h["id"]
        el = f"{hid} {h['name']}"
        exp = {sid: c.exposure(hid) for sid, c in ctxs.items()}
        reach_any = {sid for sid in ctxs if exp[sid] or ctxs[sid].priv.get(hid, -1) >= PRIV["read"]}
        srcs = set().union(*[set().union(*e.values()) if e else set() for e in exp.values()])
        tb = boundaries(model, srcs, hid)
        held = {sid: c.priv.get(hid, -1) for sid, c in ctxs.items()}
        if not reach_any:
            for cat in "STRIDE":
                reject(el, "process", cat, "no attacker position can reach any service of the host and no trust "
                                           "relation/credential leads to it in any scenario")
            continue
        # S
        ev, sids = [], set()
        for mc in h.get("misconfigurations", []):
            port = model.service_port(hid, mc["service"])
            for sid in ctxs:
                if port in exp[sid] and mc["id"] not in model.mit.fixed_misconfigs:
                    ev.append(f"{mc['id']}: {mc['description']}"); sids.add(sid)
        for t in model.trusts.values():
            if t["to_host"] == hid and t["id"] not in model.mit.removed_trusts:
                req = PRIV[t.get("requires", "user on source").split()[0]]
                for sid, c in ctxs.items():
                    if c.priv.get(t["from_host"], -1) >= req:
                        ev.append(f"{t['id']} {t['type']} from {t['from_host']}"); sids.add(sid)
        for v in vulns[hid]:
            if (hid, v["cve"]) in model.mit.patched:
                continue
            info = model.cve[v["cve"]]
            cw = set(info.cwes_nvd + info.cwes_other + info.kev_cwes)
            port = model.service_port(hid, v["service"])
            if cw & AUTH_BYPASS_CWES or v["cve"] == "CVE-2020-1472":
                for sid in ctxs:
                    if port in exp[sid]:
                        ev.append(f"{v['cve']} authentication bypass"); sids.add(sid)
            if info.metrics["PR"] == "L" and info.metrics["AV"] == "N" and model.domain_joined(hid):
                for sid, c in ctxs.items():
                    if "domain_user" in c.creds and port in exp[sid]:
                        ev.append(f"stolen domain credentials + {v['cve']} (PR:L)"); sids.add(sid)
        if ev:
            add(el, "process", "S", f"Attacker authenticates to {h['name']} as a legitimate principal "
                f"(weak/stolen/bypassed authentication)", tb, ev, sids, hid, PRIV["user"])
        else:
            reject(el, "process", "S", "no authentication weakness, credential or trust relation usable against it")
        # T and E (code execution / privilege)
        sids_t = {sid for sid in ctxs if held[sid] >= PRIV["user"]}
        ev_t = [f"{v['cve']}" for v in vulns[hid] if (hid, v["cve"]) not in model.mit.patched]
        if sids_t:
            add(el, "process", "T", f"Attacker executes code on {h['name']} and modifies its code, configuration "
                f"or the data it processes", tb, ev_t or ["reached through credentials/trust"], sids_t, hid, PRIV["user"])
        else:
            reject(el, "process", "T", "attacker cannot obtain code execution on the host")
        gain = {sid for sid in ctxs if held[sid] > (ctxs[sid].start[1] if ctxs[sid].start[0] == hid else -1)
                and held[sid] >= PRIV["user"]}
        if gain:
            top = max(held[s] for s in gain)
            add(el, "process", "E", f"Attacker gains '{['none','read','user','root'][top]}' privilege on "
                f"{h['name']} without authorisation", tb, ev_t or ["trust relation"], gain, hid, top)
        else:
            reject(el, "process", "E", "no exploitable vulnerability/trust gives privilege on the host")
        # R
        sids_r = {sid for sid in ctxs if held[sid] >= PRIV["root"]}
        ev_r = ["root on host: local logs can be wiped"] if sids_r else []
        for sid, c in ctxs.items():
            if c.priv.get("H19", -1) >= PRIV["user"] and held[sid] >= PRIV["user"] and \
                    model.zone_of[hid] == "server-lan":
                sids_r.add(sid); ev_r.append("central log server H19 compromisable (CVE-2021-44228)")
        if sids_r:
            add(el, "process", "R", f"Actions performed on {h['name']} cannot be attributed: the attacker can "
                f"alter or delete the audit trail", tb, ev_r, sids_r, hid, PRIV["user"])
        else:
            reject(el, "process", "R", "attacker cannot obtain root on the host nor tamper with the central logs")
        # I
        sids_i = {sid for sid in ctxs if held[sid] >= PRIV["read"]}
        if sids_i:
            add(el, "process", "I", f"Attacker reads memory/files of {h['name']} (credentials, keys, cached data)",
                tb, ev_t or ["trust relation"], sids_i, hid, PRIV["read"])
        else:
            reject(el, "process", "I", "attacker obtains no read access on the host")
        # D
        ev_d, sids_d = [], set()
        for v in vulns[hid]:
            if (hid, v["cve"]) in model.mit.patched:
                continue
            if model.cve[v["cve"]].metrics["A"] == "H":
                port = model.service_port(hid, v["service"])
                for sid in ctxs:
                    if port in exp[sid] or (port == 0 and held[sid] >= PRIV["user"]):
                        ev_d.append(f"{v['cve']} (A:H)"); sids_d.add(sid)
        for sid in ctxs:
            if held[sid] >= PRIV["user"]:
                ev_d.append("service can be stopped after compromise"); sids_d.add(sid)
            if any(INTERNET in s for s in exp[sid].values()):
                ev_d.append("internet-exposed service: volumetric flooding"); sids_d.add(sid)
        if sids_d:
            add(el, "process", "D", f"Attacker makes {h['name']} unavailable", tb, ev_d, sids_d, hid,
                PRIV["none"])
        else:
            reject(el, "process", "D", "service not reachable by the attacker and not compromisable")

    # ------------------------------------------------------------ data stores
    for h in n["hosts"]:
        hid = h["id"]
        held = {sid: c.priv.get(hid, -1) for sid, c in ctxs.items()}
        tb = f"{model.zone_of[hid]} (store on {hid})"
        for a in h["data_assets"]:
            el = f"{hid}:{a}"
            cats = "TIDR" if a == "audit-logs" else "TID"
            for cat in cats:
                need = PRIV["read"] if cat == "I" else PRIV["user"]
                sids = {sid for sid in ctxs if held[sid] >= need}
                if sids:
                    desc = {"T": f"Attacker modifies or plants records in '{a}'",
                            "I": f"Attacker reads/exfiltrates '{a}'",
                            "D": f"Attacker deletes or encrypts '{a}'",
                            "R": f"Attacker erases traces in '{a}', defeating accountability"}[cat]
                    add(el, "data_store", cat, desc, tb, [f"{['none','read','user','root'][max(held[s] for s in sids)]}"
                                                          f" access on {hid}"], sids, hid, need)
                else:
                    reject(el, "data_store", cat, f"attacker cannot obtain {'read' if need == 1 else 'user'} "
                                                  f"access on {hid}")

    # ------------------------------------------------------------ data flows
    for f in n["data_flows"]:
        el = f"{f['id']} {f['src']}->{f['dst']} ({f['data']}, {f['protocol']})"
        ends = [e for e in (f["src"], f["dst"]) if not e.startswith("ext-")]
        zs = model.zone_of.get(f["src"], INTERNET) if not f["src"].startswith("ext-") else INTERNET
        zd = model.zone_of.get(f["dst"], INTERNET) if not f["dst"].startswith("ext-") else INTERNET
        tb = f"{zs}->{zd}" if zs != zd else "none (same zone)"
        clear = f["protocol"].upper() in {"HTTP", "FTP", "MYSQL", "POSTGRESQL"}
        for cat in "TID":
            sids, ev = set(), []
            for sid, c in ctxs.items():
                for e in ends:
                    if c.priv.get(e, -1) >= (PRIV["read"] if cat == "I" else PRIV["user"]):
                        sids.add(sid); ev.append(f"endpoint {e} compromisable")
                if cat == "D" and f["dst"] in ends and c.exposure(f["dst"]):
                    sids.add(sid); ev.append(f"receiver {f['dst']} reachable by attacker")
            if clear and cat in "TI" and sids:
                ev.append(f"{f['protocol']} is cleartext")
            if sids:
                desc = {"T": f"Attacker alters '{f['data']}' in transit or at an endpoint",
                        "I": f"Attacker captures '{f['data']}' (incl. credentials carried by the flow)",
                        "D": f"Attacker interrupts the '{f['data']}' flow"}[cat]
                add(el, "data_flow", cat, desc, tb, ev, sids, max(ends, key=lambda e: model.hosts[e]["criticality"]),
                    PRIV["none"] if cat == "D" else PRIV["read"])
            else:
                reject(el, "data_flow", cat, "no endpoint compromisable and no on-path position for the attacker")
    for t in model.trusts.values():
        el = f"{t['id']} {t['from_host']}->{t['to_host']} ({t['type']})"
        req = PRIV[t.get("requires", "user on source").split()[0]]
        sids = {sid for sid, c in ctxs.items() if c.priv.get(t["from_host"], -1) >= req}
        if sids and t["id"] not in model.mit.removed_trusts:
            add(el, "credential_flow", "I", f"Attacker on {t['from_host']} steals the {t['type']} and reuses it "
                f"against {t['to_host']}", f"{model.zone_of[t['from_host']]}->{model.zone_of[t['to_host']]}",
                [f"{['none','read','user','root'][req]} on {t['from_host']} reachable"], sids, t["to_host"], req)
        else:
            reject(el, "credential_flow", "I", f"attacker cannot obtain the required privilege on {t['from_host']}")

    # ------------------------------------------------------------ external entities
    ee_rules = {
        "ext-employee": ("H04", PRIV["read"], "S", "Attacker impersonates a remote employee with VPN credentials "
                         "stolen from the VPN gateway"),
        "ext-customer": ("H01", PRIV["user"], "R", "Customers can deny orders (or attacker-placed orders cannot be "
                         "told apart) because the order cache on the web shop can be rewritten"),
        "ext-partner": ("H05", PRIV["user"], "S", "Attacker controlling the FTP server plants files that appear to "
                        "come from a partner"),
    }
    for ee in sorted({e for f in n["data_flows"] for e in (f["src"], f["dst"]) if e.startswith("ext-")}):
        host, need, cat, desc = ee_rules.get(ee, (None, None, None, None))
        for c2 in "SR":
            if c2 == cat:
                sids = {sid for sid, c in ctxs.items() if c.priv.get(host, -1) >= need}
                if sids:
                    add(ee, "external_entity", c2, desc, f"internet->{model.zone_of[host]}",
                        [f"{host} compromisable"], sids, host, need)
                    continue
            reject(ee, "external_entity", c2, "no evidence in the model (entity authenticates through a service "
                                             "the attacker cannot subvert)")
    return feas, excl


def severity(model, ctxs, rec):
    h, need = rec["_host"], rec["_priv"]
    if need > PRIV["none"]:
        ts = [c.t_state(h, need) for c in ctxs.values()]
    else:
        # availability attack without compromise: earliest time at which the attacker holds a
        # position that reaches a service of h (0 for the internet), plus one step of t0
        ts = []
        for c in ctxs.values():
            for s in model.hosts[h]["services"]:
                for pos in c.positions:
                    if s["port"] and pos != h and model.reach(pos, h, s["port"]):
                        tp = 0.0 if pos == INTERNET else c.t_state(pos, PRIV["user"])
                        if tp is not None:
                            ts.append(tp + 1.0 / EASIEST_LAMBDA)
            own = c.t_state(h, PRIV["user"])
            if own is not None:
                ts.append(own)
    ts = [t for t in ts if t is not None]
    t = min(ts) if ts else None
    if t is not None:
        # a state held from the start (S2 entry host, MTAO 0) is floored at one easiest step,
        # otherwise the handout likelihood diverges (log of 0)
        t = max(t, 1.0 / EASIEST_LAMBDA)
    L = model.likelihood(t) if t is not None else 0.0
    return round(L * model.hosts[h]["criticality"], 3), (round(t, 2) if t is not None else None)


def build(net, mit_ids=()):
    model = Network(net, MitigationState.from_ids(net, mit_ids))
    ctxs = {s["id"]: Ctx(net, model, s["id"]) for s in net["attacker_scenarios"]}
    feas, excl = elicit(net, model, ctxs)
    for r in feas:
        r["severity"], r["min_mtao"] = severity(model, ctxs, r)
    return model, feas, excl


def key(r):
    return (r["element"], r["stride"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", nargs="?", default=os.path.join(ROOT, "data", "network_v1.1.json"))
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    from loader import load
    net, _ = load(a.network)
    model, feas, excl = build(net)
    plans = {}
    rep = os.path.join(a.out, "mitigation_report.json")
    if os.path.exists(rep):
        with open(rep) as f:
            mr = json.load(f)
        for b, d in mr["budgets"].items():
            plans[b] = d["exact"]["selection"]
    for b, ids in plans.items():
        _, f2, _ = build(net, ids)
        alive = {key(r): r for r in f2}
        for r in feas:
            k = key(r)
            r[f"residual_after_{b.rstrip('%')}pct_plan"] = (f"yes (sev {alive[k]['severity']})" if k in alive
                                                            else "no")
    feas.sort(key=lambda r: (-r["severity"], r["element"], "STRIDE".index(r["stride"])))
    for i, r in enumerate(feas, 1):
        r["id"] = f"TH{i:03d}"
    cols = ["id", "element", "element_type", "stride", "stride_name", "violated_property", "description",
            "trust_boundary_crossed", "evidence", "scenarios", "min_mtao", "severity"] + \
           [c for c in feas[0] if c.startswith("residual")]
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "threat_table.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader(); w.writerows(feas)
    with open(os.path.join(a.out, "threats_excluded.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(excl[0].keys()))
        w.writeheader(); w.writerows(excl)
    from collections import Counter
    print(f"{len(feas)} feasible threats, {len(excl)} candidates excluded as infeasible")
    print("by STRIDE:", dict(Counter(r["stride"] for r in feas)))
    print("by element type:", dict(Counter(r["element_type"] for r in feas)))
    for r in feas[:8]:
        print(f"  {r['id']} {r['severity']:.2f} {r['stride']} {r['element']}: {r['description'][:70]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
