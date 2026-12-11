#!/usr/bin/env python3
"""MAPPER - Task 3: CVE -> CWE -> CAPEC -> ATT&CK technique -> tactic.

Primary chain (data-driven, no manual links):
  hop 1  CVE -> CWE      NVD record (nvd@nist.gov weakness). If NVD only says
                          NVD-CWE-noinfo/Other: CNA weakness in the same NVD
                          record, then the CWE published in CISA KEV.
  hop 2  CWE -> CAPEC    CAPEC 3.9 "Related_Weaknesses" (reverse index). CWEs
                          with more than GENERIC_FANOUT related CAPECs (e.g.
                          CWE-20, CWE-200) are pillar/class-level and are not
                          used (too unspecific); deprecated CAPECs are skipped.
  hop 3  CAPEC -> ATT&CK CAPEC "Taxonomy_Mappings" to ATT&CK. Ascending to the
                          parent CAPEC (ChildOf) when a CAPEC has no mapping
                          was tested and rejected (it produces off-topic
                          techniques, e.g. path traversal -> T1027).
                          IDs are resolved in ATT&CK Enterprise 20.1 (revoked
                          techniques follow their 'revoked-by' relationship).
  hop 4  technique -> tactic   kill-chain phases in the ATT&CK bundle.
Alternative chain (only when the primary chain yields no technique): the
CTID Mappings Explorer KEV -> ATT&CK mapping (exploitation technique,
primary and secondary impact). Anything still unmapped is reported with the
hop at which the chain broke.

Non-CVE weaknesses (misconfigurations, trust relations) enter the chain at
hop 2 with an analyst-assigned CWE/CAPEC documented in config/model_params.json.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model import OUT, RAW, ROOT, load_kev, load_params, _load_cve_cached  # noqa: E402

GENERIC_FANOUT = 10
PARENT_DEPTH = 0  # ChildOf ascension disabled by default: see 'parent_ascension_experiment'

# STRIDE tagging rule: a tactic is the adversary's objective; tag it with the
# STRIDE category whose violated property is that objective.
TACTIC_STRIDE = {
    "reconnaissance": "I", "discovery": "I", "collection": "I", "exfiltration": "I",
    "credential-access": "IS",          # secrets disclosed, then used to defeat authentication
    "initial-access": "E", "execution": "E", "privilege-escalation": "E", "command-and-control": "E",
    "lateral-movement": "E",
    "persistence": "T",
    "stealth": "R",                     # hiding activity defeats accountability
    "defense-impairment": "TR",         # tampering with security controls / logs
    "impact": None,                     # from x_mitre_impact_type
    "resource-development": "",         # adversary infrastructure: no ACME property violated
}
# Analyst suggestions for CVEs the data cannot map. Reported next to the
# UNMAPPED entries for the reader; never counted as mapped nor in the heatmap.
ANALYST_SUGGESTION = {
    "CVE-2011-2523": "T1190 Exploit Public-Facing Application (vsftpd backdoor on internet-facing FTP)",
    "CVE-2016-5195": "T1068 Exploitation for Privilege Escalation (Dirty COW kernel race)",
    "CVE-2017-0144": "T1210 Exploitation of Remote Services (EternalBlue SMBv1)",
    "CVE-2018-15473": "T1087 Account Discovery / T1589.003 Gather Victim Identity Information: Employee Names",
    "CVE-2021-3156": "T1068 Exploitation for Privilege Escalation (Baron Samedit sudo heap overflow)",
    "CVE-2021-43798": "T1083 File and Directory Discovery + T1552.001 Credentials In Files (Grafana path traversal)",
    "CVE-2022-0847": "T1068 Exploitation for Privilege Escalation (Dirty Pipe kernel bug)",
}
SPOOF_TECHNIQUES = ("T1078", "T1110", "T1550", "T1556", "T1134", "T1557", "T1021", "T1133")


class Attack:
    def __init__(self, path):
        with open(path) as f:
            b = json.load(f)
        objs = b["objects"]
        self.version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), "?")
        self.by_ext, self.by_stix = {}, {}
        for o in objs:
            if o["type"] == "attack-pattern":
                ext = next((r["external_id"] for r in o.get("external_references", [])
                            if r.get("source_name") == "mitre-attack"), None)
                if ext:
                    self.by_ext.setdefault(ext, o)
                    self.by_stix[o["id"]] = o
        self.revoked_by = {r["source_ref"]: r["target_ref"] for r in objs
                           if r["type"] == "relationship" and r.get("relationship_type") == "revoked-by"}
        matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
        tac = {o["id"]: o for o in objs if o["type"] == "x-mitre-tactic"}
        self.tactics = [tac[t]["x_mitre_shortname"] for t in matrix["tactic_refs"]]

    def resolve(self, tid):
        """-> (technique_id, name, tactics, impact_type, note) or None."""
        o = self.by_ext.get(tid)
        note = ""
        if o is None and "." not in tid:
            return None
        if o is None:
            return None
        hops = 0
        while o.get("revoked") and o["id"] in self.revoked_by and hops < 5:
            new = self.by_stix.get(self.revoked_by[o["id"]])
            if new is None:
                break
            note = f"{tid} revoked -> " + next(r["external_id"] for r in new["external_references"]
                                                if r.get("source_name") == "mitre-attack")
            o, hops = new, hops + 1
        if o.get("revoked"):
            return None
        if o.get("x_mitre_deprecated"):
            note = (note + "; " if note else "") + "deprecated in ATT&CK " + self.version
        ext = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        tactics = [k["phase_name"] for k in o.get("kill_chain_phases", []) if k["kill_chain_name"] == "mitre-attack"]
        return ext, o["name"], tactics, o.get("x_mitre_impact_type", []), note


class Capec:
    def __init__(self, path):
        with open(path) as f:
            objs = json.load(f)["objects"]
        self.ap = {}
        stix2id = {}
        for o in objs:
            if o["type"] != "attack-pattern":
                continue
            cid = next(r["external_id"] for r in o["external_references"] if r["source_name"] == "capec")
            stix2id[o["id"]] = cid
            self.ap[cid] = o
        self.version = Counter(o.get("x_capec_version") for o in self.ap.values()).most_common(1)[0][0]
        self.cwe2capec = defaultdict(list)
        self.parents = {}
        for cid, o in self.ap.items():
            for r in o["external_references"]:
                if r["source_name"] == "cwe":
                    self.cwe2capec[r["external_id"]].append(cid)
            self.parents[cid] = [stix2id[p] for p in o.get("x_capec_child_of_refs", []) if p in stix2id]

    def usable(self, cid):
        o = self.ap.get(cid)
        return o is not None and not o.get("revoked") and o.get("x_capec_status") != "Deprecated"

    def attack_refs(self, cid, depth=2):
        """[(technique_id, via)] following ChildOf when the CAPEC has no mapping."""
        o = self.ap[cid]
        refs = [r["external_id"] for r in o["external_references"] if r["source_name"] == "ATTACK"]
        if refs:
            return [(t, cid) for t in refs]
        if depth == 0:
            return []
        out = []
        for p in self.parents.get(cid, []):
            out += [(t, f"{cid}<-parent {v}") for (t, v) in self.attack_refs(p, depth - 1)]
        return out


def stride_tag(tactic, impact_type, tid):
    if tactic == "impact":
        s = "".join(sorted({"D" if x == "Availability" else "T" for x in impact_type})) or "D"
    else:
        s = TACTIC_STRIDE.get(tactic, "")
    if tid.split(".")[0] in SPOOF_TECHNIQUES and "S" not in s and tactic != "resource-development":
        s = "S" + s
    return s


def load_ctid():
    with open(os.path.join(RAW, "ctid_kev_attack.json")) as f:
        d = json.load(f)
    m = defaultdict(list)
    for o in d["mapping_objects"]:
        if o.get("attack_object_id") and o.get("mapping_type") != "non_mappable":
            m[o["capability_id"]].append((o["attack_object_id"], o["mapping_type"]))
    return m, d["metadata"]


def map_cve(cve, info, capec: Capec, attack: Attack, ctid, depth=None):
    depth = PARENT_DEPTH if depth is None else depth
    res = {"cve": cve, "hop1_source": "", "cwes": [], "generic_cwes_skipped": [], "capecs": [],
           "techniques": [], "status": "", "explanation": "", "ctid_techniques": []}
    real = lambda ws: [w for w in ws if w.startswith("CWE-")]
    for src, ws in (("NVD", info.cwes_nvd), ("CNA (in NVD record)", info.cwes_other), ("CISA KEV", info.kev_cwes)):
        if real(ws):
            res["hop1_source"], res["cwes"] = src, sorted(set(real(ws)))
            break
    capecs = []
    for w in res["cwes"]:
        lst = [c for c in capec.cwe2capec.get(w, []) if capec.usable(c)]
        if len(lst) > GENERIC_FANOUT:
            res["generic_cwes_skipped"].append(f"{w}({len(lst)} CAPECs)")
            continue
        capecs += lst
    res["capecs"] = sorted(set(capecs), key=lambda c: int(c.split("-")[1]))
    techs = {}
    for c in res["capecs"]:
        for (t, via) in capec.attack_refs(c, depth):
            r = attack.resolve(t)
            if r:
                techs.setdefault(r[0], (r, via))
    ct = []
    for (t, mt) in ctid.get(cve, []):
        r = attack.resolve(t)
        if r:
            ct.append((r, f"CTID {mt}"))
    res["ctid_techniques"] = sorted({r[0] for r, _ in ct})
    if techs:
        res["status"] = "mapped (CVE>CWE>CAPEC>ATT&CK)"
        res["techniques"] = [(r, via) for (r, via) in techs.values()]
    elif ct:
        res["status"] = "mapped (alternative: CTID KEV>ATT&CK)"
        seen = {}
        for r, via in ct:
            seen.setdefault(r[0], (r, via))
        res["techniques"] = list(seen.values())
    else:
        res["status"] = "UNMAPPED"
    # explanation of where the primary chain broke
    if not res["cwes"]:
        res["explanation"] = "hop1: NVD gives no specific CWE (NVD-CWE-noinfo/Other) and no CNA/KEV CWE"
    elif not res["capecs"]:
        why = f"generic CWE skipped: {', '.join(res['generic_cwes_skipped'])}; " if res["generic_cwes_skipped"] else ""
        res["explanation"] = (f"hop2: {why}no CAPEC 3.9 attack pattern lists "
                              f"{', '.join(w for w in res['cwes'] if not any(w in g for g in res['generic_cwes_skipped']))}"
                              f" as related weakness").replace("lists  as", "lists the remaining CWEs as")
    elif not techs:
        res["explanation"] = f"hop3: {', '.join(res['capecs'])} carry no ATT&CK taxonomy mapping"
    if res["status"] == "UNMAPPED":
        res["explanation"] += "; not in the CTID KEV mapping set" + (" (CVE not in CISA KEV)" if not info.in_kev else "")
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", nargs="?", default=os.path.join(ROOT, "data", "network_v1.1.json"))
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    from loader import load
    net, _ = load(a.network)
    params = load_params()
    attack = Attack(os.path.join(RAW, "enterprise-attack-20.1.json"))
    capec = Capec(os.path.join(RAW, "stix-capec.json"))
    ctid, ctid_meta = load_ctid()
    kev = load_kev()
    hosts = net["network"]["hosts"]
    zone = {h["id"]: h["zone"] for h in hosts}

    rows, per_cve, zone_tech = [], {}, defaultdict(set)
    instances = [(h["id"], v["cve"]) for h in hosts for v in h["vulnerabilities"]]
    for (hid, cve) in instances:
        if cve not in per_cve:
            per_cve[cve] = map_cve(cve, _load_cve_cached(cve), capec, attack, ctid)
        res = per_cve[cve]
        info = _load_cve_cached(cve)
        base = {"item": cve, "host": hid, "zone": zone[hid], "item_type": "CVE", "cvss": info.base_score,
                "in_kev": info.in_kev, "hop1_source": res["hop1_source"], "cwe": " ".join(res["cwes"]),
                "capec": " ".join(res["capecs"]), "status": res["status"]}
        if not res["techniques"]:
            rows.append({**base, "technique": "", "technique_name": "", "tactic": "", "stride": "",
                         "via": "", "note": res["explanation"]})
            continue
        for (r, via) in res["techniques"]:
            tid, name, tactics, imp, note = r
            for t in tactics or [""]:
                rows.append({**base, "technique": tid, "technique_name": name, "tactic": t,
                             "stride": stride_tag(t, imp, tid), "via": via, "note": note})
                zone_tech[(zone[hid], t)].add(tid)
    # non-CVE weaknesses
    nc = params["non_cve_steps"]
    items = [(h["id"], mc["id"], mc["id"], mc["description"]) for h in hosts for mc in h.get("misconfigurations", [])]
    items += [(t["to_host"], t["id"], t["type"], t["type"]) for t in net["network"]["trust_relations"]]
    for (hid, iid, key, desc) in items:
        spec = nc[key]
        for c in spec["capec"]:
            for (t, via) in capec.attack_refs(c, PARENT_DEPTH):
                r = attack.resolve(t)
                if not r:
                    continue
                for tac in r[2]:
                    rows.append({"item": iid, "host": hid, "zone": zone[hid],
                                 "item_type": "misconfiguration" if iid.startswith("MC") else "trust relation",
                                 "cvss": "", "in_kev": "", "hop1_source": "analyst (no CVE)", "cwe": spec["cwe"],
                                 "capec": c, "status": "mapped (analyst CWE/CAPEC > ATT&CK)",
                                 "technique": r[0], "technique_name": r[1], "tactic": tac,
                                 "stride": stride_tag(tac, r[3], r[0]), "via": via, "note": r[4] or spec["why"]})
                    zone_tech[(zone[hid], tac)].add(r[0])
    os.makedirs(a.out, exist_ok=True)
    cols = ["item", "item_type", "host", "zone", "cvss", "in_kev", "hop1_source", "cwe", "capec", "status",
            "technique", "technique_name", "tactic", "stride", "via", "note"]
    with open(os.path.join(a.out, "mapping_table.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader(); w.writerows(rows)

    # per-CVE chain summary
    with open(os.path.join(a.out, "mapping_chain_per_cve.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["cve", "hosts", "hop1_source", "cwe", "generic_cwe_skipped", "capec", "status",
                    "techniques", "tactics", "ctid_techniques", "agreement_with_ctid", "explanation"])
        for cve, r in sorted(per_cve.items()):
            ts = sorted({x[0][0] for x in r["techniques"]})
            tac = sorted({t for x in r["techniques"] for t in x[0][2]})
            agree = ""
            if r["status"].startswith("mapped (CVE") and r["ctid_techniques"]:
                ov = set(ts) & set(r["ctid_techniques"]) | {t for t in ts for c in r["ctid_techniques"]
                                                             if t.split('.')[0] == c.split('.')[0]}
                agree = f"{len(ov)}/{len(ts)} techniques shared (parent level)"
            w.writerow([cve, " ".join(h for h, c in instances if c == cve), r["hop1_source"], " ".join(r["cwes"]),
                        " ".join(r["generic_cwes_skipped"]), " ".join(r["capecs"]), r["status"], " ".join(ts),
                        " ".join(tac), " ".join(r["ctid_techniques"]), agree, r["explanation"]])
    n = len(per_cve)
    prim = [c for c, r in per_cve.items() if r["status"].startswith("mapped (CVE")]
    alt = [c for c, r in per_cve.items() if r["status"].startswith("mapped (alt")]
    unm = [c for c, r in per_cve.items() if r["status"] == "UNMAPPED"]
    summary = {
        "versions": {"attack_enterprise": attack.version, "capec": capec.version,
                     "ctid_kev_mapping": f"KEV {ctid_meta['mapping_framework_version']} / ATT&CK {ctid_meta['attack_version']}",
                     "kev_catalog": json.load(open(os.path.join(RAW, 'kev.json')))["catalogVersion"]},
        "unique_cves": n, "cve_instances": len(instances),
        "mapped_primary": {"count": len(prim), "pct": round(100 * len(prim) / n, 1), "cves": sorted(prim)},
        "mapped_alternative": {"count": len(alt), "pct": round(100 * len(alt) / n, 1), "cves": sorted(alt)},
        "mapped_total": {"count": len(prim) + len(alt), "pct": round(100 * (len(prim) + len(alt)) / n, 1)},
        "unmapped": {"count": len(unm), "pct": round(100 * len(unm) / n, 1),
                     "cves": {c: per_cve[c]["explanation"] for c in sorted(unm)},
                     "analyst_suggestion_not_counted": {c: ANALYST_SUGGESTION.get(c, "") for c in sorted(unm)}},
        "hop1_sources": dict(Counter(r["hop1_source"] or "none" for r in per_cve.values())),
        "primary_chain_breaks": {c: r["explanation"] for c, r in sorted(per_cve.items()) if r["explanation"]},
        "distinct_techniques": len({r["technique"] for r in rows if r["technique"]}),
        "technique_stride": {}}
    exp = {}
    for d in (0, 2):
        m2 = {c: map_cve(c, _load_cve_cached(c), capec, attack, ctid, depth=d) for c in per_cve}
        prim2 = [c for c, r in m2.items() if r["status"].startswith("mapped (CVE")]
        both = [c for c in prim2 if m2[c]["ctid_techniques"]]
        agree = [c for c in both if {t[0][0].split('.')[0] for t in m2[c]["techniques"]} &
                 {x.split('.')[0] for x in m2[c]["ctid_techniques"]}]
        exp[f"parent_depth_{d}"] = {"primary_mapped": len(prim2), "comparable_with_ctid": len(both),
                                    "agree_with_ctid": len(agree)}
    summary["parent_ascension_experiment"] = exp
    ts = defaultdict(set)
    for r in rows:
        if r["technique"]:
            ts[(r["technique"], r["technique_name"])].update(r["stride"])
    summary["technique_stride"] = {f"{k[0]} {k[1]}": "".join(x for x in "STRIDE" if x in v) for k, v in sorted(ts.items())}
    with open(os.path.join(a.out, "mapping_summary.json"), "w") as f:
        json.dump(summary, f, indent=2)

    # heatmap: zones x tactics, distinct technique counts
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    zones = [z["id"] for z in net["network"]["zones"] if z["id"] != "internet"]
    tac = attack.tactics
    A = np.array([[len(zone_tech[(z, t)]) for t in tac] for z in zones] +
                 [[len(set().union(*[zone_tech[(z, t)] for z in zones])) for t in tac]])
    fig, ax = plt.subplots(figsize=(15, 5.2))
    ax.imshow(A, cmap="YlOrRd", aspect="auto")
    ax.set_xticks(range(len(tac)), tac, rotation=40, ha="right", fontsize=9)
    ax.set_yticks(range(len(zones) + 1), zones + ["NETWORK (distinct)"], fontsize=9)
    ax.axhline(len(zones) - 0.5, color="black", lw=1.5)
    for i in range(A.shape[0]):
        for j in range(A.shape[1]):
            ax.text(j, i, str(A[i, j]), ha="center", va="center", fontsize=9,
                    color="white" if A[i, j] > A.max() * 0.6 else "black")
    ax.set_title(f"ATT&CK Enterprise {attack.version} tactic heatmap - distinct techniques reachable through the "
                 f"network's CVEs, misconfigurations and trust relations\n(CAPEC {capec.version} chain + CTID KEV "
                 f"fallback; tactics in matrix order, reconnaissance -> impact)", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(a.out, "attack_tactic_heatmap.png"), dpi=160)
    plt.close(fig)
    print(json.dumps({k: summary[k] for k in ("versions", "parent_ascension_experiment", "mapped_primary", "mapped_alternative", "mapped_total",
                                               "unmapped", "distinct_techniques")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
