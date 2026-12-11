#!/usr/bin/env python3
"""LOADER - Task 1.

* parses and validates network.json (structural JSON-schema + semantic checks),
  rejecting malformed input with explicit error messages;
* builds the graph model (zones, hosts, services, data stores, flows, trust
  relations) as a networkx MultiDiGraph and exports it (GraphML);
* computes the host-level and zone-level reachability matrices from the
  firewall rules (default deny, assumption A1) and proxy routes (A2);
* generates the Level-1 DFD automatically (Graphviz) and renders the
  hand-written Level-0 DFD.

Usage: python script/loader.py [network.json] [--out output/]
Exit code 1 if the input is rejected.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model import OUT, ROOT, INTERNET, Network, load_params  # noqa: E402

PRIVS = ["none", "guest", "user", "root"]

SCHEMA = {
    "type": "object",
    "required": ["metadata", "network", "attacker_scenarios", "goals", "mitigations"],
    "properties": {
        "metadata": {"type": "object", "required": ["name", "version", "hosts"]},
        "network": {
            "type": "object",
            "required": ["zones", "hosts", "firewall_rules"],
            "properties": {
                "zones": {"type": "array", "minItems": 1, "items": {
                    "type": "object", "required": ["id", "trusted"],
                    "properties": {"id": {"type": "string"}, "trusted": {"type": "boolean"}}}},
                "hosts": {"type": "array", "minItems": 1, "items": {
                    "type": "object",
                    "required": ["id", "name", "zone", "os", "role", "criticality", "services",
                                 "vulnerabilities", "accounts", "data_assets"],
                    "properties": {
                        "id": {"type": "string", "pattern": "^H[0-9]{2}$"},
                        "criticality": {"type": "integer", "minimum": 1, "maximum": 5},
                        "services": {"type": "array", "items": {
                            "type": "object", "required": ["name", "product", "version", "port"],
                            "properties": {"port": {"type": "integer", "minimum": 0, "maximum": 65535}}}},
                        "vulnerabilities": {"type": "array", "items": {
                            "type": "object", "required": ["cve", "service"],
                            "properties": {"cve": {"type": "string", "pattern": r"^CVE-\d{4}-\d{4,}$"}}}},
                        "accounts": {"type": "array", "items": {
                            "type": "object", "required": ["user", "privilege"],
                            "properties": {"privilege": {"enum": ["user", "root"]}}}},
                        "data_assets": {"type": "array", "items": {"type": "string"}},
                        "misconfigurations": {"type": "array", "items": {
                            "type": "object", "required": ["id", "description", "service", "grants"],
                            "properties": {"grants": {"enum": ["guest", "user", "root"]}}}},
                        "proxy_routes": {"type": "array", "items": {
                            "type": "object", "required": ["dst_host", "port", "listen_port"]}},
                    }}},
                "firewall_rules": {"type": "array", "items": {
                    "type": "object",
                    "required": ["src_zone", "src_host", "dst_zone", "dst_host", "ports", "action"],
                    "properties": {
                        "ports": {"type": "array", "minItems": 1,
                                  "items": {"type": "integer", "minimum": 1, "maximum": 65535}},
                        "action": {"enum": ["allow", "deny"]}}}},
                "trust_relations": {"type": "array", "items": {
                    "type": "object", "required": ["id", "from_host", "to_host", "type", "grants"],
                    "properties": {"grants": {"enum": ["user", "root"]},
                                   "requires": {"enum": ["user on source", "root on source"]}}}},
                "data_flows": {"type": "array", "items": {
                    "type": "object", "required": ["id", "src", "dst", "protocol", "data"]}},
            }},
        "attacker_scenarios": {"type": "array", "items": {
            "type": "object", "required": ["id", "name", "initial_privilege"]}},
        "goals": {"type": "array", "items": {
            "type": "object", "required": ["id", "host", "privilege", "property"],
            "properties": {"privilege": {"enum": ["guest", "user", "root"]},
                           "property": {"enum": ["confidentiality", "integrity", "availability"]}}}},
        "mitigations": {"type": "array", "items": {
            "type": "object", "required": ["id", "name", "cost", "type"],
            "properties": {"cost": {"type": "number", "minimum": 0},
                           "type": {"enum": ["patch", "block_flow", "remove_trust", "fix_misconfig",
                                             "scale_time", "detect_only"]}}}},
    },
}


class ValidationError(Exception):
    def __init__(self, errors):
        super().__init__("\n".join(errors))
        self.errors = errors


def _dupes(items):
    seen, d = set(), set()
    for i in items:
        (d if i in seen else seen).add(i)
    return sorted(d)


def validate(net) -> list:
    """Raise ValidationError (all errors at once); return list of warnings."""
    errors, warnings = [], []
    if not isinstance(net, dict):
        raise ValidationError(["top level: expected a JSON object"])
    v = jsonschema.Draft7Validator(SCHEMA)
    for e in sorted(v.iter_errors(net), key=lambda e: list(e.absolute_path)):
        loc = "/".join(str(p) for p in e.absolute_path) or "(root)"
        errors.append(f"schema: {loc}: {e.message}")
    if errors:
        raise ValidationError(errors)  # semantic checks need a well-formed document

    n = net["network"]
    zones = [z["id"] for z in n["zones"]]
    hosts = {h["id"]: h for h in n["hosts"]}
    for d in _dupes(zones):
        errors.append(f"zones: duplicate zone id '{d}'")
    for d in _dupes([h["id"] for h in n["hosts"]]):
        errors.append(f"hosts: duplicate host id '{d}'")
    if net["metadata"]["hosts"] != len(n["hosts"]):
        errors.append(f"metadata.hosts={net['metadata']['hosts']} but {len(n['hosts'])} hosts are defined")
    misconf_ids = []
    for h in n["hosts"]:
        hid = h["id"]
        if h["zone"] not in zones:
            errors.append(f"host {hid}: unknown zone '{h['zone']}'")
        if h["zone"] == INTERNET:
            errors.append(f"host {hid}: internal hosts cannot be in zone 'internet'")
        svc = [s["name"] for s in h["services"]]
        for d in _dupes(svc):
            errors.append(f"host {hid}: duplicate service name '{d}'")
        for vuln in h["vulnerabilities"]:
            if vuln["service"] not in svc:
                errors.append(f"host {hid}: {vuln['cve']} refers to unknown service '{vuln['service']}'")
        for d in _dupes([x["cve"] for x in h["vulnerabilities"]]):
            errors.append(f"host {hid}: CVE {d} listed twice")
        for mc in h.get("misconfigurations", []):
            misconf_ids.append(mc["id"])
            if mc["service"] not in svc:
                errors.append(f"host {hid}: misconfiguration {mc['id']} refers to unknown service '{mc['service']}'")
        for r in h.get("proxy_routes", []):
            if r["dst_host"] not in hosts:
                errors.append(f"host {hid}: proxy route to unknown host {r['dst_host']}")
        if not h["accounts"]:
            warnings.append(f"host {hid}: no account defined, exploit post-condition defaults to 'user'")
    for d in _dupes(misconf_ids):
        errors.append(f"misconfigurations: duplicate id '{d}'")

    for i, r in enumerate(n["firewall_rules"]):
        tag = f"firewall_rules[{i}] ({r['src_zone']}:{r['src_host']} -> {r['dst_zone']}:{r['dst_host']})"
        for side in ("src", "dst"):
            z, h = r[f"{side}_zone"], r[f"{side}_host"]
            if z not in zones:
                errors.append(f"{tag}: unknown {side}_zone '{z}'")
            if h != "*":
                if h not in hosts:
                    errors.append(f"{tag}: unknown {side}_host '{h}'")
                elif hosts[h]["zone"] != z:
                    errors.append(f"{tag}: {side}_host {h} is in zone '{hosts[h]['zone']}', not '{z}'")
        if r["dst_host"] != "*" and r["dst_host"] in hosts:
            ports = {s["port"] for s in hosts[r["dst_host"]]["services"]}
            for p in r["ports"]:
                if p not in ports:
                    warnings.append(f"{tag}: port {p} is open on the firewall but no service listens on it")
        if r["action"] == "allow" and r["src_zone"] == r["dst_zone"] == INTERNET:
            warnings.append(f"{tag}: internet->internet rule is meaningless")

    trust_ids = [t["id"] for t in n.get("trust_relations", [])]
    for d in _dupes(trust_ids):
        errors.append(f"trust_relations: duplicate id '{d}'")
    for t in n.get("trust_relations", []):
        for k in ("from_host", "to_host"):
            if t[k] not in hosts:
                errors.append(f"trust {t['id']}: unknown {k} '{t[k]}'")
    params = load_params()
    for t in n.get("trust_relations", []):
        if t["type"] not in params["non_cve_steps"]:
            errors.append(f"trust {t['id']}: type '{t['type']}' has no CAPEC/vector entry in config/model_params.json")
    for mc in misconf_ids:
        if mc not in params["non_cve_steps"]:
            errors.append(f"misconfiguration {mc}: no CAPEC/vector entry in config/model_params.json")

    for f in n.get("data_flows", []):
        for k in ("src", "dst"):
            if f[k] not in hosts and not f[k].startswith("ext-"):
                errors.append(f"data flow {f['id']}: {k} '{f[k]}' is neither a host nor an external entity (ext-*)")

    for s in net["attacker_scenarios"]:
        if "entry_zone" in s and s["entry_zone"] not in zones:
            errors.append(f"scenario {s['id']}: unknown entry_zone '{s['entry_zone']}'")
        if "entry_host" in s and s["entry_host"] not in hosts:
            errors.append(f"scenario {s['id']}: unknown entry_host '{s['entry_host']}'")
        if "entry_zone" not in s and "entry_host" not in s:
            errors.append(f"scenario {s['id']}: needs entry_zone or entry_host")
    for g in net["goals"]:
        if g["host"] not in hosts:
            errors.append(f"goal {g['id']}: unknown host '{g['host']}'")
    for d in _dupes([g["id"] for g in net["goals"]]):
        errors.append(f"goals: duplicate id '{d}'")

    vulns = {(h["id"], x["cve"]) for h in n["hosts"] for x in h["vulnerabilities"]}
    mit_ids = [m["id"] for m in net["mitigations"]]
    for d in _dupes(mit_ids):
        errors.append(f"mitigations: duplicate id '{d}'")
    for m in net["mitigations"]:
        t, mid = m["type"], m["id"]
        if t == "patch":
            for pair in m.get("targets", []):
                if tuple(pair) not in vulns:
                    errors.append(f"mitigation {mid}: target {pair} is not a vulnerability of that host")
        elif t == "block_flow":
            for fl in m.get("flows", []):
                if len(fl) != 3 or not isinstance(fl[2], int):
                    errors.append(f"mitigation {mid}: flow {fl} must be [src, dst, port]")
                    continue
                for ep in fl[:2]:
                    if ep not in hosts and ep not in zones:
                        errors.append(f"mitigation {mid}: flow endpoint '{ep}' is neither a host nor a zone")
        elif t == "remove_trust":
            for tid in m.get("trusts", []):
                if tid not in trust_ids:
                    errors.append(f"mitigation {mid}: unknown trust relation '{tid}'")
        elif t == "fix_misconfig":
            for mc in m.get("targets", []):
                if mc not in misconf_ids:
                    errors.append(f"mitigation {mid}: unknown misconfiguration '{mc}'")
        elif t == "scale_time":
            if not isinstance(m.get("factor"), (int, float)) or m["factor"] <= 0:
                errors.append(f"mitigation {mid}: scale_time needs a positive 'factor'")
    total = sum(m["cost"] for m in net["mitigations"])
    if "total_mitigation_cost" in net and abs(total - net["total_mitigation_cost"]) > 1e-6:
        errors.append(f"total_mitigation_cost={net['total_mitigation_cost']} but the costs sum to {total}")

    # consistency warnings (data quality, not fatal)
    for m in net["mitigations"]:
        if m["id"] == "M12" and set(m.get("trusts", [])) != {"T6"}:
            warnings.append("M12: name only mentions cached domain-admin credentials on H11 (T6) but it also "
                            f"removes {sorted(set(m['trusts']) - {'T6'})}; kept as given (machine-readable field wins)")
        if m["type"] == "scale_time" and "servers" in m["name"] and m.get("scope") == "all-hosts":
            warnings.append(f"{m['id']}: name says 'all servers' but scope is 'all-hosts'; scope applied")
    nvd_dir = os.path.join(ROOT, "data", "raw", "nvd")
    for (_, c) in sorted(vulns):
        if not os.path.exists(os.path.join(nvd_dir, f"{c}.json")):
            errors.append(f"{c}: NVD record missing in data/raw/nvd (run script/fetch_data.py)")
    if errors:
        raise ValidationError(errors)
    return warnings


def load(path: str):
    try:
        with open(path) as f:
            net = json.load(f)
    except json.JSONDecodeError as e:
        raise ValidationError([f"{path}: not valid JSON ({e.msg} at line {e.lineno}, column {e.colno})"])
    except FileNotFoundError:
        raise ValidationError([f"{path}: file not found"])
    warnings = validate(net)
    return net, warnings


# --------------------------------------------------------------------------
# Graph model
# --------------------------------------------------------------------------
def build_graph(net, model: Network):
    import networkx as nx
    G = nx.MultiDiGraph(name=net["metadata"]["name"])
    for z in net["network"]["zones"]:
        G.add_node(f"zone:{z['id']}", kind="zone", trusted=z["trusted"])
    for h in net["network"]["hosts"]:
        G.add_node(h["id"], kind="host", name=h["name"], zone=h["zone"], os=h["os"],
                   role=h["role"], criticality=h["criticality"])
        G.add_edge(f"zone:{h['zone']}", h["id"], kind="contains")
        for s in h["services"]:
            sid = f"{h['id']}:{s['name']}"
            G.add_node(sid, kind="service", product=s["product"], version=s["version"], port=s["port"])
            G.add_edge(h["id"], sid, kind="runs")
        for a in h["data_assets"]:
            did = f"{h['id']}:{a}"
            G.add_node(did, kind="data_store", asset=a)
            G.add_edge(h["id"], did, kind="stores")
    for f in net["network"]["data_flows"]:
        for e in (f["src"], f["dst"]):
            if e.startswith("ext-"):
                G.add_node(e, kind="external_entity")
        G.add_edge(f["src"], f["dst"], kind="data_flow", id=f["id"], protocol=f["protocol"], data=f["data"])
    for t in net["network"].get("trust_relations", []):
        G.add_edge(t["from_host"], t["to_host"], kind="trust", id=t["id"], type=t["type"], grants=t["grants"])
    srcs = [INTERNET] + list(model.hosts)
    for s in srcs:
        for d in model.hosts:
            if s == d:
                continue
            for p in sorted({x["port"] for x in model.hosts[d]["services"] if x["port"] > 0}):
                how = model.reach(s, d, p)
                if how:
                    G.add_edge(s, d, kind="reach", port=p, via=how)
    return G


def reachability(model: Network):
    srcs = [INTERNET] + sorted(model.hosts)
    dsts = sorted(model.hosts)
    M = {}
    for s in srcs:
        for d in dsts:
            if s == d:
                continue
            ports = []
            for p in sorted({x["port"] for x in model.hosts[d]["services"] if x["port"] > 0}):
                how = model.reach(s, d, p)
                if how:
                    ports.append(f"{p}*" if how.startswith("proxy") else str(p))
            if ports:
                M[(s, d)] = ports
    return srcs, dsts, M


def write_reachability(model: Network, out: str):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    srcs, dsts, M = reachability(model)
    with open(os.path.join(out, "reachability_matrix.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src\\dst"] + dsts)
        for s in srcs:
            w.writerow([s] + [" ".join(M.get((s, d), [])) for d in dsts])
    # zone-level
    zones = [z for z in model.zones]
    Z = {}
    for (s, d), ports in M.items():
        key = (model.zone_of[s], model.zone_of[d])
        Z.setdefault(key, set()).update(ports)
    with open(os.path.join(out, "reachability_zones.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["src\\dst"] + zones)
        for zs in zones:
            w.writerow([zs] + [" ".join(sorted(Z.get((zs, zd), []), key=lambda x: int(x.rstrip('*'))))
                               for zd in zones])
    # heatmap (number of reachable ports) with port labels
    A = np.zeros((len(srcs), len(dsts)))
    for i, s in enumerate(srcs):
        for j, d in enumerate(dsts):
            A[i, j] = len(M.get((s, d), []))
    fig, ax = plt.subplots(figsize=(17, 14))
    ax.imshow(A, cmap="Blues", vmin=0, vmax=max(3, A.max()))
    lab = lambda h: h if h == INTERNET else f"{h} {model.hosts[h]['name']}"
    ax.set_xticks(range(len(dsts)), [lab(d) for d in dsts], rotation=90, fontsize=8)
    ax.set_yticks(range(len(srcs)), [lab(s) for s in srcs], fontsize=8)
    for i, s in enumerate(srcs):
        for j, d in enumerate(dsts):
            if (s, d) in M:
                ax.text(j, i, "\n".join(M[(s, d)]), ha="center", va="center", fontsize=5.5,
                        color="white" if A[i, j] >= 2 else "black")
    # zone separators
    def bounds(seq):
        b, prev = [], None
        for k, h in enumerate(seq):
            z = model.zone_of[h]
            if prev is not None and z != prev:
                b.append(k - 0.5)
            prev = z
        return b
    for x in bounds(dsts):
        ax.axvline(x, color="#c0392b", lw=1)
    for y in bounds(srcs):
        ax.axhline(y, color="#c0392b", lw=1)
    ax.set_xlabel("destination host")
    ax.set_ylabel("source")
    ax.set_title("Host reachability matrix (open destination ports; * = via reverse-proxy route A2)\n"
                 "default-deny incl. intra-zone (A1); red lines = trust-zone boundaries")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "reachability_matrix.png"), dpi=160)
    plt.close(fig)
    return M


# --------------------------------------------------------------------------
# DFD
# --------------------------------------------------------------------------
ZONE_COLOR = {"internet": "#fdecea", "dmz": "#fff4e0", "corp-lan": "#eaf3fb", "server-lan": "#e8f6ef",
              "dev-lan": "#f3ecfa", "db-zone": "#fbeef3", "mgmt": "#eef0f2"}


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# Level-1 numbering and process names (verb + object), decomposing the Level-0 processes
L1_PROCESS = {
    "H01": ("1.1", "Serve web shop"), "H02": ("2.1", "Resolve domain names"), "H03": ("2.2", "Relay e-mail"),
    "H05": ("2.3", "Exchange partner files"), "H06": ("2.4", "Proxy intranet requests"),
    "H04": ("3.1", "Authenticate VPN users"), "H17": ("4.1", "Process orders"),
    "H07": ("5.1", "Support reception work"), "H08": ("5.2", "Support finance work"),
    "H09": ("5.3", "Support engineering work"), "H10": ("5.4", "Support HR work"),
    "H11": ("5.5", "Administer systems"), "H12": ("5.6", "Print documents"),
    "H13": ("5.7", "Authenticate domain users"), "H14": ("5.8", "Share documents"),
    "H15": ("5.9", "Publish internal docs"), "H16": ("6.1", "Version and build code"),
    "H23": ("6.2", "Develop software"), "H24": ("6.3", "Test CMS content"), "H25": ("6.4", "Run CI jobs"),
    "H18": ("7.1", "Back up databases"), "H19": ("7.2", "Collect audit logs"),
    "H26": ("7.3", "Broker admin access"), "H27": ("7.4", "Monitor services"),
    "H20": ("8.1", "Serve customer data"), "H21": ("8.2", "Serve finance data"), "H22": ("8.3", "Serve HR data"),
}


def check_dfd(nodes: dict, flows: list) -> list:
    """Diagramming rules of the handout (A7.4): returns a list of violations.
    nodes: id -> 'process' | 'store' | 'external'; flows: (src, dst, label, bidirectional)."""
    v = []
    for (a, b, lab, both) in flows:
        ta, tb = nodes.get(a), nodes.get(b)
        if both:
            v.append(f"flow {a}->{b} '{lab}' is bidirectional (flows must be directed)")
        if not lab.strip():
            v.append(f"flow {a}->{b} has no name (Rule 2)")
        if ("," in lab or " / " in lab or " and " in lab) and not lab.startswith("T"):
            v.append(f"flow {a}->{b} '{lab}' carries more than one type of data (Rule 3)")
        if ta == tb == "external":
            v.append(f"flow {a}->{b}: external entity to external entity (Rule 1)")
        if ta == tb == "store":
            v.append(f"flow {a}->{b}: data store to data store")
        if {ta, tb} == {"external", "store"}:
            v.append(f"flow {a}->{b}: external entity and data store without a process")
    for nid, t in nodes.items():
        if t == "process":
            ins = sum(1 for f in flows if f[1] == nid)
            outs = sum(1 for f in flows if f[0] == nid)
            if not ins or not outs:
                v.append(f"process {nid} has {ins} input and {outs} output flows (Rule 4)")
        if t == "external" and not any(nid in f[:2] for f in flows):
            v.append(f"external entity {nid} exchanges no data")
    return v


def parse_dot_dfd(path: str):
    """Minimal parser for the hand-written DFDs (node shapes and labelled edges)."""
    import re
    txt = open(path).read()
    nodes, flows = {}, []
    for m in re.finditer(r'^\s*(\w+)\s*\[shape=(\w+)', txt, re.M):
        nodes[m.group(1)] = {"circle": "process", "doublecircle": "process", "box": "external",
                             "none": "store"}.get(m.group(2), "other")
    for m in re.finditer(r'^\s*(\w+)\s*->\s*(\w+)\s*\[([^\]]*)\]', txt, re.M):
        attrs = m.group(3)
        lab = re.search(r'label="([^"]*)"', attrs)
        flows.append((m.group(1), m.group(2), lab.group(1) if lab else "", "dir=both" in attrs))
    return nodes, flows


def dfd_level1(net, out: str):
    """Generate the Level-1 DFD and check it against the handout's rules."""
    n = net["network"]
    nodes, flows = {}, []
    ext = sorted({e for f in n["data_flows"] for e in (f["src"], f["dst"]) if e.startswith("ext-")})
    for e in ext:
        nodes[e] = "external"
    for h in n["hosts"]:
        nodes[h["id"]] = "process"
        for a in h["data_assets"]:
            sid = f"{h['id']}:{a}"
            nodes[sid] = "store"
            flows.append((h["id"], sid, a, False))   # write
            flows.append((sid, h["id"], a, False))   # read
    for f in n["data_flows"]:
        flows.append((f["src"], f["dst"], f"{f['id']}: {f['data']} ({f['protocol']})", False))
    for t in n.get("trust_relations", []):
        flows.append((t["from_host"], t["to_host"], f"{t['id']}: {t['type']}", False))
    violations = check_dfd(nodes, flows)

    L = ['digraph DFD1 {', ' graph [rankdir=TB, newrank=true, splines=true, nodesep=0.25, ranksep=0.9, fontname="Helvetica", '
         'label="ACME Retail - Level-1 DFD (generated by LOADER from network.json); process x.y decomposes '
         'Level-0 process x\ncircle = process, two parallel lines = data store, rectangle = external entity, '
         'dashed red = trust boundary (zone), blue = data flow, orange dashed = credential flow (trust relation)", '
         'labelloc=t, fontsize=20];',
         ' node [fontname="Helvetica", fontsize=10]; edge [fontname="Helvetica", fontsize=9];']
    L.append(' subgraph cluster_internet { label="TRUST BOUNDARY: internet (untrusted)"; style="dashed,filled"; '
             f'color="#c0392b"; penwidth=2; fillcolor="{ZONE_COLOR["internet"]}"; fontcolor="#c0392b";')
    for e in ext:
        L.append(f'  "{e}" [shape=box, style=filled, fillcolor=white, label="{e}"];')
    L.append(' }')
    for z in n["zones"]:
        if z["id"] == INTERNET:
            continue
        hs = [h for h in n["hosts"] if h["zone"] == z["id"]]
        tr = "trusted" if z["trusted"] else "untrusted"
        L.append(f' subgraph "cluster_{z["id"]}" {{ label="TRUST BOUNDARY: {z["id"]} ({tr})"; '
                 f'style="dashed,filled"; color="#c0392b"; penwidth=2; fillcolor="{ZONE_COLOR.get(z["id"], "#fff")}"; '
                 'fontcolor="#c0392b";')
        for h in hs:
            num, name = L1_PROCESS.get(h["id"], ("?", h["role"]))
            svcs = "<BR/>".join(_esc(f"{s['product']} {s['version']}" + (f" :{s['port']}" if s['port'] else " (local)"))
                                for s in h["services"])
            L.append(f'  "{h["id"]}" [shape=circle, style=filled, fillcolor=white, fixedsize=false, '
                     f'label=<<B>{num} {_esc(name)}</B><BR/>{h["id"]} {_esc(h["name"])}<BR/>'
                     f'<FONT POINT-SIZE="8">{svcs}</FONT>>];')
            for a in h["data_assets"]:
                L.append(f'  "{h["id"]}:{a}" [shape=none, label=<<TABLE BORDER="0" CELLBORDER="2" CELLPADDING="4" '
                         f'CELLSPACING="0" BGCOLOR="white"><TR><TD SIDES="TB">D {_esc(a)}</TD></TR></TABLE>>];')
        L.append(' }')
    for (a, b, lab, _) in flows:
        if nodes.get(a) == "store" or nodes.get(b) == "store":
            back = ', constraint=false' if nodes.get(a) == "store" else ''
            L.append(f' "{a}" -> "{b}" [color="#7f8c8d", arrowsize=0.6, label="{_esc(lab)}", fontsize=7, '
                     f'fontcolor="#7f8c8d"{back}];')
        elif lab.startswith("T"):
            L.append(f' "{a}" -> "{b}" [color="#e67e22", style=dashed, label="{_esc(lab)}", fontcolor="#e67e22"];')
        else:
            L.append(f' "{a}" -> "{b}" [color="#1f6fb2", penwidth=1.6, label="{_esc(lab)}", fontcolor="#1f6fb2"];')
    L.append('}')
    dot = os.path.join(out, "dfd_level1.dot")
    with open(dot, "w") as fh:
        fh.write("\n".join(L))
    subprocess.run(["dot", "-Tpng", "-Gdpi=110", dot, "-o", os.path.join(out, "dfd_level1.png")], check=True)
    return violations


def dfd_level0(out: str):
    """Render the hand-written context-level and Level-0 DFDs (docs/*.dot) and check their rules."""
    res = {}
    for name in ("dfd_context", "dfd_level0"):
        src = os.path.join(ROOT, "docs", f"{name}.dot")
        if os.path.exists(src):
            subprocess.run(["dot", "-Tpng", "-Gdpi=130", src, "-o", os.path.join(out, f"{name}.png")], check=True)
            res[name] = check_dfd(*parse_dot_dfd(src))
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", nargs="?", default=os.path.join(ROOT, "data", "network_v1.1.json"))
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--check-only", action="store_true", help="only validate the input")
    a = ap.parse_args(argv)
    try:
        net, warnings = load(a.network)
    except ValidationError as e:
        print(f"REJECTED {a.network}: {len(e.errors)} error(s)", file=sys.stderr)
        for m in e.errors:
            print(f"  ERROR {m}", file=sys.stderr)
        return 1
    print(f"OK {a.network}: {len(net['network']['hosts'])} hosts, {len(net['network']['firewall_rules'])} rules, "
          f"{sum(len(h['vulnerabilities']) for h in net['network']['hosts'])} vulnerability instances")
    for w in warnings:
        print(f"  WARNING {w}")
    if a.check_only:
        return 0
    os.makedirs(a.out, exist_ok=True)
    model = Network(net)
    import networkx as nx
    G = build_graph(net, model)
    nx.write_graphml(G, os.path.join(a.out, "system_model.graphml"))
    M = write_reachability(model, a.out)
    dfd_checks = dfd_level0(a.out)
    dfd_checks["dfd_level1"] = dfd_level1(net, a.out)
    for k, v in dfd_checks.items():
        print(f"  DFD rule check {k}: {'OK' if not v else str(len(v)) + ' violation(s)'}")
        for x in v:
            print(f"    - {x}")
    with open(os.path.join(a.out, "loader_report.json"), "w") as f:
        json.dump({"input": os.path.relpath(a.network, ROOT), "warnings": warnings,
                   "graph": {"nodes": G.number_of_nodes(), "edges": G.number_of_edges()},
                   "reachable_pairs": len(M),
                   "internet_exposed": sorted({f"{d}:{p}" for (s, d), ps in M.items() if s == INTERNET for p in ps}),
                   "dfd_rule_violations": dfd_checks,
                   "assumptions": net["metadata"].get("assumptions", [])}, f, indent=2)
    print(f"graph: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges; {len(M)} reachable src/dst pairs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
