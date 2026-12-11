"""Shared system model used by LOADER, STRIDE, AG and MITIGATE.

The model is built from a *validated* network.json (see loader.py) plus the
NVD records in data/raw/nvd and the parameters in config/model_params.json.
Mitigations are applied by passing a MitigationState; nothing in the input
dictionary is mutated.

Attack-graph semantics follow the Security Governance handout (2026-27),
chapter B3: privileges guest < user < root, preCondition/postCondition
functions derived from CVSS (B3.3.3), sojourn rate lambda_k = AV*AC*PR*UI
(v3) or AV*AC*Au (v2), MTAO = sum 1/lambda_k, Likelihood =
-20*log10((MTAO - MTAOmin)/MTAO), Impact = C_n + I_n + A_n of the last step,
Risk = Likelihood * Impact (B3.6).
"""
from __future__ import annotations

import functools
import json
import math
import os
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
RAW = os.path.join(DATA, "raw")
OUT = os.path.join(ROOT, "output")
PARAMS_PATH = os.path.join(ROOT, "config", "model_params.json")

# privilege levels of the handout's MultiGraph (guest/user/root); "read" kept as alias of guest
PRIV = {"none": 0, "guest": 1, "read": 1, "user": 2, "root": 3}
PRIV_NAME = {0: "none", 1: "guest", 2: "user", 3: "root"}
INTERNET = "internet"

# CVSS v3.1 weights (FIRST CVSS v3.1 specification, section 7.4)
V3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
V3_AC = {"L": 0.77, "H": 0.44}
V3_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
V3_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
V3_UI = {"N": 0.85, "R": 0.62}
V3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
# CVSS v2 weights (FIRST CVSS v2 guide, section 3.2)
V2_AV = {"N": 1.0, "A": 0.646, "L": 0.395}
V2_AC = {"L": 0.71, "M": 0.61, "H": 0.35}
V2_AU = {"N": 0.704, "S": 0.56, "M": 0.45}
V2_CIA = {"C": 0.660, "P": 0.275, "N": 0.0}


def load_params(path: str = PARAMS_PATH) -> dict:
    with open(path) as f:
        return json.load(f)


# --------------------------------------------------------------------------
# CVSS vectors (CVE records and analyst-assigned vectors for non-CVE steps)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Vector:
    version: str      # "3" or "2"
    raw: tuple        # ((metric, value), ...) as published

    @classmethod
    def parse(cls, s: str) -> "Vector":
        if s.startswith("CVSS:3"):
            parts = tuple(tuple(p.split(":")) for p in s.split("/")[1:])
            return cls("3", parts)
        return cls("2", tuple(tuple(p.split(":")) for p in s.split("/")))

    @property
    def m(self) -> dict:
        return dict(self.raw)

    def norm(self) -> dict:
        """v3-style view (AV, PR, S, C, I, A) used by the pre/post functions.
        v2: Au N/S/M -> PR N/L/H; impacts N/P/C -> N/L/H; scope U."""
        m = self.m
        if self.version == "3":
            return {k: m[k] for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")}
        imp = {"N": "N", "P": "L", "C": "H"}
        return {"AV": m["AV"], "AC": m["AC"], "PR": {"N": "N", "S": "L", "M": "H"}[m["Au"]], "UI": "N",
                "S": "U", "C": imp[m["C"]], "I": imp[m["I"]], "A": imp[m["A"]]}

    @property
    def lam(self) -> float:
        """Sojourn rate of the handout: AV*AC*PR*UI (v3) or AV*AC*Au (v2)."""
        m = self.m
        if self.version == "3":
            pr = (V3_PR_C if m["S"] == "C" else V3_PR_U)[m["PR"]]
            return V3_AV[m["AV"]] * V3_AC[m["AC"]] * pr * V3_UI[m["UI"]]
        return V2_AV[m["AV"]] * V2_AC[m["AC"]] * V2_AU[m["Au"]]

    def impact(self, cia_weights=None) -> float:
        """C + I + A of this step (handout: Impact = C_n + I_n + A_n)."""
        m = self.m
        w = cia_weights or (V3_CIA if self.version == "3" else V2_CIA)
        return w[m["C"]] + w[m["I"]] + w[m["A"]]


def pre_condition(v: Vector):
    """Handout B3.3.3: preCondition(AV, PR) -> (reachability, required privilege)."""
    n = v.norm()
    reach = {"N": "REMOTE", "A": "ADJACENT_NETWORK", "L": "LOCAL_HOST_ACCESS", "P": "PHYSICAL_ACCESS"}[n["AV"]]
    priv = {"N": PRIV["none"], "L": PRIV["user"], "H": PRIV["root"]}[n["PR"]]
    return reach, priv


def post_condition_course(v: Vector) -> int:
    """Handout B3.3.3: postCondition(S, C, I, A) (v3) / postCondition(C, I, A) (v2)."""
    m, n = v.m, v.norm()
    if v.version == "2":
        top = max(m["C"], m["I"], m["A"], key="NPC".index)
        return {"N": PRIV["none"], "P": PRIV["user"], "C": PRIV["root"]}[top]
    top = max(n["C"], n["I"], n["A"], key="NLH".index)
    if top == "N":
        return PRIV["none"]
    if top == "L":
        return PRIV["user"]
    return PRIV["root"] if n["S"] == "C" else PRIV["user"]


def post_condition(v: Vector):
    """postCondition of the handout plus two documented refinements.

    Returns (privilege, rule) where rule names the branch that applied:
      'course'         the handout function, unchanged;
      'R-LPE'          AV:L, PR:L and I:H: a local privilege escalation by
                       definition crosses from user to root (the handout's own
                       exam example CVE-2015-0078 is mapped to Root(M4));
      'R-DISCLOSURE'   I:N and A:N (confidentiality-only impact): information
                       leak without code execution, mapped to guest as in the
                       handout's Heartbleed example (exploit -> Guest(M4)).
    """
    n = v.norm()
    if n["AV"] in ("L", "P") and n["PR"] == "L" and n["I"] == "H":
        return PRIV["root"], "R-LPE"
    if n["I"] == "N" and n["A"] == "N" and n["C"] != "N":
        return PRIV["guest"], "R-DISCLOSURE"
    return post_condition_course(v), "course"


# --------------------------------------------------------------------------
# NVD / KEV
# --------------------------------------------------------------------------
@dataclass
class CveInfo:
    cve: str
    vector: str            # CVSS vector actually used (v3.1/v3.0, else v2)
    vector_source: str
    base_score: float
    vec: Vector
    cwes_nvd: list
    cwes_other: list
    in_kev: bool
    kev_cwes: list
    description: str

    @property
    def metrics(self) -> dict:
        return self.vec.norm()


@functools.lru_cache(maxsize=None)
def _load_cve_cached(cve: str) -> CveInfo:
    return load_cve(cve, load_kev())


def load_cve(cve: str, kev: dict) -> CveInfo:
    path = os.path.join(RAW, "nvd", f"{cve}.json")
    with open(path) as f:
        rec = json.load(f)
    metrics = rec.get("metrics", {})
    chosen = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        lst = metrics.get(key, [])
        # preference: NVD primary > NVD secondary > other primary > any
        ranked = sorted(lst, key=lambda m: (m["source"] != "nvd@nist.gov", m["type"] != "Primary"))
        if ranked:
            m = ranked[0]
            chosen = (m["cvssData"]["vectorString"], f"{key}:{m['source']}", m["cvssData"]["baseScore"])
            break
    if chosen is None:
        raise ValueError(f"{cve}: no CVSS metric in NVD record")
    cwes_nvd, cwes_other = [], []
    for w in rec.get("weaknesses", []):
        vals = [d["value"] for d in w["description"]]
        (cwes_nvd if w["source"] == "nvd@nist.gov" else cwes_other).extend(vals)
    desc = next((d["value"] for d in rec.get("descriptions", []) if d["lang"] == "en"), "")
    k = kev.get(cve)
    return CveInfo(cve=cve, vector=chosen[0], vector_source=chosen[1], base_score=chosen[2],
                   vec=Vector.parse(chosen[0]),
                   cwes_nvd=sorted(set(cwes_nvd)), cwes_other=sorted(set(cwes_other)),
                   in_kev=k is not None, kev_cwes=(k or {}).get("cwes", []), description=desc)


@functools.lru_cache(maxsize=1)
def load_kev() -> dict:
    with open(os.path.join(RAW, "kev.json")) as f:
        k = json.load(f)
    return {v["cveID"]: v for v in k["vulnerabilities"]}


# --------------------------------------------------------------------------
# Mitigation state
# --------------------------------------------------------------------------
@dataclass
class MitigationState:
    patched: set = field(default_factory=set)          # {(host, cve)}
    blocked: set = field(default_factory=set)          # {(src, dst, port)} host or zone ids
    removed_trusts: set = field(default_factory=set)   # {"T6", ...}
    fixed_misconfigs: set = field(default_factory=set) # {"MC1", ...}
    time_factor: float = 1.0                           # multiplies every 1/lambda (EDR)
    applied: tuple = ()

    @classmethod
    def from_ids(cls, net: dict, ids) -> "MitigationState":
        st = cls(applied=tuple(sorted(ids)))
        by_id = {m["id"]: m for m in net.get("mitigations", [])}
        for mid in ids:
            m = by_id[mid]
            t = m["type"]
            if t == "patch":
                st.patched |= {tuple(x) for x in m["targets"]}
            elif t == "block_flow":
                st.blocked |= {tuple(x) for x in m["flows"]}
            elif t == "remove_trust":
                st.removed_trusts |= set(m["trusts"])
            elif t == "fix_misconfig":
                st.fixed_misconfigs |= set(m["targets"])
            elif t == "scale_time":
                st.time_factor *= float(m["factor"])
            elif t == "detect_only":
                pass
            else:
                raise ValueError(f"unknown mitigation type {t}")
        return st


# --------------------------------------------------------------------------
# Network model
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Action:
    """One atomic attack step = one edge type of the MultiGraph."""
    aid: str          # e.g. "CVE-2021-41773@H01", "T4", "MC2"
    kind: str         # remote-exploit | local-exploit | trust | misconfig
    target: str
    port: int         # 0 = local
    pre_priv: int     # privilege needed on the source (remote) or on the target (local)
    post_priv: int
    cred: str | None  # credential needed (PR:L/H on a network vector)
    source: str | None
    lam: float        # sojourn rate lambda_k
    impact: float     # C + I + A of this step
    vector: str
    rule: str         # which pre/post branch produced the privilege
    label: str

    @property
    def time(self) -> float:
        return 1.0 / self.lam


class Network:
    def __init__(self, net: dict, mit: MitigationState | None = None, params: dict | None = None):
        self.net = net
        self.mit = mit or MitigationState()
        self.params = params or _params_cached()
        n = net["network"]
        self.zones = {z["id"]: z for z in n["zones"]}
        self.hosts = {h["id"]: h for h in n["hosts"]}
        self.zone_of = {h["id"]: h["zone"] for h in n["hosts"]}
        self.zone_of[INTERNET] = INTERNET
        self.rules = n["firewall_rules"]
        self.trusts = {t["id"]: t for t in n.get("trust_relations", [])}
        self.flows = n.get("data_flows", [])
        self.cve = {}
        for h in n["hosts"]:
            for v in h.get("vulnerabilities", []):
                if v["cve"] not in self.cve:
                    self.cve[v["cve"]] = _load_cve_cached(v["cve"])
        w = self.params.get("cia_weights_v3")
        self.cia_v3 = {k: float(x) for k, x in w.items()} if w else None
        self._reach_cache = {}
        self.actions = self._build_actions()

    # ---------------- reachability ----------------
    def _match(self, spec: str, node: str) -> bool:
        return spec == node or spec == self.zone_of.get(node)

    def _blocked(self, src: str, dst: str, port: int) -> bool:
        return any(self._match(s, src) and self._match(d, dst) and p == port
                   for (s, d, p) in self.mit.blocked)

    def fw_allows(self, src: str, dst: str, port: int) -> bool:
        """Packet-filter decision (default deny, assumption A1)."""
        if src == dst:
            return True  # loopback / local
        if port == 0:
            return False  # local-only service
        zs, zd = self.zone_of[src], self.zone_of[dst]
        if zs == zd and zs != INTERNET and self.params.get("intra_zone_allow", False):
            return not self._blocked(src, dst, port)  # sensitivity run only (A1 relaxed)
        for r in self.rules:
            if r["action"] != "allow":
                continue
            if r["src_zone"] != zs or r["dst_zone"] != zd:
                continue
            if r["src_host"] not in ("*", src) or r["dst_host"] not in ("*", dst):
                continue
            if port in r["ports"]:
                return not self._blocked(src, dst, port)
        return False

    def reach(self, src: str, dst: str, port: int) -> str | None:
        """'fw' if the packet filter allows src->dst:port, 'proxy:<H>' if reachable
        through an application-layer proxy route (assumption A2), else None."""
        key = (src, dst, port)
        if key in self._reach_cache:
            return self._reach_cache[key]
        res = None
        if self.fw_allows(src, dst, port):
            res = "fw"
        else:
            for p in self.net["network"]["hosts"]:
                for route in p.get("proxy_routes", []):
                    if route["dst_host"] == dst and route["port"] == port and src != p["id"] \
                            and self.fw_allows(src, p["id"], route["listen_port"]) \
                            and self.fw_allows(p["id"], dst, port):
                        res = f"proxy:{p['id']}"
        self._reach_cache[key] = res
        return res

    def service_port(self, host: str, service: str) -> int:
        for s in self.hosts[host]["services"]:
            if s["name"] == service:
                return s["port"]
        raise KeyError(f"{host}: no service {service}")

    def domain_joined(self, host: str) -> bool:
        return self.hosts[host]["os"].startswith(self.params["domain_joined_os_prefix"])

    # ---------------- pre/post conditions ----------------
    def exploit_conditions(self, host: str, cve: str):
        """Returns (kind, pre_priv, post_priv, cred, rule) or None (no privilege: recon only).
        kind: local-exploit when the reachability is LOCAL_HOST_ACCESS/PHYSICAL."""
        v = self.cve[cve].vec
        reach, req = pre_condition(v)
        post, rule = post_condition(v)
        if post == PRIV["none"]:
            return None
        if reach in ("LOCAL_HOST_ACCESS", "PHYSICAL_ACCESS"):
            return ("local-exploit", max(req, PRIV["user"]), post, None, rule)
        cred = "domain_user" if req >= PRIV["user"] else None
        return ("remote-exploit", PRIV["user"], post, cred, rule)

    def _vector_impact(self, v: Vector) -> float:
        return v.impact(self.cia_v3 if v.version == "3" else None)

    def _build_actions(self):
        acts = []
        nc = self.params["non_cve_steps"]
        recon = {}  # (host, service) -> CVE that only enables reconnaissance (guest without pivot)
        for hid, h in self.hosts.items():
            for v in h.get("vulnerabilities", []):
                if (hid, v["cve"]) in self.mit.patched:
                    continue
                info = self.cve[v["cve"]]
                cond = self.exploit_conditions(hid, v["cve"])
                if cond is None:
                    continue
                kind, pre, post, cred, rule = cond
                if v["cve"] in self.params.get("recon_only_cves", []):
                    recon[(hid, v["service"])] = v["cve"]
                    continue
                acts.append(Action(aid=f"{v['cve']}@{hid}", kind=kind, target=hid,
                                   port=self.service_port(hid, v["service"]), pre_priv=pre, post_priv=post,
                                   cred=cred, source=None, lam=info.vec.lam,
                                   impact=self._vector_impact(info.vec), vector=info.vector, rule=rule,
                                   label=f"{v['cve']} ({v['service']})"))
        for hid, h in self.hosts.items():
            for mc in h.get("misconfigurations", []):
                if mc["id"] in self.mit.fixed_misconfigs:
                    continue
                spec = nc[mc["id"]]
                vs, lbl = spec["vector"], f"{mc['id']} {mc['description']}"
                rc = recon.get((hid, mc["service"]))
                if rc and spec.get("vector_with_recon"):
                    vs, lbl = spec["vector_with_recon"], lbl + f" [+{rc} user enumeration]"
                vec = Vector.parse(vs)
                acts.append(Action(aid=mc["id"], kind="misconfig", target=hid,
                                   port=self.service_port(hid, mc["service"]), pre_priv=PRIV["user"],
                                   post_priv=PRIV[mc["grants"]], cred=None, source=None, lam=vec.lam,
                                   impact=self._vector_impact(vec), vector=vs, rule="input 'grants'",
                                   label=lbl))
        for tid, t in self.trusts.items():
            if tid in self.mit.removed_trusts:
                continue
            req = t.get("requires", "user on source").split()[0]
            vs = nc[t["type"]]["vector"]
            vec = Vector.parse(vs)
            acts.append(Action(aid=tid, kind="trust", target=t["to_host"], port=0, pre_priv=PRIV[req],
                               post_priv=PRIV[t["grants"]], cred=None, source=t["from_host"], lam=vec.lam,
                               impact=self._vector_impact(vec), vector=vs, rule="input 'grants'",
                               label=f"{tid} {t['type']}"))
        self.recon = recon
        return acts

    # ---------------- credentials ----------------
    def creds_from(self, host: str, priv: int) -> set:
        out = set()
        for asset in self.hosts[host].get("data_assets", []):
            spec = self.params["credential_assets"].get(asset)
            if spec and priv >= PRIV[spec["min_privilege"]]:
                out.add(spec["credential"])
        return out

    # ---------------- successor function ----------------
    def successors(self, node, creds: frozenset):
        """node = (host|'internet', priv). Yields (action, new_node, 1/lambda * time factor)."""
        src, p = node
        f = self.mit.time_factor
        for a in self.actions:
            if a.kind == "trust":
                if a.source == src and p >= a.pre_priv:
                    yield a, (a.target, a.post_priv), a.time * f
                continue
            if a.kind == "local-exploit":
                if a.target == src and p >= a.pre_priv:
                    yield a, (a.target, a.post_priv), a.time * f
                continue
            # network actions (remote exploit, misconfig): source must be a foothold (user)
            if src != INTERNET and p < PRIV["user"]:
                continue
            if a.target == src and p >= a.post_priv:
                continue
            if a.cred is not None:
                ok = (a.cred in creds and self.domain_joined(a.target)) or (a.target == src and p >= PRIV["user"])
                if not ok:
                    continue
            if self.reach(src, a.target, a.port) is None:
                continue
            yield a, (a.target, a.post_priv), a.time * f

    # ---------------- risk (handout B3.6) ----------------
    def likelihood(self, mtao: float) -> float:
        mmin = self.params["mtao_min"]
        if mtao <= mmin:
            return float("inf")
        return -20.0 * math.log10((mtao - mmin) / mtao)

    def risk(self, mtao: float, impact: float) -> float:
        return self.likelihood(mtao) * impact


@functools.lru_cache(maxsize=1)
def _params_cached():
    return load_params()


def load_json(path):
    with open(path) as f:
        return json.load(f)
