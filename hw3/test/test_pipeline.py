"""Sanity tests for LOADER, STRIDE, MAPPER, AG and MITIGATE.  Run: pytest -q test/"""
import copy
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "script"))

from loader import ValidationError, load, validate  # noqa: E402
from model import INTERNET, PRIV, MitigationState, Network  # noqa: E402
import ag  # noqa: E402

NET_V11 = os.path.join(ROOT, "data", "network_v1.1.json")
NET_V10 = os.path.join(ROOT, "data", "network.json")


@pytest.fixture(scope="module")
def net():
    n, _ = load(NET_V11)
    return n


@pytest.fixture(scope="module")
def model(net):
    return Network(net)


# ---------------------------------------------------------------- LOADER
def test_original_and_modified_inputs_are_valid():
    for p in (NET_V10, NET_V11):
        n, warnings = load(p)
        assert len(n["network"]["hosts"]) == 27
        assert any("M12" in w for w in warnings)


@pytest.mark.parametrize("mutate,expected", [
    (lambda n: n["network"]["hosts"][0].pop("zone"), "'zone' is a required property"),
    (lambda n: n["network"]["hosts"].__setitem__(1, copy.deepcopy(n["network"]["hosts"][0])), "duplicate host id"),
    (lambda n: n["network"]["hosts"][0].__setitem__("zone", "nowhere"), "unknown zone"),
    (lambda n: n["network"]["hosts"][0]["services"][0].__setitem__("port", 70000), "70000"),
    (lambda n: n["network"]["hosts"][0]["vulnerabilities"][0].__setitem__("service", "gopher"), "unknown service"),
    (lambda n: n["network"]["hosts"][0]["vulnerabilities"][0].__setitem__("cve", "CVE-21-1"), "does not match"),
    (lambda n: n["network"]["firewall_rules"][6].__setitem__("dst_zone", "dmz"), "is in zone"),
    (lambda n: n["network"]["trust_relations"][0].__setitem__("to_host", "H99"), "unknown to_host"),
    (lambda n: n["mitigations"][0]["targets"][0].__setitem__(1, "CVE-2000-0001"), "not a vulnerability"),
    (lambda n: n["mitigations"][11]["trusts"].append("T42"), "unknown trust relation"),
    (lambda n: n.__setitem__("total_mitigation_cost", 1), "costs sum to"),
    (lambda n: n["goals"][0].__setitem__("privilege", "god"), "is not one of"),
    (lambda n: n["metadata"].__setitem__("hosts", 28), "metadata.hosts"),
])
def test_loader_rejects_malformed(mutate, expected):
    with open(NET_V10) as f:
        n = json.load(f)
    mutate(n)
    with pytest.raises(ValidationError) as e:
        validate(n)
    assert any(expected in m for m in e.value.errors), e.value.errors


def test_loader_rejects_bad_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{ not json")
    with pytest.raises(ValidationError) as e:
        load(str(p))
    assert "not valid JSON" in e.value.errors[0]


# ---------------------------------------------------------------- reachability
def test_reachability(model):
    assert model.reach(INTERNET, "H01", 443) == "fw"
    assert model.reach(INTERNET, "H13", 445) is None           # DC not exposed
    assert model.reach("H03", "H13", 445) == "fw"
    assert model.reach(INTERNET, "H15", 8090) == "proxy:H06"   # assumption A2
    assert model.reach("H07", "H08", 3389) is None             # A1: intra-zone deny
    assert model.reach("H19", "H19", 5044) == "fw"             # loopback
    assert model.reach(INTERNET, "H23", 8080) is None          # dev-lan isolated


def test_block_flow_mitigation(net):
    m = Network(net, MitigationState.from_ids(net, ["M10"]))
    assert m.reach("H01", "H20", 3306) is None
    assert m.reach("H17", "H20", 3306) == "fw"


# ---------------------------------------------------------------- pre/post conditions
def test_conditions(model):
    assert model.exploit_conditions("H20", "CVE-2016-5195")[:3] == ("local-exploit", PRIV["user"], PRIV["root"])
    assert model.exploit_conditions("H20", "CVE-2016-5195")[4] == "R-LPE"
    assert model.exploit_conditions("H03", "CVE-2021-26855")[2] == PRIV["user"]       # H and S:U -> USER
    assert model.exploit_conditions("H13", "CVE-2020-1472")[2] == PRIV["root"]        # H and S:C -> ROOT
    assert model.exploit_conditions("H27", "CVE-2021-43798")[2] == PRIV["guest"]      # disclosure only
    assert model.exploit_conditions("H20", "CVE-2012-2122")[2] == PRIV["user"]        # v2: max(P,P,P) -> USER
    assert model.exploit_conditions("H10", "CVE-2021-34527")[3] == "domain_user"      # PR:L -> USER/credential


def test_handout_risk_example():
    """Handout B3.6 example: lambda1=0.09, lambda2=0.34 -> MTAO 14.04, L 0.64, risk 2.88 with impact 4.5."""
    from model import load_params
    m = Network.__new__(Network)
    m.params = load_params()
    mtao = 1 / 0.09 + 1 / 0.34
    assert mtao == pytest.approx(14.04, abs=0.02)
    assert m.likelihood(mtao) == pytest.approx(0.64, abs=0.01)
    assert m.risk(mtao, 4.5) == pytest.approx(2.88, abs=0.03)


def test_course_functions():
    from model import Vector, pre_condition, post_condition_course
    v = Vector.parse("CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H")   # handout NetSec CVE-2023-37941
    assert pre_condition(v) == ("REMOTE", PRIV["root"])
    assert post_condition_course(v) == PRIV["user"]
    assert post_condition_course(Vector.parse("AV:L/AC:L/Au:N/C:C/I:C/A:C")) == PRIV["root"]   # v2, CVE-2015-0078
    assert Vector.parse("AV:N/AC:L/Au:N/C:P/I:N/A:N").lam == pytest.approx(0.499, abs=0.001)  # handout TVA example


# ---------------------------------------------------------------- AG
def test_attack_graph_expected_paths(net):
    model, rows, summary, _ = ag.run(net, quiet=True)
    s = {(x["scenario"], x["goal"]): x for x in summary}
    assert all(x["paths"] > 0 for x in summary)          # every goal reachable in both scenarios
    assert s[("S2", "G2")]["max_risk_path"] == "CVE-2020-1472@H13"
    assert s[("S1", "G2")]["max_risk_path"] == "CVE-2021-26855@H03 -> CVE-2020-1472@H13"
    hosts = {t.split("=")[0] for r in rows for t in r["path"].split() if "=" in t}
    for h in ("H22", "H23", "H24", "H25", "H09", "H11", "H12"):   # unreachable hosts never appear
        assert h not in hosts
    assert all(r["likelihood"] > 0 and r["risk"] > 0 for r in rows)


def test_enumeration_matches_dijkstra_and_monotonic(net):
    base = ag.goal_risks(Network(net), net)
    for ids in (["M07"], ["M14"], ["M01", "M03", "M07", "M11", "M15", "M17"]):
        r = ag.goal_risks(Network(net, MitigationState.from_ids(net, ids)), net)
        assert all(r[k] <= base[k] + 1e-9 for k in base)        # mitigations never increase risk
    ag.run(net, ["M07", "M17"], quiet=True)  # internal assertion enumeration == Dijkstra


def test_edr_doubles_mtao_and_ids_has_no_effect(net):
    b = ag.run(net, quiet=True)[2]
    e = ag.run(net, ["M14"], quiet=True)[2]
    d = ag.run(net, ["M18"], quiet=True)[2]
    for x, y, z in zip(b, e, d):
        assert y["min_mtao"] == pytest.approx(2 * x["min_mtao"], abs=0.002)
        assert y["goal_risk"] < x["goal_risk"]
        assert y["paths"] == x["paths"] and z == {**x, "time_s": z["time_s"],
                                                  "time_non_dominated_s": z["time_non_dominated_s"]}


def test_zerologon_patch_breaks_direct_paths(net):
    r = ag.goal_risks(Network(net, MitigationState.from_ids(net, ["M07"])), net)
    assert r[("S2", "G2")] < ag.goal_risks(Network(net), net)[("S2", "G2")]


# ---------------------------------------------------------------- STRIDE
def test_stride_feasibility(net):
    import stride
    _, feas, excl = stride.build(net)
    elems = {r["element"] for r in feas}
    assert not any(e.startswith(("H22", "H23", "H24", "H25")) for e in elems)
    assert any(r["element"].startswith("H13") and r["stride"] == "E" for r in feas)
    assert all(r["violated_property"] for r in feas)
    assert {r["stride"] for r in feas} == set("STRIDE")
    assert len(excl) > 0


# ---------------------------------------------------------------- MAPPER
def test_mapper_accounts_for_every_cve():
    import csv
    p = os.path.join(ROOT, "output", "mapping_chain_per_cve.csv")
    if not os.path.exists(p):
        pytest.skip("run script/mapper.py first")
    rows = list(csv.DictReader(open(p)))
    assert len(rows) == 22
    for r in rows:
        assert r["status"].startswith("mapped") or (r["status"] == "UNMAPPED" and r["explanation"])


# ---------------------------------------------------------------- DFD rules (handout A7.4)
def test_dfd_rules(net, tmp_path):
    from loader import check_dfd, parse_dot_dfd, dfd_level1
    for name in ("dfd_context", "dfd_level0"):
        assert check_dfd(*parse_dot_dfd(os.path.join(ROOT, "docs", f"{name}.dot"))) == []
    assert dfd_level1(net, str(tmp_path)) == []
    bad = check_dfd({"P": "process", "D1": "store", "D2": "store", "E": "external"},
                    [("D1", "D2", "x", False), ("E", "D1", "a, b", False), ("P", "D1", "", True)])
    assert any("store to data store" in v for v in bad) and any("Rule 3" in v for v in bad)
    assert any("Rule 2" in v for v in bad) and any("bidirectional" in v for v in bad)
    assert any("process P" in v for v in bad)  # no input flow


def test_threat_severity_is_finite(net):
    import math
    import stride
    _, feas, _ = stride.build(net)
    assert all(math.isfinite(r["severity"]) for r in feas)
