#!/usr/bin/env python3
"""Builds output/HW3_report.pdf from the generated artefacts (tables are read from output/)."""
import csv
import json
import os

from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import argparse as _ap
_args = _ap.ArgumentParser(description="Build output/HW3_report.pdf")
_args.add_argument("--repo", default="https://github.com/GALLUXXX/acme-threat-modeling", help="URL of the group's GitHub repository")
REPO_URL = _args.parse_args().repo
OUT = os.path.join(ROOT, "output")
F = "/usr/share/fonts/truetype/dejavu/"
pdfmetrics.registerFont(TTFont("DV", F + "DejaVuSans.ttf"))
pdfmetrics.registerFont(TTFont("DVB", F + "DejaVuSans-Bold.ttf"))
pdfmetrics.registerFont(TTFont("DVI", F + "DejaVuSans-Oblique.ttf"))
pdfmetrics.registerFontFamily("DV", normal="DV", bold="DVB", italic="DVI", boldItalic="DVB")

ss = getSampleStyleSheet()
BODY = ParagraphStyle("b", parent=ss["Normal"], fontName="DV", fontSize=9.6, leading=13.2, alignment=TA_JUSTIFY,
                      spaceAfter=5)
SMALL = ParagraphStyle("s", parent=BODY, fontSize=7.6, leading=9.4, alignment=0, spaceAfter=0)
CAP = ParagraphStyle("c", parent=BODY, fontSize=8, leading=10, textColor=colors.HexColor("#444444"),
                     alignment=1, spaceBefore=2, spaceAfter=9)
H1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName="DVB", fontSize=15, leading=19, spaceBefore=6,
                    spaceAfter=8, textColor=colors.HexColor("#1a3c6e"))
H2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName="DVB", fontSize=11.5, leading=15, spaceBefore=9,
                    spaceAfter=5, textColor=colors.HexColor("#1a3c6e"))
H3 = ParagraphStyle("h3", parent=BODY, fontName="DVB", fontSize=9.8, spaceBefore=5, spaceAfter=3)
BUL = ParagraphStyle("bul", parent=BODY, leftIndent=12, bulletIndent=2, spaceAfter=3)
TITLE = ParagraphStyle("t", parent=H1, fontSize=22, leading=27, alignment=1, spaceAfter=6)
SUB = ParagraphStyle("st", parent=BODY, fontSize=11, alignment=1, leading=15)

story = []
P = lambda t, s=BODY: story.append(Paragraph(pretty(t), s))
B = lambda t: story.append(Paragraph(pretty(t), BUL, bulletText="•"))


def csvrows(name):
    with open(os.path.join(OUT, name)) as f:
        return list(csv.DictReader(f))


def js(name):
    with open(os.path.join(OUT, name)) as f:
        return json.load(f)


def pretty(x):
    """Typographic clean-up of text coming from the data files: real arrows instead of ASCII ones,
    readable attack paths, >= as a symbol."""
    import re as _r
    t = str(x)
    t = t.replace("internet=attacker", "internet")
    t = _r.sub(r"\s*--(\S+?)\(1/λ=([\d.]+)\)-->\s*", lambda m: f" → [{m.group(1)}, 1/λ = {m.group(2)}] → ", t)
    t = _r.sub(r"\b(H\d\d)=(user|root|guest)\b", r"\1 (\2)", t)
    t = t.replace("->", "→").replace(">=", "≥")
    return t


def _amp(x):
    import re as _r
    return _r.sub(r"&(?!amp;|lt;|gt;|#)", "&amp;", pretty(x))


def table(data, widths, head=True, font=7.6, zebra=True):
    cells = [[c if hasattr(c, "wrap") else Paragraph(_amp(c), SMALL if i or not head else
                                                    ParagraphStyle("hd", parent=SMALL, fontName="DVB",
                                                                   textColor=colors.white))
              for c in row] for i, row in enumerate(data)]
    t = Table(cells, colWidths=[w * cm for w in widths], repeatRows=1 if head else 0)
    st = [("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#b0b7c3")),
          ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
          ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]
    if head:
        st.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a3c6e")))
    if zebra:
        for r in range(1, len(data)):
            if r % 2 == 0:
                st.append(("BACKGROUND", (0, r), (-1, r), colors.HexColor("#f2f5f9")))
    t.setStyle(TableStyle(st))
    story.append(t)
    story.append(Spacer(1, 6))


def fig(name, width_cm, caption, max_h_cm=22):
    from reportlab.lib.utils import ImageReader
    p = os.path.join(OUT, name)
    iw, ih = ImageReader(p).getSize()
    w = width_cm * cm
    h = w * ih / iw
    if h > max_h_cm * cm:
        h = max_h_cm * cm
        w = h * iw / ih
    story.append(KeepTogether([Image(p, width=w, height=h), Paragraph(_amp(caption), CAP)]))


eur = lambda x: f"€{int(float(x)):,}"

# ------------------------------------------------------------------ data
import sys
sys.path.insert(0, os.path.join(ROOT, "script"))
from collections import Counter
from model import Network, PRIV_NAME, Vector, post_condition_course, post_condition, pre_condition  # noqa: E402
import subprocess as _sp
_pt = _sp.run([sys.executable, '-m', 'pytest', '-q', os.path.join(ROOT, 'test')], capture_output=True, text=True, cwd=ROOT).stdout
import re as _re
N_TESTS = int(_re.search(r'(\d+) passed', _pt).group(1))

net = json.load(open(os.path.join(ROOT, "data", "network_v1.1.json")))
loader = js("loader_report.json")
summ = js("attack_summary.json")
mrep = js("mitigation_report.json")
mapsum = js("mapping_summary.json")
plan = csvrows("mitigation_plan.csv")
threats = csvrows("threat_table.csv")
excluded = csvrows("threats_excluded.csv")
paths = csvrows("attack_paths.csv")
single = csvrows("single_patch_effect.csv")
sens = js("sensitivity.json") if os.path.exists(os.path.join(OUT, "sensitivity.json")) else {}
hosts = {h["id"]: h for h in net["network"]["hosts"]}
mit = {m["id"]: m for m in net["mitigations"]}
model = Network(net)
per = summ["per_goal"]
pg = {(x["scenario"], x["goal"]): x for x in per}
singles = {r["element"]: r for r in single}
b30, b60 = mrep["budgets"]["30%"], mrep["budgets"]["60%"]
prm = json.load(open(os.path.join(ROOT, "config", "model_params.json")))

MEMBERS = [("Valerio Galluzzi", "2048581"), ("Kristian Gjinollari", "2046783"),
           ("Alessandro Maone", "1945149"), ("Tommaso Dionisi", "2079056")]
VG, KG, AM, TD = (m[0] for m in MEMBERS)


def owner(o, r):
    story.append(Paragraph(f"<i>Owner: {o} · Reviewer: {r}</i>",
                           ParagraphStyle("own", parent=SMALL, textColor=colors.HexColor("#1a3c6e"), spaceAfter=5)))


# ------------------------------------------------------------------ title page
story.append(Spacer(1, 2.2 * cm))
P("Automated Threat Modeling of ACME Retail Ltd", TITLE)
P("Security Governance – Homework HW3 (multi-step attack graphs)", SUB)
P("Master's Degree in Cybersecurity, Sapienza University of Rome – AY 2026/27", SUB)
story.append(Spacer(1, 0.9 * cm))
table([["Group member", "Matricola", "Role"]] +
      [[MEMBERS[0][0], MEMBERS[0][1], "Coordinator, system modeller (Task 1)"],
       [MEMBERS[1][0], MEMBERS[1][1], "Threat analyst (Task 2, residual risk)"],
       [MEMBERS[2][0], MEMBERS[2][1], "Threat intelligence and quality assurance (Task 3, tests, robustness)"],
       [MEMBERS[3][0], MEMBERS[3][1], "Risk and optimisation engineer (Tasks 4 and 5)"]], [4.2, 2.4, 9.4])
table([["Item", "Value"],
       ["Repository", f"{REPO_URL} – folders /script, /test, /output and README.md; ownership "
                      "matrix in CONTRIBUTORS.md"],
       ["Input", "network.json v1.0 (27 hosts, 22 CVEs, 18 mitigations, €246,700) and the documented variant "
                 "network_v1.1.json (assumptions A1–A6, goals G4–G6)"],
       ["Reference", "Security Governance handout AY 2026/27 (chapters A7, A8, B3) and the HW3 slides"],
       ["Date", "11 December 2026"]], [3.0, 13.0])

# ------------------------------------------------------------------ 1 roles
story.append(PageBreak())
P("1. Roles, responsibilities and contributions", H1)
owner(VG, "all members (joint sign-off)")
P("The work was split by task so that every deliverable has exactly one <b>owner</b>, who is responsible for its "
  "content and correctness and defends it at the discussion, and one <b>reviewer</b> from a different task, who "
  "checks it independently before submission. No deliverable is owned by two people. The split follows the "
  "pipeline: each owner's output is the next owner's input, so the interfaces between members are explicit files "
  "(listed below) rather than shared work.")
table([["Member", "Owns (repository)", "Owns (report)", "Reviews"],
       [f"<b>{VG}</b><br/>2048581", "loader.py; context-level and Level-0 DFDs (docs/*.dot); network_v1.1.json with "
        "assumptions A1–A6 and goals G4–G6; README, run_all.sh; report assembly",
        "Sec. 1, Sec. 3 (Task 1), Sec. 9 Q1", "Task 2 (stride.py)"],
       [f"<b>{KG}</b><br/>2046783", "stride.py; threat_table.csv; threats_excluded.csv (feasibility rules, severity, "
        "residual columns)", "Sec. 4 (Task 2) and the five most severe threats, Sec. 7.5 residual risk and treatment, Sec. 9 Q2",
        "Task 3 (mapper.py), Task 5 (mitigate.py)"],
       [f"<b>{AM}</b><br/>1945149", "fetch_data.py and source pinning (sources.sha256); mapper.py and the tactic "
        "heatmap; test/test_pipeline.py; sensitivity.py", "Sec. 2, Sec. 5 (Task 3), Sec. 7.6 robustness, Sec. 8 limitations, Sec. 9 Q4",
        "Task 4 (ag.py, model.py)"],
       [f"<b>{TD}</b><br/>2079056", "model.py (pre/post-condition functions, risk formulas); ag.py (MultiGraph, path "
        "enumeration, risk); mitigate.py (greedy, exact, ILP); model_params.json",
        "Sec. 6 (Task 4), Sec. 7.1–7.4 (Task 5), Sec. 9 Q3", "Task 1 (loader.py, DFDs)"]],
      [3.2, 6.6, 3.6, 2.6])
P("<b>Interfaces.</b> network_v1.1.json (Galluzzi) is the single input of every script. model.py (Dionisi) "
  "provides reachability, pre/post-conditions and risk to ag.py, mitigate.py and stride.py. "
  "mitigation_report.json (Dionisi) feeds the residual columns of the threat table (Gjinollari). The mapping "
  "outputs (Maone) are independent of the attack graph, and the test suite (Maone) exercises every other "
  "member's script.")
P("<b>Joint activities</b>, listed separately because they are not individual contributions: the kick-off meeting "
  "that fixed scope, assumptions A1–A6 and the goals, the final read-through of the report, and the declaration "
  "below.")
P("<b>Use of generative AI (declaration).</b> The group used an AI assistant (Claude, Anthropic) to draft "
  "parts of the scripts, the tests and the report text. Each owner reviewed, ran and corrected the material of "
  "their own deliverable, checked it against the course handout, and is accountable for it. Modelling choices "
  "(assumptions, refinements of the handout's privilege functions, goals, budget objective) were decided by the "
  "group. All numbers in this report are produced by the scripts from the cited data sources.")

# ------------------------------------------------------------------ 2 pipeline
P("2. Pipeline, data sources and reproducibility", H1)
owner(AM, TD)
P("LOADER validates the input and builds the system model; AG turns it into an attack graph and computes path "
  "risk; MITIGATE applies mitigation subsets and solves the budget problem; STRIDE elicits threats per DFD element "
  "and uses the attack-graph reachability to keep only feasible ones; MAPPER links every weakness to CWE, CAPEC and "
  "ATT&amp;CK. Every free parameter of the model lives in one configuration file with its source, and the original "
  "network.json is never edited: the modified input is a separate, versioned file that lists each assumption.")
table([["Source", "Version used (pinned)", "Use"],
       ["MITRE ATT&CK Enterprise, STIX 2.1 bundle", "20.1 (modified 2026-11-05), attack-stix-data commit a8db2f5", "techniques, tactics, matrix order"],
       ["MITRE CAPEC, STIX bundle (mitre/cti)", "3.9 (latest CAPEC release), commit e79c7c5", "CWE→CAPEC, CAPEC→ATT&CK"],
       ["NVD CVE records, API 2.0 schema", "fkie-cad mirror, commit fec51af (2026-12-10)", "CVSS vectors, CWE (hop 1)"],
       ["CISA Known Exploited Vulnerabilities", "catalog 2026.12.09", "fallback CWE, context"],
       ["CTID Mappings Explorer, KEV→ATT&CK", "KEV 07/28/2025, ATT&CK 16.1, commit 69c2e8e", "alternative mapping chain"],
       ["FIRST CVSS v3.1 / v2 specifications", "metric weights", "λ and Impact (handout B3.6)"],
       ["Runtime and libraries", "Python 3.13.18; networkx 3.7; jsonschema 4.26.0; matplotlib 3.11.2; numpy 2.5.3; "
        "PuLP 4.3.1 with highspy 1.16.1 (HiGHS); pytest 9.1.1; Graphviz 2.43.0; reportlab 5.0.1; Pillow 13.0",
        "graph model, validation, plots, ILP, tests, DFD rendering, report"]],
      [5.2, 5.6, 5.2])
P("The official NVD API and the capec.mitre.org / cwe.mitre.org downloads were not reachable from the build "
  "environment, so NVD records come from the fkie-cad mirror, which republishes the NVD API 2.0 JSON unchanged; the "
  "fetch script can query the NVD API directly instead. File checksums are stored with the repository so that a "
  "later run can detect upstream changes.")
P("References: Security Governance handout AY 2026/27 (A3, A7, A8, B3); MITRE ATT&amp;CK (attack.mitre.org); MITRE "
  "CAPEC (capec.mitre.org); NVD (nvd.nist.gov); CISA KEV; CTID Mappings Explorer; FIRST CVSS v3.1 and v2 "
  "specifications; X. Ou et al., \"MulVAL: A Logic-based Network Security Analyzer\", USENIX Security 2005; K. Ingols "
  "et al., \"Practical attack graph generation for network defense\", ACSAC 2006; A. Palma and S. Bonomi, \"Behind the "
  "scenes of attack graphs\", Computers &amp; Security 157, 2025; A. Shostack, \"Threat Modeling: Designing for "
  "Security\", Wiley 2014.", SMALL)


# ------------------------------------------------------------------ 3 Task 1
P("3. Task 1 – System model: what are we building?", H1)
owner(VG, TD)
P("3.1 Validation of the input", H2)
P("LOADER checks the document in two stages. A JSON schema enforces structure and types (required fields, host-id "
  "format, privilege and property enumerations, port range 0–65535, CVE syntax). Semantic checks then verify "
  "referential integrity: unique identifiers; every host, firewall endpoint, trust relation, data flow, goal and "
  "scenario refers to existing objects; a firewall rule's host actually sits in the declared zone; each vulnerability "
  "and misconfiguration refers to a service running on its host; every mitigation target exists; the declared host "
  "count and total mitigation cost match the data; an NVD record exists for every CVE. All errors are reported at "
  "once with their location and the input is rejected (exit code 1); the test suite exercises 14 malformed variants.")
P("Both the original and the modified input pass. Two data-quality <b>warnings</b> are raised and handled "
  "explicitly: (i) <b>M12</b> is named \"Remove cached domain-admin credentials from H11\" but its machine-readable "
  "target list also removes T9 (DB credentials in the H17 configuration) and T4 (CI deploy key); (ii) <b>M14</b> is "
  "named \"EDR on all servers\" but its scope is \"all-hosts\". In both cases the machine-readable field is applied "
  "and the discrepancy is reported to the asset owner: a control bought on the basis of its name may not deliver "
  "what the model assumes.")
P("3.2 Graph model and DFDs", H2)
P(f"The system model is a directed multigraph of zones, hosts, services, data stores (one per data asset), "
  f"external entities, data flows, trust relations and reachability edges ({loader['graph']['nodes']} nodes, "
  f"{loader['graph']['edges']} edges, exported as GraphML). The DFDs follow the handout's step-by-step procedure "
  "(A7.4.7): a <b>context-level DFD</b> with one composite process (0); a <b>Level-0 DFD</b> drawn by hand with eight "
  "business processes (1–8) and seven data stores; a <b>Level-1 DFD</b> generated from the JSON in which each host "
  "is a process numbered x.y under the Level-0 process x it belongs to (e.g. 8.1 Serve customer data, H20), with one "
  "store per data asset, the data flows of the input, the nine trust relations as credential flows, and trust "
  "boundaries drawn as dashed frames that coincide with the zones. The handout's rules (A7.4) are applied at every "
  "level: processes are named verb + object and have at least one input and one output flow (Rule 4); every flow is "
  "directed, named and carries one type of data (Rules 2–3), so read and write of a store are two separate flows; "
  "there are no flows store→store, external entity→store or between external entities (Rule 1). LOADER checks these "
  "rules automatically on all three diagrams and reports any violation; the final diagrams have none. The first "
  "check found one real gap in the input: the reverse proxy H06 had no declared data flow, so as a process it had "
  "neither input nor output. Assumption A6 adds its four request/response flows (F11–F14). The Level-1 DFD shows only "
  "the flows declared in the input (plus A6); the Level-0 DFD also shows flows implied by the firewall rules "
  "(authentication requests to the DC, audit logs to the log server), which the input does not list as data flows.")
fig("dfd_context.png", 12.5, "Figure 1 – Context-level DFD (hand-drawn).")
fig("dfd_level0.png", 17, "Figure 2 – Level-0 DFD (hand-drawn), processes 1–8. The red flow is the direct "
                          "DMZ→database path that bypasses the application tier.")
P("3.3 Reachability and modelling assumptions", H2)
P("The reachability matrix is computed for every source (internet and each host) and every destination port that "
  "has a listening service. Six assumptions drive reachability, the DFDs and the attack model; each is written into "
  "network_v1.1.json as a documented assumption rather than hidden in code.")
asm = net["metadata"]["assumptions"]
table([["ID", "Assumption and justification"]] + [[a["id"], a["text"]] for a in asm], [1.2, 14.8])
from PIL import Image as _PI
_PI.open(os.path.join(OUT, "dfd_level1.png")).rotate(90, expand=True).save(os.path.join(OUT, "_dfd_level1_rot.png"))
fig("_dfd_level1_rot.png", 17.5, "Figure 3 – Level-1 DFD generated by LOADER, rotated: processes x.y (verb + "
                                 "object), data stores, external entities, data flows (blue), credential flows "
                                 "(orange), trust boundaries (dashed red). Full resolution: output/dfd_level1.png.",
    max_h_cm=24.5)
fig("reachability_matrix.png", 16.5, "Figure 4 – Host reachability matrix (open destination ports per source; "
                                     "* = reachable through the reverse proxy, assumption A2).")
zr = list(csv.reader(open(os.path.join(OUT, "reachability_zones.csv"))))
table(zr, [2.2] + [2.0] * 7)
P("Table: zone-level reachability (union of open ports). Key observations: (a) nine service endpoints are "
  f"internet-exposed ({', '.join(loader['internet_exposed'])}), including Confluence on the trusted server-lan through "
  "the reverse proxy; (b) the DMZ reaches three internal zones, including a <b>direct DMZ→db-zone MySQL flow</b> "
  "(H01→H20) that bypasses the application tier; (c) the VPN gateway reaches every corp-lan host on SMB, RDP and SSH; "
  "(d) dev-lan has no inbound path except SSH from mgmt, so its web applications are unreachable; (e) the db-zone "
  "initiates nothing.", CAP)
P("3.4 Security goals", H2)
P("Goals are expressed as an attacker state that violates a security property of a business asset. G1–G3 are "
  "given; G4–G6 were added because three assets with criticality ≥ 3 support properties that the given goals do not "
  "cover. The choice matters: with G1–G3 only, the exact optimum is M07 + M09 + M17 for €18,500, which closes every "
  "modelled path, while ransomware on the backups or tampering with CI and logs would stay invisible to the "
  "optimiser.")
gj = {"G1": "Customer PII and payment tokens: GDPR Art. 32/33 breach, PCI DSS scope; root needed for a full dump.",
      "G2": "Domain controller: root means control of every identity and domain-joined host.",
      "G3": "Ledger and payroll: financial confidentiality, fraud; DB account access suffices (user).",
      "G4": "Source code and CI: integrity of software deployed to production (T4 deploy key reaches H17).",
      "G5": "Backups: availability of the recovery capability; the backup account owns the dumps (user).",
      "G6": "Audit logs: accountability; whoever controls the log pipeline can erase evidence (non-repudiation)."}
table([["Goal", "Target", "Property", "Crit.", "Justification"]] +
      [[g["id"], f"{g['host']} {hosts[g['host']]['name']} ≥ {g['privilege']}", g["property"],
        hosts[g["host"]]["criticality"], gj[g["id"]]] for g in net["goals"]], [1.1, 3.6, 2.5, 1.0, 7.8])

# ------------------------------------------------------------------ 4 Task 2
P("4. Task 2 – Threat elicitation: what can go wrong?", H1)
owner(KG, VG)
P("STRIDE was applied <b>per element</b> with the applicability table of the handout (A8.3.1): external entities S "
  "and R; processes all six categories; data flows T, I, D; data stores T, I, D, plus R only for the store that holds "
  "logs (audit-logs); credential flows (trust relations) I. Each category is the violation of one property: "
  "Spoofing → authentication, Tampering → integrity, Repudiation → non-repudiation, Information disclosure → "
  "confidentiality, Denial of service → availability, Elevation of privilege → authorization. Candidates are kept "
  "only if the model contains <b>evidence that they can occur</b>: an attacker position that reaches the service, an "
  "exploitable vulnerability, a misconfiguration, a usable trust relation, or a privilege that the attack graph shows "
  "to be obtainable in scenario S1 or S2. Rejected candidates are written to a separate file with the reason. This "
  "is also the handout's \"check your model\" step: each row can be traced back to its evidence.")
cs = Counter(r["stride"] for r in threats)
ce = Counter(r["element_type"] for r in threats)
P(f"Result: <b>{len(threats)} feasible threats</b> and <b>{len(excluded)} candidates rejected</b> as infeasible. "
  f"By category: S {cs['S']}, T {cs['T']}, R {cs['R']}, I {cs['I']}, D {cs['D']}, E {cs['E']}; by element: "
  f"processes {ce['process']}, data stores {ce['data_store']}, data flows {ce['data_flow']}, credential flows "
  f"{ce['credential_flow']}, external entities {ce['external_entity']}. Seven hosts receive no threat at all. "
  "H09, H12 and the dev-lan hosts H23–H25 expose no service to any attacker position; H11 exposes SSH to the VPN "
  "gateway and the management zone but no path provides a credential for it; H22 is reachable from the management "
  "zone but fully patched. Spring4Shell, Drupalgeddon2, PwnKit on H09 and Baron Samedit on H11/H25 are therefore "
  "real CVEs that cannot be exploited here, and H11's cached domain-admin credentials (T6) are a dormant risk, not "
  "an active path. Severity = handout likelihood of the minimum-MTAO way to obtain the needed state × business "
  "criticality of the element's host; for states the insider holds from the start (H10) the MTAO is set to one "
  "easiest step (2.115), because the likelihood formula is undefined at MTAO 0.")
top, seen = [], set()
for r in threats:
    if r["element"] not in seen:
        seen.add(r["element"]); top.append(r)
    if len(top) == 14:
        break
table([["ID", "Element", "STRIDE", "Boundary crossed", "Evidence", "Severity"]] +
      [[r["id"], r["element"], r["stride"], r["trust_boundary_crossed"], r["evidence"][:110], r["severity"]]
       for r in top], [1.3, 3.5, 1.4, 3.0, 5.3, 1.5])
P(f"Table: highest-severity threat for each of the 14 most exposed elements, from output/threat_table.csv "
  f"({len(threats)} rows, with violated property, description, scenarios and residual status after the Task 5 "
  "plans).", CAP)
P("4.1 The five most severe threats (manual discussion)", H2)
g3 = pg[("S2", "G3")]
P("<b>(1) Elevation of privilege and spoofing on the domain controller H13 via Zerologon (CVE-2020-1472).</b> "
  "Netlogon on TCP 445 is reachable from the mail gateway H03 (rule dmz→H13 389/445, needed for Exchange) and from "
  "every corp-lan host. The flaw lets an unauthenticated caller reset the DC machine password and take over the "
  "domain; its vector has S:C, so the handout's postCondition gives ROOT. It takes one step from the phished HR "
  "workstation (S2) and two from the internet through ProxyLogon on H03 (S1). Impact is total: G2 directly, then "
  "T7/T8 give root on the file server and on the jump host, which unlock the management plane.")
P("<b>(2) Information disclosure of customer PII on H20.</b> Three independent routes reach the customer database: "
  "the web shop H01 (Apache 2.4.49, internet-facing) talks directly to MySQL on H20, where CVE-2012-2122 bypasses "
  "authentication; the app server H17 (Struts CVE-2017-5638) stores the DB password in its configuration (T9); the "
  "jump host holds an SSH key to H20 (T2). Dirty COW (CVE-2016-5195) on the 2014-era kernel turns any foothold "
  "into root. The DMZ→DB flow crosses two trust boundaries without an application-tier control: it gives the "
  "internet attacker a route to the database that does not depend on the application server at all.")
P("<b>(3) Spoofing of the remote employee via the Pulse Secure VPN (CVE-2019-11510).</b> An unauthenticated file "
  "read on the internet-facing gateway exposes cached cleartext AD credentials (vpn-credentials). The attacker then "
  "appears as a legitimate VPN user whose traffic reaches every corp-lan host on 445/3389/22, and the stolen domain "
  "credentials satisfy PR:L exploits (PrintNightmare on H10, EternalBlue on H07 as scored by NVD). The threat is "
  "feasible because the VPN pool is not restricted (M13 exists for this) and because the identity is domain-wide.")
P("<b>(4) Repudiation through the central log server H19 (Log4Shell, CVE-2021-44228).</b> Every server-lan host may "
  "send to Logstash on 5044 (an intra-zone allow rule). Once the attacker holds any server-lan foothold (Samba on "
  "H14, Confluence on H15, GitLab on H16, Struts on H17), a crafted log event gives code execution on H19 (S:C → "
  "ROOT) and control of the audit trail of the whole server zone. No catalogue mitigation patches Log4Shell or "
  "Samba, so this becomes the residual risk (Section 7.5). The model also shows a mitigating fact: server-lan has no "
  "egress to the internet, so the usual JNDI callback to an attacker server would have to use an internal host.")
P("<b>(5) Spoofing on the jump host H26 (MC2 + CVE-2018-15473) and abuse of its credential flows.</b> SSH password "
  "authentication without lockout is reachable from all of corp-lan; the OpenSSH user-enumeration bug removes the "
  "username guessing (attack complexity drops from High to Low). Whoever logs in inherits T1 (SSH key to the backup "
  "server) and T2 (SSH key to the customer DB), and from H18 the backup-agent credentials T3 reach the finance DB. "
  f"This is the highest-risk route to G3 (payroll) for the insider ({g3['max_risk_path']}, MTAO {g3['min_mtao']}). "
  "The management plane trusts its own keys by design; a €500 configuration change (M17) removes the entry point.")

# ------------------------------------------------------------------ 5 Task 3
P("5. Task 3 – Mapping to attack libraries", H1)
owner(AM, KG)
P("The chain is CVE → CWE → CAPEC → ATT&amp;CK technique → tactic, built only from cross-references contained in the "
  "data. Hop 1 uses the CWE asserted by NVD; when NVD only says NVD-CWE-noinfo/Other, the CNA's CWE in the same "
  "record and then the CWE published in CISA KEV are used. Hop 2 uses CAPEC's own Related Weaknesses; CWEs that "
  "relate to more than ten CAPECs (CWE-20, CWE-200) are pillar/class-level and were excluded as too unspecific. "
  "Hop 3 uses CAPEC's taxonomy mappings to ATT&amp;CK, resolved in ATT&amp;CK 20.1 (revoked techniques follow their "
  "revoked-by relationship). Hop 4 takes the tactics from the technique's kill-chain phases. When the primary chain "
  "yields no technique, the <b>alternative chain</b> is the CTID Mappings Explorer KEV→ATT&amp;CK dataset (exploitation "
  "technique, primary and secondary impact). Non-CVE weaknesses (MC1, MC2, T1–T9) enter at hop 2 with an "
  "analyst-assigned CWE/CAPEC documented in the configuration (e.g. MC2 → CWE-307 → CAPEC-49 → T1110.001).")
mp, ma, mu = mapsum["mapped_primary"], mapsum["mapped_alternative"], mapsum["unmapped"]
table([["Outcome (22 unique CVEs)", "Count", "%", "CVEs"],
       ["Mapped, primary chain", mp["count"], mp["pct"], ", ".join(mp["cves"])],
       ["Mapped, alternative chain (CTID)", ma["count"], ma["pct"], ", ".join(ma["cves"])],
       ["Total mapped", mapsum["mapped_total"]["count"], mapsum["mapped_total"]["pct"], ""],
       ["Unmapped (explicit)", mu["count"], mu["pct"], ", ".join(mu["cves"])]], [4.2, 1.3, 1.2, 9.3])
table([["Unmapped CVE", "Where the chain breaks", "Analyst suggestion (not counted)"]] +
      [[c, e, mu["analyst_suggestion_not_counted"][c]] for c, e in mu["cves"].items()], [2.6, 8.0, 5.4])
pe = mapsum["parent_ascension_experiment"]
P(f"<b>Why the coverage is only {mapsum['mapped_total']['pct']}%.</b> Hop 1 is strong (NVD gives a specific CWE for "
  f"{mapsum['hop1_sources'].get('NVD', 0)} CVEs; KEV fills 3 of the remaining 4). The losses are at hops 2 and 3: "
  "memory-safety and race-condition CWEs (CWE-193, CWE-362, CWE-416, CWE-665, CWE-787) have no or only abstract CAPECs, "
  "and only 177 of the 559 active CAPEC 3.9 attack patterns (615 STIX objects including deprecated ones) carry an ATT&amp;CK mapping. Following CAPEC's ChildOf hierarchy was tested "
  f"and <b>rejected</b>: it raises the primary coverage from {pe['parent_depth_0']['primary_mapped']} to "
  f"{pe['parent_depth_2']['primary_mapped']} CVEs, but the new links are off-topic (path traversal mapped to "
  "T1027 Obfuscated Files, SSRF mapped to T1548) and agreement with the independent CTID mapping does not improve "
  f"({pe['parent_depth_2']['agree_with_ctid']} of {pe['parent_depth_2']['comparable_with_ctid']} comparable CVEs). "
  "Even without parents the primary chain agrees with CTID for only "
  f"{pe['parent_depth_0']['agree_with_ctid']} of {pe['parent_depth_0']['comparable_with_ctid']} comparable CVEs: "
  "CWE-level links describe the <i>class</i> of bug, not how it is exploited (CAPEC-35 maps the GitLab and Spring RCEs "
  "to obfuscation techniques). Weakness-based mapping is fit for coverage statistics; detection engineering should "
  "prefer exploit-level mappings such as CTID.")
P("<b>STRIDE tag rule.</b> A tactic is the adversary's objective, so each technique is tagged with the STRIDE "
  "category whose violated property is that objective: reconnaissance, discovery, collection, exfiltration → I; "
  "initial access, execution, privilege escalation, lateral movement, command and control → E (operating with "
  "authority the attacker was never granted); persistence → T; stealth → R; defense impairment → T and R; credential "
  "access → I and S; impact → D or T from the technique's own impact type (Availability/Integrity); resource "
  "development → none (it happens on adversary infrastructure). Techniques that authenticate with stolen or guessed "
  "identities (T1078, T1110, T1550, T1556, T1134, T1557, T1021, T1133) additionally receive S. ATT&amp;CK 20.1 splits "
  "the old Defense Evasion tactic into Stealth and Defense Impairment, which makes the R/T distinction explicit. "
  "This is consistent with the handout's comparison of CAPEC and STRIDE (A8): CAPEC describes attack patterns, "
  "STRIDE the property they violate.")
fig("attack_tactic_heatmap.png", 17, f"Figure 5 – ATT&CK tactic heatmap: distinct techniques per zone and tactic "
                                     f"({mapsum['distinct_techniques']} distinct techniques overall).")
P("The network weighs on initial access, persistence, privilege escalation, credential access and lateral "
  "movement, with the db-zone concentrating credential-access and lateral-movement techniques (trust relations and "
  "the MySQL authentication bypass). Exfiltration and reconnaissance are empty because no mapped weakness enables "
  "them directly; they remain possible after compromise, which shows that a vulnerability-driven heatmap measures "
  "attack surface, not attacker behaviour.")

# ------------------------------------------------------------------ 6 Task 4
P("6. Task 4 – Attack graph and path risk", H1)
owner(TD, AM)
P("6.1 Model: MultiGraph with NetSPA-style credentials", H2)
P("We implemented the <b>MultiGraph</b> model of the handout (B3.3.4.1): nodes are couples ⟨privilege, host⟩ with "
  "privileges guest &lt; user &lt; root, plus the attacker's entry node; each edge is one vulnerability exploit, "
  "misconfiguration or trust relation that moves the attacker from a precondition on the source to a postcondition "
  "on the target, and multiple edges between the same nodes are kept. As in NetSPA, <b>credentials</b> unite attacker "
  "states and vulnerabilities: stealing the VPN credentials on H04 enables PR:L exploits later on the same path. "
  "Reachability comes from the firewall matrix of Task 1; a host is used as a pivot only when the attacker holds at "
  "least user on it.")
P("<b>Pre- and post-conditions</b> use the CVSS-based functions of the handout (B3.3.3.2). preCondition(AV, PR) "
  "gives the reachability (REMOTE, ADJACENT, LOCAL HOST ACCESS, PHYSICAL) and the required privilege (PR:N none, "
  "PR:L user, PR:H root); for a network vector, a required user privilege is satisfied by a valid domain credential "
  "on a domain-joined host. postCondition(S, C, I, A) gives NONE if max(C, I, A) = N, USER if it is L, USER if it is "
  "H with S:U, ROOT if it is H with S:C; for the CVSS v2-only CVE-2012-2122 the v2 function is used (max of C, I, A: "
  "P → USER). The handout notes that this abstraction has a high degree of approximation, and two cases in this "
  "network contradict the CVE descriptions, so we refined them explicitly:")
B("<b>R-LPE</b>: AV:L, PR:L and I:H → ROOT. A local privilege escalation is by definition the move from user to "
  "root; the course function would give USER (S:U) and make G1 unreachable even though Dirty COW is described as a "
  "root exploit. The handout's own exam solution maps the local CVE-2015-0078 to Root(M4).")
B("<b>R-DISCLOSURE</b>: confidentiality-only impact (I:N, A:N) → GUEST, as in the handout's Heartbleed example "
  "(exploit → Guest(M4)). A file read gives no foothold to launch further network attacks.")
rows6 = [["CVE (host)", "Vector used", "λ", "preCondition", "Course", "Applied", "Rule"]]
seen6 = set()
for h in net["network"]["hosts"]:
    for v in h["vulnerabilities"]:
        info = model.cve[v["cve"]]
        if v["cve"] in seen6:
            continue
        seen6.add(v["cve"])
        reach_, req = pre_condition(info.vec)
        post, rule = post_condition(info.vec)
        hs = " ".join(x["id"] for x in net["network"]["hosts"] for y in x["vulnerabilities"] if y["cve"] == v["cve"])
        rows6.append([f"{v['cve']} ({hs})", info.vector.replace("CVSS:3.1/", "").replace("CVSS:3.0/", ""),
                      f"{info.vec.lam:.3f}", f"{reach_.split('_')[0].lower()}, {PRIV_NAME[req]}",
                      PRIV_NAME[post_condition_course(info.vec)], PRIV_NAME[post],
                      rule + (" (recon only)" if v["cve"] in prm["recon_only_cves"] else "")])
table(rows6, [3.0, 5.6, 1.1, 2.2, 1.4, 1.5, 2.4])
P("Table: pre/post-conditions of every CVE (λ = AV·AC·PR·UI, or AV·AC·Au for v2; Course = postCondition of the handout, Applied = after the refinements). CVE-2018-15473 gives guest on the "
  "jump host and nothing more there; it is modelled as the enabler that lowers the attack complexity of MC2.", CAP)
nc = prm["non_cve_steps"]
table([["Non-CVE step", "Analyst vector", "λ", "Justification"]] +
      [[k, v["vector"].replace("CVSS:3.1/", "") + ("<br/>with recon: " + v["vector_with_recon"].replace("CVSS:3.1/", "")
                                                  if v.get("vector_with_recon") else ""),
        f"{Vector.parse(v['vector']).lam:.3f}", v["why"]]
       for k, v in nc.items()], [3.4, 5.4, 1.0, 6.2])
P("Table: the misconfigurations and trust relations have no CVE, so each received a CVSS v3.1 vector assigned by the "
  "analyst; their privilege post-condition is the one declared in the input (\"grants\").", CAP)
P("6.2 Risk of a path (handout B3.6)", H2)
P("An attack path is treated as a Markov chain: the sojourn rate of step k is λ<sub>k</sub> = AV·AC·PR·UI (CVSS v3, "
  "FIRST weights) or AV·AC·Au (v2); <b>MTAO</b> = Σ<sub>k</sub> 1/λ<sub>k</sub>; <b>Likelihood</b> = −20·log<sub>10</sub>"
  "((MTAO − MTAO<sub>min</sub>)/MTAO) with MTAO<sub>min</sub> = 1 as in the handout; <b>Impact</b> = C<sub>n</sub> + "
  "I<sub>n</sub> + A<sub>n</sub> of the last step n (CVSS v3.1 weights H 0.56, L 0.22; v2 weights for the v2 vector); "
  "<b>Risk</b> = Likelihood · Impact, and the target risk is risk(s, t) = max<sub>i</sub> risk(AP<sub>i</sub>). The test "
  "suite reproduces the handout's worked example (λ = 0.09 and 0.34 → MTAO 14.04, Likelihood 0.64, Risk 2.88 with "
  "Impact 4.5). EDR (M14, \"x2 mean time to attack\") halves every λ, i.e. doubles the MTAO; the IDS (M18) is "
  "detect-only and changes nothing, as the input states.")
P("Because MTAO<sub>min</sub> = 1 lies below the smallest MTAO that CVSS v3 weights allow (one AV:N/AC:L/PR:N/UI:N "
  "step has λ = 0.473, MTAO = 2.115), one-step paths reach Likelihood 5.56, above the handout's indicative range "
  "[0.05, 2.5]. The formula still ranks paths correctly (shorter and easier paths are riskier), and the sensitivity "
  "run in Section 7.6 shows that the selected mitigations do not depend on this constant.")
P("6.3 Path enumeration, scalability and results", H2)
P(f"For each scenario and goal all paths are enumerated using the scalability measures listed in the handout "
  f"(B3.4.3): <b>monotonicity</b> (the privilege held on a host never decreases and a host is revisited only to raise "
  f"it), <b>cycle-free</b> paths, and a <b>maximum length</b> of {prm['max_path_length']} that is never reached (the "
  f"longest path has {max(x['max_length'] for x in per)} steps). The result is therefore exhaustive: "
  f"<b>{sum(x['paths'] for x in per):,} paths in {summ['total_enumeration_time_s']} s</b>. A further option, "
  "<b>metric-based pruning</b> (\"expanding the path only in the direction in which the chosen metric grows\"), drops a "
  "partial path when an earlier state reaches the same state directly with no greater MTAO, no credential gained in "
  "between and, at the goal, no lower impact: it keeps "
  f"{sum(x['non_dominated_paths'] for x in per)} paths and never removes the maximum-risk one. The goal risk is "
  "checked at every run against an independent Dijkstra search over (state, credentials) that maximises "
  "Likelihood·Impact over the last edge.")
table([["Scenario", "Goal", "Paths", "After pruning", "Time (ms)", "Min MTAO", "Goal risk", "Maximum-risk path"]] +
      [[x["scenario"], f"{x['goal']} ({x['goal_host']})", x["paths"], x["non_dominated_paths"],
        round(1000 * x["time_s"], 1), x["min_mtao"], x["goal_risk"], x["max_risk_path"]] for x in per],
      [2.0, 1.6, 1.1, 1.5, 1.3, 1.3, 1.3, 5.9])
top10 = paths[:10]
table([["#", "Scenario / goal", "MTAO", "Likelihood", "Impact", "Risk", "Path"]] +
      [[r["rank"], f"{r['scenario']}/{r['goal']}", r["mtao"], r["likelihood"], r["impact"], r["risk"],
        r["path"].replace("internet=attacker", "internet")] for r in top10], [0.6, 1.7, 1.1, 2.0, 1.3, 1.2, 8.1])
P("Table: the ten highest-risk paths. One-step paths dominate: the phished insider reaches the domain controller "
  "(Zerologon) and GitLab (CVE-2021-22205, S:C → root) directly from corp-lan.", CAP)
_PI.open(os.path.join(OUT, "attack_graph.png")).rotate(90, expand=True).save(os.path.join(OUT, "_ag_rot.png"))
_PI.open(os.path.join(OUT, "attack_graph_distinct_goals.png")).rotate(90, expand=True).save(
    os.path.join(OUT, "_ag2_rot.png"))
fig("_ag_rot.png", 17.5, "Figure 6 – Attack graph (24 states, 80 edges) with the top three paths highlighted. Rotated; "
                         "full resolution in output/attack_graph.png.", max_h_cm=24.5)
fig("_ag2_rot.png", 17.5, "Figure 7 – Same graph, highlighting the highest-risk path of three distinct goals.",
    max_h_cm=24.5)

# ------------------------------------------------------------------ 7 Task 5
P("7. Task 5 – Mitigation selection: what should we do about it?", H1)
owner(TD + " (7.1–7.4), " + KG + " (7.5), " + AM + " (7.6)", KG + " (7.1–7.4, 7.6), " + TD + " (7.5)")
P("7.1 Problem and methods", H2)
P("MITIGATE applies any subset of mitigations (patches remove vulnerability instances, blocked flows override "
  "firewall allows, removed trusts and fixed misconfigurations delete edges, EDR halves every λ) and recomputes the "
  "graph. The objective is the <b>total residual risk</b>, the sum over both scenarios and all six goals of "
  "risk(s, t), subject to the budget: 30% = €74,010 and 60% = €148,020 of €246,700. Two methods are compared:")
B("<b>Greedy baseline</b>: repeatedly add the affordable mitigation with the highest marginal risk reduction per "
  "euro; stop when none reduces risk.")
B("<b>Exact search over a pruned set</b>: a mitigation is pruned when its element lies on no attack path and it "
  "does not change λ; since removing elements never creates paths, it has zero effect in every combination. "
  f"Pruned: {', '.join(mrep['pruned_no_effect'])}. All subsets of the remaining {len(mrep['candidates'])} within "
  "budget are evaluated and ties are broken by lower cost. An ILP (PuLP with HiGHS) that maximises the "
  "criticality-weighted number of goals whose every path is cut serves as an independent cross-check.")
P("The pruned mitigations are informative: M04 (vsftpd) protects a host with no onward route; M08 (Linux local "
  "privilege escalations) targets H09, H11 and H25, which are unreachable, and H21, where G3 only needs user; M16 "
  "targets a printer that no rule exposes; M18 only detects. In the model they buy no risk reduction, which does not "
  "make them worthless (Section 7.5).")
table([["Budget", "Method", "Selection", "Cost", "Total risk", "Subsets / time"],
       ["30% (€74,010)", "Greedy", " + ".join(b30["greedy"]["selection"]), eur(b30["greedy"]["cost"]),
        b30["greedy"]["total_risk"], "–"],
       ["30%", "Exact", " + ".join(b30["exact"]["selection"]), eur(b30["exact"]["cost"]), b30["exact"]["total_risk"],
        f"{b30['exact']['subsets_evaluated']:,} / {b30['exact']['time_s']} s"],
       ["30%", "ILP path cover", " + ".join(b30["ilp_path_cover_crosscheck"]["selection"]), "", "", ""],
       ["60% (€148,020)", "Greedy", " + ".join(b60["greedy"]["selection"]), eur(b60["greedy"]["cost"]),
        b60["greedy"]["total_risk"], "–"],
       ["60%", "Exact", " + ".join(b60["exact"]["selection"]), eur(b60["exact"]["cost"]), b60["exact"]["total_risk"],
        f"{b60['exact']['subsets_evaluated']:,} / {b60['exact']['time_s']} s"],
       ["60%", "ILP path cover", " + ".join(b60["ilp_path_cover_crosscheck"]["selection"]), "", "", ""]],
      [2.4, 2.2, 5.6, 1.6, 1.7, 2.5])
tr = b30["greedy"]["trace"]
sm = mrep["single_mitigation_effect"]
same = sorted(b30["greedy"]["selection"]) == sorted(b30["exact"]["selection"]) and \
    sorted(b60["greedy"]["selection"]) == sorted(b60["exact"]["selection"])
P(("At both budgets greedy finds the exact optimum here. " if same else
   "Greedy and the exact optimum differ (see table). ") +
  f"The trace shows why this is not guaranteed: mitigations are <b>complementary</b>. Alone, M07 (Zerologon) reduces "
  f"total risk by {sm['M07']['risk_reduction']}, but after M17 its marginal gain is {tr[1]['gain']}; alone, M11 "
  f"(segmentation, €30,000) reduces it by {sm['M11']['risk_reduction']}, but as the last pick it removes "
  f"{tr[-1]['gain']}, because by then it cuts the only remaining routes. A ranking by stand-alone risk reduction "
  f"would instead start with EDR (M14, {sm['M14']['risk_reduction']} risk points alone, the largest single effect) "
  "and spend €45,000 on slowing paths that two cheap patches remove. The exact plan at 30% "
  f"({eur(b30['exact']['cost'])}) closes eleven of the twelve scenario/goal pairs; at 60% the only further gain "
  f"available is EDR, which halves the risk of the last surviving path ({b30['exact']['total_risk']} → "
  f"{b60['exact']['total_risk']}).")
P("7.2 Before and after", H2)
gl = [g["id"] for g in net["goals"]]
table([["Plan", "Cost", "Total risk", "Paths"] + [f"{g} risk / paths" for g in gl]] +
      [[p["plan"], eur(p["cost"]), p["total_risk"], p["surviving_paths"]] +
       [f"{p[g + '_risk']} / {p[g + '_paths']}" for g in gl] for p in plan],
      [2.1, 1.5, 1.4, 1.1] + [1.65] * 6)
rp = csvrows(os.path.join("residual_60", "attack_paths.csv"))
P("Goal risk is the maximum over both scenarios; paths are summed over both scenarios. The path that survives every "
  f"plan is {rp[0]['path'].replace('internet=attacker', 'internet')} (G6, audit-log integrity).", CAP)
P("7.3 Critical element", H2)
crit = csvrows("critical_elements.csv")
c0 = crit[0]
s0 = singles[c0["element"]]
P(f"The critical vulnerability is <b>{c0['element']}</b> (Zerologon on the DC): it lies on "
  f"{int(c0['paths_containing']):,} of {mrep['critical']['total_paths']:,} paths ({c0['pct_of_paths']}%) and removing "
  f"it alone gives the largest risk reduction of any single vulnerability ({s0['risk_reduction']}), for "
  f"{eur(mit['M07']['cost'])}. The critical network link is internet→H04:443 (the VPN "
  f"portal), on {mrep['critical']['top_links'][0][1]:,} paths. Zerologon matters beyond G2 because domain admin "
  "feeds T8, the alternative route into the management plane.")
table([["Element", "CVSS", "Paths broken", "%", "Risk reduction", "Catalogue mitigation"]] +
      [[r["element"], r["cvss"], r["paths_broken"], r["paths_broken_pct"], r["risk_reduction"], r["covered_by"]]
       for r in single[:15]], [4.2, 1.2, 2.0, 1.2, 2.4, 3.0])
P("Table: effect of removing each vulnerability instance alone (all 24 in output/single_patch_effect.csv).", CAP)
P("7.4 Why patching the highest-CVSS vulnerability is not necessarily best", H2)
tens = sorted([r for r in single if float(r["cvss"]) == 10.0], key=lambda r: -float(r["risk_reduction"]))
pul, dc, mys = singles["CVE-2019-11510@H04"], singles["CVE-2016-5195@H20"], singles["CVE-2012-2122@H20"]
P(f"Four CVEs share the top score of 10.0 and their effect differs by an order of magnitude: removing them alone "
  "reduces total risk by " + ", ".join(f"{r['risk_reduction']} ({r['element']}, {r['covered_by']})" for r in tens) +
  f". Pulse Secure lies on {pul['paths_broken_pct']}% of all paths, yet its removal changes little because ProxyLogon "
  "and the insider foothold give equivalent routes. GitLab and Log4Shell would be very valuable, but the catalogue "
  f"has no mitigation for them. Dirty COW scores only 7.0 but its removal ({dc['risk_reduction']}) beats Pulse, "
  f"because every G1 path ends with it; the MySQL bypass (5.1) sits on {mys['paths_broken_pct']}% of paths. CVSS "
  "measures a flaw in isolation; risk depends on <b>position</b> (reachability, which goal it guards, whether "
  "alternatives exist), <b>complementarity</b> with other controls and <b>cost</b> (M07 costs €3,000, M05 €25,000). "
  "Patching by CVSS rank would also spend money on Spring4Shell and Drupalgeddon2 (9.8), which are unreachable — "
  "the handout's takeaway that \"severity alone does not measure real risk\".")
P("7.5 Residual risk and treatment", H2)
rs = [r for r in threats if r["residual_after_60pct_plan"].startswith("yes")]
P(f"After the 60% plan, {len(rs)} of {len(threats)} threats remain feasible (column residual_after_60pct_plan). They "
  "concentrate on elements that the catalogue does not address or that the goals do not cover. Treatments use the "
  "four options of the handout (A3.5.5): reduction, retention (acceptance), avoidance and sharing (transfer).")
table([["Residual threat (Task 2)", "Why it survives", "Treatment"],
       ["H19 log server / audit-logs (T, R, I, D, E), flow F10, and H14 file server (Samba)",
        f"no catalogue mitigation for CVE-2021-44228 or CVE-2017-7494; G6 risk {b60['exact']['total_risk']} with EDR",
        "<b>Reduction</b>: upgrade Logstash/Log4j and Samba outside the catalogue (low cost, same patch cycle); "
        "until then restrict 5044 to the known log shippers and keep server-lan egress closed."],
       ["H03 mail gateway and mailboxes (T, I, D, E)", "ProxyLogon left unpatched: once Zerologon is fixed it leads "
        "to no goal, so the optimiser drops it, but mailboxes are not a modelled goal",
        "<b>Reduction</b>: add M02 (€9,000), which fits the remaining €55,520 of the 60% budget."],
       ["H05 FTP and partner files (S, T, I, D, E)", "vsftpd backdoor, dead end for the goals",
        "<b>Avoidance</b>: retire FTP (M04, €3,000)."],
       ["H10 phished HR workstation (T, I, D)", "the S2 foothold is assumed, not prevented",
        "<b>Reduction</b> (phishing awareness, PrintNightmare spooler hardening) and <b>retention</b> of the remainder."],
       ["DoS on internet-facing services (H01, H02, H04, H06, H15; flows F1, F8, F9, F11–F13)",
        "volumetric flooding needs no vulnerability", "<b>Sharing</b>: DDoS protection service or cyber insurance; "
        "retention for the low-criticality DNS."]], [4.4, 5.4, 6.2])
if sens:
    base_s = sens[next(iter(sens))]
    rec = base_s.get("recommended_plan", {})
    a1 = next(((k, v) for k, v in sens.items() if k.startswith("A1")), None)
    P(f"<b>Recommended plan.</b> The exact 60% selection (€92,500) plus four controls that the goal-based optimum "
      "undervalues: M02 (€9,000, mailbox confidentiality), M04 (€3,000, retire FTP), M16 (€200, printer hygiene) and "
      "M09 (€15,000, MySQL and kernel upgrade on H20). M09 is included because Dirty COW is the last step of every G1 "
      "path and because it keeps G1 closed if assumption A1 turns out to be wrong (Section 7.6). Total "
      f"{eur(rec.get('cost', 119700))} ({100 * rec.get('cost', 119700) / 246700:.1f}% of the catalogue, within the 60% "
      f"budget), leaving {eur(148020 - rec.get('cost', 119700))} for the out-of-catalogue Log4j, Samba and GitLab "
      "upgrades. If only 30% is available, the €47,500 exact plan is the right first step: it removes every "
      "modelled path to G1–G5.")
    P("7.6 Robustness of the conclusions", H2)
    rowsS = [["Variant", "Paths", "Baseline risk", "Exact 30% (cost / risk)", "Exact 60% (cost / risk)"]]
    for k, v in sens.items():
        if k.startswith("A1"):
            continue
        rowsS.append([k, v["paths"], v["baseline_risk"],
                      f"{' '.join(v['exact_30']['selection'])} ({eur(v['exact_30']['cost'])} / {v['exact_30']['risk']})",
                      f"{' '.join(v['exact_60']['selection'])} ({eur(v['exact_60']['cost'])} / {v['exact_60']['risk']})"])
    table(rowsS, [3.8, 1.1, 1.5, 4.8, 4.8])
    stable = all(v["exact_30"]["selection"] == base_s["exact_30"]["selection"] and
                 v["exact_60"]["selection"] == base_s["exact_60"]["selection"]
                 for k, v in sens.items() if not k.startswith("A1"))
    P(("Changing the impact weights to the values of the handout's example, MTAO<sub>min</sub>, or the difficulty "
       "assigned to credential reuse changes the risk values but not a single selected mitigation: the plans are "
       "driven by the structure of the graph." if stable else
       "Some parameter variants change the selected plan; see the table."), CAP)
    if a1:
        v = a1[1]
        o30, o60 = v["optimum_30_under_A1_relaxed"], v["optimum_60_under_A1_relaxed"]
        P(f"<b>Assumption A1 is the decision-relevant one.</b> If intra-zone traffic is in fact unfiltered (flat "
          f"VLANs), the plans chosen under A1 leave {', '.join(v['exact_30']['open_goals'])} open (total risk "
          f"{v['exact_30']['risk']} at 30% and {v['exact_60']['risk']} at 60%), because a foothold on the Samba file "
          "server can then reach GitLab and the app server inside server-lan. The optimum under the relaxed "
          f"assumption is {' + '.join(o30['selection'])} ({eur(o30['cost'])}, risk {o30['risk']}) at 30% and "
          f"{' + '.join(o60['selection'])} ({eur(o60['cost'])}, risk {o60['risk']}) at 60%. The recommended plan gives "
          f"{rec.get('risk')} under A1 and {v['recommended_plan']['risk']} under the relaxed assumption (open: "
          f"{', '.join(v['recommended_plan']['open_goals'])}). The first governance action is therefore cheap: "
          "<b>verify the intra-zone filtering</b> with the network team before committing the budget.")

# ------------------------------------------------------------------ 9 limitations
P("8. Limitations", H1)
owner(AM, VG)
B("Privileges come from CVSS vectors, as in the handout, with two documented refinements (R-LPE, R-DISCLOSURE). "
  "Real exploits can give more (EternalBlue gives SYSTEM, NVD scores it PR:L and S:U) or less (CVE-2012-2122 works "
  "only on some platforms). Using the published data keeps the model auditable.")
B("Likelihood exceeds the handout's indicative range for very short paths because MTAO<sub>min</sub> = 1 is below the "
  "minimum MTAO allowed by CVSS v3 weights; Impact uses FIRST weights, while the handout example uses 1.5 per "
  "dimension. Both choices were tested in Section 7.6 and do not change the plan.")
B("Detection is not modelled, so the IDS (M18) is worth zero here although it would shorten the attacker's dwell "
  "time.")
B("Only network-level reachability is modelled (plus the documented reverse-proxy route); phishing, supply-chain "
  "and physical vectors appear only through scenario S2.")
B("Goals G4–G6 are the group's additions and they change the answer (Section 3.4); the goal owners must confirm "
  "them.")
B("CAPEC 3.9 dates from 2023 and its ATT&amp;CK links reference older technique IDs; they were resolved against "
  "ATT&amp;CK 20.1, but some are deprecated or semantically weak.")
# ------------------------------------------------------------------ 8 four questions
P("9. The four questions (final section)", H1)
P(f"<b>What are we building?</b> <i>({VG})</i> A mid-size retailer's network of 27 hosts in seven zones: an "
  "internet-facing DMZ (web shop, mail, VPN, DNS, FTP, reverse proxy), a corporate LAN, a server LAN with the domain "
  "controller and business services, an isolated development LAN, a database zone with customer, finance and HR "
  "data, and a management zone. The business depends on six security goals: confidentiality of customer PII and "
  "finance data, integrity of the domain, of source code and of audit logs, and availability of backups (Section 3).")
P(f"<b>What can go wrong?</b> <i>({KG})</i> {len(threats)} feasible STRIDE threats and "
  f"{sum(x['paths'] for x in per):,} multi-step attack paths. Every goal is reachable by both the external attacker "
  "and the phished insider. The weaknesses are structural more than numerical: an unrestricted VPN pool, a "
  "DMZ→database flow, a mail gateway allowed to talk to the DC, credentials and keys that chain the management plane "
  "to the data, and a flat log pipeline inside server-lan. Zerologon is on "
  f"{float(c0['pct_of_paths']):.0f}% of the paths; the insider needs one step to own the domain or GitLab.")
P(f"<b>What should we do about it?</b> <i>({TD})</i> Disable SSH password login on the jump host (€500) and patch "
  "Zerologon (€3,000) first; then the perimeter entry points (Pulse Secure, Confluence/Grafana, Apache) and the "
  "segmentation of corp-lan from the server applications. With €47,500 (19% of the catalogue) every path to G1–G5 "
  "is cut; the recommended plan adds EDR, M02, M04, M16 and M09, and leaves the Samba→Log4Shell route to the audit "
  "logs, to be closed by upgrades outside the catalogue. Before spending, verify that intra-zone traffic is really "
  "filtered (A1).")
P(f"<b>Did we do a good job?</b> <i>({AM})</i> Partly verified: (i) the input is validated and every assumption is "
  f"explicit; (ii) the {N_TESTS} sanity tests pass, including the reproduction of the handout's risk example and of its "
  "pre/post-condition functions, rejection of malformed input, known paths found, unreachable hosts absent, "
  "mitigations never increasing risk, EDR doubling MTAO, IDS changing nothing, enumeration equal to the exact "
  "search; (iii) the exact optimum is confirmed by the ILP and coincides with greedy; (iv) the plans do not change "
  "with the risk parameters, but they do depend on assumption A1, which the sensitivity run exposed and the "
  f"recommended plan hedges. The weak points are the mapping (only {mapsum['mapped_total']['pct']}% of CVEs map "
  "through the data, with low agreement between the CAPEC chain and CTID), the two refinements we had to add to "
  "the handout's privilege functions, and the controls (M02, M08, M18) that look useless to a goal-based model. "
  "They are documented in Section 8 rather than tuned away.")



def footer(c, d):
    c.saveState()
    c.setFont("DV", 7.5)
    c.setFillColor(colors.HexColor("#666666"))
    c.drawString(1.6 * cm, 1.0 * cm, "Security Governance – HW3 Automated Threat Modeling")
    c.drawRightString(A4[0] - 1.6 * cm, 1.0 * cm, f"page {d.page}")
    c.restoreState()


doc = SimpleDocTemplate(os.path.join(OUT, "HW3_report.pdf"), pagesize=A4, leftMargin=1.6 * cm,
                        rightMargin=1.6 * cm, topMargin=1.5 * cm, bottomMargin=1.6 * cm,
                        title="HW3 Automated Threat Modeling - ACME Retail", author="V. Galluzzi, K. Gjinollari, A. Maone, T. Dionisi")
doc.build(story, onFirstPage=footer, onLaterPages=footer)
for _tmp in ("_dfd_level1_rot.png", "_ag_rot.png", "_ag2_rot.png"):   # rotated copies used only inside the PDF
    if os.path.exists(os.path.join(OUT, _tmp)):
        os.remove(os.path.join(OUT, _tmp))
print("ok")
