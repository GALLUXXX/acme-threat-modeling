#!/usr/bin/env python3
"""Download and pin the external data sources into data/raw/.

Sources (versions used in the report):
  * MITRE ATT&CK Enterprise 20.1 STIX bundle  - github.com/mitre-attack/attack-stix-data (commit a8db2f5)
  * MITRE CAPEC 3.9 STIX bundle (latest CAPEC release) - github.com/mitre/cti (capec/2.1/stix-capec.json)
  * NVD CVE records (API 2.0 JSON schema)     - NVD API, or the fkie-cad/nvd-json-data-feeds mirror
  * CISA Known Exploited Vulnerabilities      - github.com/cisagov/kev-data
  * CTID Mappings Explorer KEV -> ATT&CK      - github.com/center-for-threat-informed-defense/mappings-explorer

Usage: python script/fetch_data.py [--nvd-api]   (--nvd-api queries services.nvd.nist.gov directly)
After downloading, data/sources.sha256 is checked; a mismatch means the upstream file changed
and the report numbers may differ.
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
FILES = {
    "enterprise-attack-20.1.json":
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack/enterprise-attack-20.1.json",
    "stix-capec.json":
        "https://raw.githubusercontent.com/mitre/cti/e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07/capec/2.1/stix-capec.json",
    "kev.json": "https://raw.githubusercontent.com/cisagov/kev-data/95d8a491b664e83433f42c1dbbec173a53182d21/known_exploited_vulnerabilities.json",
    "ctid_kev_attack.json":
        "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/"
        "69c2e8e00661c965a757d59428b7cf2de5a74523/mappings/kev/attack-16.1/kev-07.28.2025/enterprise/"
        "kev-07.28.2025_attack-16.1-enterprise.json",
}
NVD_MIRROR = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/fec51af30e7aa0a0b7736a57cc0b6be4189d3d05"


def get(url, dst):
    print(f"GET {url}")
    with urllib.request.urlopen(url, timeout=120) as r, open(dst, "wb") as f:
        f.write(r.read())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nvd-api", action="store_true")
    a = ap.parse_args()
    os.makedirs(os.path.join(RAW, "nvd"), exist_ok=True)
    for name, url in FILES.items():
        dst = os.path.join(RAW, name)
        if not os.path.exists(dst):
            get(url, dst)
    with open(os.path.join(ROOT, "data", "network.json")) as f:
        net = json.load(f)
    cves = sorted({v["cve"] for h in net["network"]["hosts"] for v in h["vulnerabilities"]})
    for c in cves:
        dst = os.path.join(RAW, "nvd", f"{c}.json")
        if os.path.exists(dst):
            continue
        if a.nvd_api:
            with urllib.request.urlopen(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={c}", timeout=60) as r:
                rec = json.load(r)["vulnerabilities"][0]["cve"]
            with open(dst, "w") as f:
                json.dump(rec, f, indent=1)
            time.sleep(6)  # public API rate limit
        else:
            y, n = c.split("-")[1], c.split("-")[2]
            get(f"{NVD_MIRROR}/CVE-{y}/CVE-{y}-{n[:-2]}xx/{c}.json", dst)
    ok = True
    with open(os.path.join(ROOT, "data", "sources.sha256")) as f:
        for line in f:
            h, name = line.split()
            with open(os.path.join(RAW, name), "rb") as g:
                if hashlib.sha256(g.read()).hexdigest() != h:
                    print(f"WARNING {name}: checksum differs from the pinned version")
                    ok = False
    print("all sources present" + ("" if ok else " (with checksum differences)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
