"""Generate the small, made-up datasets in data/.

Everything here is fictitious. CVE IDs use the year 2099 so they can never be
confused with real advisories. The script is seeded, so re-running it gives
exactly the same files.

Run:  python scripts/make_data.py
"""
from __future__ import annotations

import csv
import random
from pathlib import Path

SEED = 7
OUT = Path(__file__).resolve().parent.parent / "data"

SITES = ["BHM", "LYO", "MTY", "SUZ", "CLE"]

# (role, asset_class, exposure_zone, criticality, business_service, how many)
ASSET_PROFILES = [
    ("WEB", "IT", "Internet-facing", 4, "Customer order portal", 4),
    ("VPN", "IT", "Internet-facing", 4, "Remote access", 3),
    ("MAIL", "IT", "Internet-facing", 3, "Email", 2),
    ("WEB", "IT", "Internet-facing", 2, "Marketing website", 3),
    ("ERP", "IT", "Production IT", 4, "ERP and finance", 3),
    ("MES", "IT", "Production IT", 4, "Manufacturing execution", 5),
    ("DB", "IT", "Production IT", 3, "Engineering data", 4),
    ("APP", "IT", "Corporate IT", 2, "HR and payroll", 3),
    ("FS", "IT", "Corporate IT", 2, "File shares", 5),
    ("WKS", "IT", "Corporate IT", 1, "Office workstations", 14),
    ("LAB", "IT", "Corporate IT", 1, "Test and training lab", 6),
    ("PLC", "OT", "OT bridged to IT", 4, "Plant line control", 5),
    ("HMI", "OT", "OT bridged to IT", 3, "Plant line control", 4),
    ("HIS", "OT", "OT bridged to IT", 3, "Plant historian", 3),
    ("PLC", "OT", "Isolated OT", 4, "Plant line control", 6),
    ("RBT", "OT", "Isolated OT", 3, "Robotic assembly", 4),
    ("HMI", "OT", "Isolated OT", 2, "Plant line control", 4),
]

# (product, applies_to, cvss range, epss range, kev, how many)
#   "loud"      - top CVSS, almost never exploited: fills a CVSS-sorted queue
#   "exploited" - mid/high CVSS but known exploited and high EPSS
#   "ordinary"  - the long tail
CVE_GROUPS = [
    ("loud", "IT", (9.0, 10.0), (0.0005, 0.03), False, 9),
    ("loud", "OT", (9.0, 9.8), (0.0005, 0.02), False, 4),
    ("exploited", "IT", (6.5, 8.8), (0.35, 0.96), True, 7),
    ("exploited", "OT", (6.8, 8.6), (0.20, 0.70), True, 3),
    ("ordinary", "IT", (4.0, 8.9), (0.001, 0.12), False, 14),
    ("ordinary", "OT", (4.3, 8.5), (0.001, 0.08), False, 6),
]
PRODUCTS = {
    "IT": ["Web server", "VPN gateway", "Mail server", "Database engine", "OS kernel", "Office suite",
           "Java runtime", "File transfer tool", "Remote desktop", "Browser"],
    "OT": ["PLC firmware", "HMI software", "Historian service", "Robot controller", "Engineering tool"],
}

INCIDENTS = [
    ("2025-11-14", "Ransomware via exposed VPN gateway", 1_850_000),
    ("2026-02-03", "Web shell on marketing website", 420_000),
    ("2026-04-22", "Line stoppage after PLC compromise from IT network", 2_300_000),
    ("2026-06-09", "Credential theft through mail server flaw", 260_000),
    ("2026-08-30", "Data exfiltration from engineering database", 690_000),
    ("2026-10-17", "Malware on lab workstation spread to file share", 75_000),
]


def main() -> None:
    rng = random.Random(SEED)
    OUT.mkdir(exist_ok=True)

    # Assets
    assets, n = [], 0
    for role, cls, zone, crit, service, count in ASSET_PROFILES:
        for _ in range(count):
            site = rng.choice(SITES)
            assets.append(dict(asset_id=f"AS-{n:03d}", name=f"{site}-{role}-{n:03d}", asset_class=cls,
                               site=site, business_service=service, exposure_zone=zone, criticality=crit))
            n += 1

    # CVE catalogue
    cves, n = [], 1001
    for group, cls, (c_lo, c_hi), (e_lo, e_hi), kev, count in CVE_GROUPS:
        for _ in range(count):
            cves.append(dict(cve_id=f"CVE-2099-{n}", product=rng.choice(PRODUCTS[cls]), applies_to=cls,
                             cvss=round(rng.uniform(c_lo, c_hi), 1), epss=round(rng.uniform(e_lo, e_hi), 4),
                             kev=kev, _group=group))
            n += 1

    # Vulnerability findings: each asset carries a few CVEs that apply to its class
    vulns, n = [], 0
    for a in assets:
        pool = [c for c in cves if c["applies_to"] == a["asset_class"]]
        for c in rng.sample(pool, rng.randint(3, 7)):
            vulns.append(dict(finding_id=f"VF-{n:04d}", asset_id=a["asset_id"], cve_id=c["cve_id"],
                              discovered=f"2026-{rng.randint(1, 11):02d}-{rng.randint(1, 28):02d}"))
            n += 1

    # Past incidents: the flaw each one exploited. Five used a known-exploited CVE on an
    # asset matching the story; one used an ordinary flaw on a low-value lab machine, so
    # the check is honest that no method catches everything.
    by_id = {c["cve_id"]: c for c in cves}
    asset_by_id = {a["asset_id"]: a for a in assets}
    want = [("VPN", "exploited"), ("WEB", "exploited"), ("PLC", "exploited"), ("MAIL", "exploited"),
            ("DB", "exploited"), ("LAB", "ordinary")]
    incidents, used = [], set()
    for i, ((date, desc, cost), (role, group)) in enumerate(zip(INCIDENTS, want)):
        cands = [v for v in vulns
                 if f"-{role}-" in asset_by_id[v["asset_id"]]["name"]
                 and by_id[v["cve_id"]]["_group"] == group and v["cve_id"] not in used
                 and (role != "PLC" or asset_by_id[v["asset_id"]]["exposure_zone"] == "OT bridged to IT")]
        v = rng.choice(cands)
        used.add(v["cve_id"])
        incidents.append(dict(incident_id=f"INC-{i + 1:02d}", date=date, description=desc,
                              exploited_cve=v["cve_id"], asset_id=v["asset_id"], business_impact_gbp=cost))

    for c in cves:
        del c["_group"]
    _write("assets.csv", assets)
    _write("cve_catalogue.csv", cves)
    _write("vulnerabilities.csv", vulns)
    _write("incidents.csv", incidents)
    print(f"{len(assets)} assets, {len(cves)} CVEs, {len(vulns)} findings, {len(incidents)} incidents -> {OUT}")


def _write(name: str, rows: list[dict]) -> None:
    with open(OUT / name, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
