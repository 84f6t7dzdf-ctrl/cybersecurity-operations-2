"""Generate the small, made-up datasets in data/.

Everything here is fictitious. The script first builds one clean "true" picture of
the estate, then splits it into the imperfect sources a security team really gets:
separate IT and OT inventories with different ID formats, missing criticality and
owners, stale records, an incomplete application register, and scanner findings that
name assets by ID, hostname, FQDN or IP. CVE IDs use the year 2099 so they can never be
confused with real advisories. The script is seeded, so re-running it gives
exactly the same files.

Run:  python scripts/make_data.py
"""
from __future__ import annotations

import csv
import random
from datetime import date, timedelta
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
    # OT platforms span device types (one vendor suite runs on PLCs, HMIs and robots)
    "OT": ["Sigma control platform", "Norland HMI suite", "Vector plant software", "Arcus motion platform",
           "Sigma engineering suite"],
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
        # One vendor update fixes every CVE in a product, so findings can be grouped into fix actions
        c["fix_id"] = "FIX-" + c["product"].upper().replace(" ", "-")
    degrade(assets, vulns, incidents)
    plan_inputs()
    _write("cve_catalogue.csv", cves)
    print(f"{len(assets)} assets, {len(cves)} CVEs, {len(incidents)} incidents -> {OUT}")


# --------------------------------------------------------------------------- #
# Real-world gaps. Everything above is the "truth". Below, that truth is split
# into the separate, imperfect sources a security team actually receives.
# A second random stream is used, so the truth above never changes.
# --------------------------------------------------------------------------- #
AS_OF = date(2026, 12, 1)
SITE_INFO = {  # site -> (name, business unit, downtime cost per hour)
    "BHM": ("Birmingham", "Aerospace", 120_000),
    "CLE": ("Cleveland", "Aerospace", 70_000),
    "LYO": ("Lyon", "Energy", 140_000),
    "MTY": ("Monterrey", "Industrial Automation", 95_000),
    "SUZ": ("Suzhou", "Industrial Automation", 160_000),
}
GROUP_IT_SERVICES = {"Email", "Marketing website", "HR and payroll", "File shares", "Office workstations",
                     "Remote access", "ERP and finance"}
# Per business unit: chance a record has no criticality, no owner, is stale; chance a finding's
# asset is reported by IP; chance its host is missing from the application register.
# Industrial Automation was acquired recently and has the weakest records.
GAPS = {
    "Group IT": dict(no_crit=0.25, no_owner=0.05, stale=0.10, by_ip=0.10, not_in_apps=0.20),
    "Aerospace": dict(no_crit=0.30, no_owner=0.10, stale=0.15, by_ip=0.15, not_in_apps=0.25),
    "Energy": dict(no_crit=0.45, no_owner=0.15, stale=0.30, by_ip=0.25, not_in_apps=0.35),
    "Industrial Automation": dict(no_crit=0.65, no_owner=0.35, stale=0.55, by_ip=0.45, not_in_apps=0.60),
}
UNMATCHABLE = 14  # findings whose asset is in no inventory (retired, unmanaged or mistyped)


def degrade(assets: list[dict], vulns: list[dict], incidents: list[dict]) -> None:
    rng = random.Random(SEED + 1)
    used_ips: set[str] = set()

    def ip(prefix: str) -> str:
        while True:
            a = f"{prefix}.{rng.randint(1, 250)}.{rng.randint(1, 250)}"
            if a not in used_ips:
                used_ips.add(a)
                return a

    it_rows, ot_rows, master_id = [], [], {}
    for a in assets:
        bu = "Group IT" if a["business_service"] in GROUP_IT_SERVICES else SITE_INFO[a["site"]][1]
        g = GAPS[bu]
        a["bu"] = bu
        a["ip"] = ip("10.20" if a["asset_class"] == "IT" else "172.16")
        stale = rng.random() < g["stale"]
        updated = AS_OF - timedelta(days=rng.randint(91, 300) if stale else rng.randint(1, 45))
        crit = "" if rng.random() < g["no_crit"] else a["criticality"]
        owner = "" if rng.random() < g["no_owner"] else f"owner{rng.randint(10, 99)}@asterion.example"
        if a["asset_class"] == "IT":
            master_id[a["asset_id"]] = a["asset_id"]
            it_rows.append(dict(asset_id=a["asset_id"], hostname=a["name"].lower(), ip=a["ip"], site=a["site"],
                                business_unit=bu, exposure_zone=a["exposure_zone"], owner=owner,
                                criticality=crit, last_updated=updated.isoformat()))
        else:  # the OT tool uses its own tag format and has no hostnames
            tag = a["name"].replace("-", "/")
            master_id[a["asset_id"]] = tag
            ot_rows.append(dict(ot_tag=tag, equipment_type=OT_TYPES[tag.split("/")[1]], ip=a["ip"], site=a["site"],
                                business_unit=bu, exposure_zone=a["exposure_zone"], owner=owner, criticality=crit,
                                last_updated=updated.isoformat()))

    # Application register: which hosts support which application. Workstations and lab kit
    # are never listed, and some servers are missing, more so in weaker business units.
    apps = []
    for i, (service, tier) in enumerate(sorted({(a["business_service"], a["criticality"]) for a in assets
                                                if a["asset_class"] == "IT"
                                                and a["business_service"] not in
                                                ("Office workstations", "Test and training lab")})):
        hosts = [a["name"].lower() for a in assets if a["business_service"] == service
                 and a["criticality"] == tier and rng.random() >= GAPS[a["bu"]]["not_in_apps"]]
        apps.append(dict(app_id=f"APP-{i + 1:02d}", application=service, criticality=tier, hosts=";".join(hosts)))

    # Scanner findings name the asset however the scanner saw it
    by_asset = {a["asset_id"]: a for a in assets}
    rows = []
    for v in vulns:
        a = by_asset[v["asset_id"]]
        r = rng.random()
        if rng.random() < GAPS[a["bu"]]["by_ip"]:
            ref = a["ip"]
        elif a["asset_class"] == "OT":
            ref = a["name"]  # dashes, not the OT tool's slashes
        elif r < 0.6:
            ref = a["asset_id"]
        elif r < 0.85:
            ref = a["name"].upper()
        else:
            ref = f"{a['name'].lower()}.asterion.example"
        rows.append(dict(finding_id=v["finding_id"], asset_ref=ref, cve_id=v["cve_id"], discovered=v["discovered"]))
    n = len(rows)
    it_cves = sorted({v["cve_id"] for v in vulns if by_asset[v["asset_id"]]["asset_class"] == "IT"})
    for i in range(UNMATCHABLE):
        ref = ip("10.99") if i % 2 else f"old-srv-{rng.randint(100, 999)}"
        rows.append(dict(finding_id=f"VF-{n + i:04d}", asset_ref=ref, cve_id=rng.choice(it_cves),
                         discovered=f"2026-{rng.randint(1, 11):02d}-{rng.randint(1, 28):02d}"))

    for inc in incidents:
        inc["asset_id"] = master_id[inc["asset_id"]]

    _write("it_inventory.csv", it_rows)
    _write("ot_inventory.csv", ot_rows)
    _write("applications.csv", apps)
    _write("sites.csv", [dict(site=k, site_name=v[0], business_unit=v[1], downtime_cost_per_hour_gbp=v[2])
                         for k, v in SITE_INFO.items()])
    _write("vulnerabilities.csv", rows)
    _write("incidents.csv", incidents)


# --------------------------------------------------------------------------- #
# Inputs for the action plan: when each site can stop production, and who can do the work.
# A third random stream, so nothing above changes.
# --------------------------------------------------------------------------- #
OT_TYPES = {"PLC": "PLC", "HMI": "HMI", "HIS": "Historian", "RBT": "Robot controller"}
# site -> planned shutdowns over the next 12 weeks: (days from the extract date, hours)
WINDOWS = {
    "BHM": [(9, 12), (51, 24)],
    "CLE": [(23, 8), (65, 16)],
    "LYO": [(37, 24)],          # one long window, more than 4 weeks out
    "MTY": [(5, 6), (33, 6), (61, 6)],  # short, frequent windows
    "SUZ": [(72, 36)],          # the highest-cost site stops least often
}
# skill -> (people, remediation hours per person per week). Most of each person's week goes on
# day-to-day operations, projects and incidents, so only a few hours are left for fixing.
TEAM = {
    "IT patching": (18, 4),
    "OT engineering": (8, 3),
    "Network": (8, 3),
    "Vulnerability analysis": (10, 0),   # triage and reporting, no fixing
    "Team leads": (4, 0),
}


def plan_inputs() -> None:
    rng = random.Random(SEED + 2)
    windows = [dict(window_id=f"MW-{site}-{i + 1}", site=site,
                    start=(AS_OF + timedelta(days=days)).isoformat(), hours=hours)
               for site, ws in WINDOWS.items() for i, (days, hours) in enumerate(ws)]
    team, n = [], 1
    for skill, (people, hours) in TEAM.items():
        for _ in range(people):
            team.append(dict(person_id=f"P{n:02d}", skill=skill, site=rng.choice(list(SITE_INFO)),
                             remediation_hours_per_week=hours))
            n += 1
    _write("maintenance_windows.csv", windows)
    _write("team.csv", team)


def _write(name: str, rows: list[dict]) -> None:
    with open(OUT / name, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
