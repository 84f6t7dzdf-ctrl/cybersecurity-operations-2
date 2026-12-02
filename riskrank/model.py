"""Business-risk ranking: impact x likelihood x exposure.

    business_risk = impact x likelihood x exposure

    impact      asset criticality tier 1..4 -> 1, 3, 6, 10
    likelihood  w_kev x KEV + w_epss x EPSS + w_cvss x CVSS/10   (weights sum to 1, so 0..1)
    exposure    where the asset sits on the network, 0.35..1.0

The inputs come from data_gaps, which fills in missing criticality and matches findings
to assets. Each score carries a confidence (0..1) and the date its asset record is as of.

Every part is a column in the output, so any rank can be explained line by line.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from . import data_gaps as G

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

IMPACT = {1: 1.0, 2: 3.0, 3: 6.0, 4: 10.0}
EXPOSURE = {
    "Internet-facing": 1.0,
    "OT bridged to IT": 0.8,
    "Production IT": 0.6,
    "Corporate IT": 0.5,
    "Isolated OT": 0.35,
}


@dataclass
class Weights:
    kev: float = 0.45
    epss: float = 0.40
    cvss: float = 0.15
    impact: dict = field(default_factory=lambda: dict(IMPACT))
    exposure: dict = field(default_factory=lambda: dict(EXPOSURE))

    def likelihood_weights(self) -> tuple[float, float, float]:
        """KEV, EPSS and CVSS weights scaled to sum to 1, so likelihood stays between 0 and 1."""
        total = self.kev + self.epss + self.cvss
        if total <= 0:
            raise ValueError("At least one likelihood weight must be above zero")
        return self.kev / total, self.epss / total, self.cvss / total


RAW_FILES = ("it_inventory", "ot_inventory", "applications", "sites", "vulnerabilities", "cve_catalogue",
             "incidents", "maintenance_windows", "team")


def load(data_dir: Path = DATA_DIR) -> dict[str, pd.DataFrame]:
    """Read the raw files, then build one asset list and tie each finding to an asset."""
    d = {name: pd.read_csv(data_dir / f"{name}.csv") for name in RAW_FILES}
    d["assets"] = G.build_assets(d["it_inventory"], d["ot_inventory"], d["applications"], d["sites"])
    d["findings"] = G.match_findings(d["vulnerabilities"], d["assets"])
    return d


def score(d: dict[str, pd.DataFrame], w: Weights | None = None) -> pd.DataFrame:
    """One row per matched finding (asset + CVE), with each part of the score and both ranks.

    Unmatched findings are left out: with no asset there is no impact or exposure to score.
    """
    w = w or Weights()
    findings = d.get("findings", d["vulnerabilities"])
    f = (findings[findings.asset_id.notna()]
         .merge(d["assets"], on="asset_id", how="left", validate="many_to_one")
         .merge(d["cve_catalogue"], on="cve_id", how="left", validate="many_to_one"))
    missing = f[f.criticality.isna() | f.cvss.isna()]
    if len(missing):
        raise ValueError(f"{len(missing)} findings reference unknown assets or CVEs: "
                         f"{missing.finding_id.head(5).tolist()}")

    k, e, c = w.likelihood_weights()
    f["impact"] = f.criticality.astype(int).map(w.impact)
    f["likelihood"] = (k * f.kev.astype(float) + e * f.epss + c * f.cvss / 10).round(4)
    f["exposure"] = f.exposure_zone.map(w.exposure)
    if f.exposure.isna().any():
        raise ValueError(f"Unknown exposure zone(s): {sorted(f[f.exposure.isna()].exposure_zone.unique())}")
    f["business_risk"] = (f.impact * f.likelihood * f.exposure).round(3)

    # Confidence does not change the score. It says how far to trust it before acting.
    f["confidence"] = 1.0
    for part in ("match_confidence", "criticality_confidence", "freshness"):
        if part in f:
            f["confidence"] *= f[part]
    f["confidence"] = f.confidence.round(2)

    # Ties share the best rank ("min"), which is generous to CVSS: many findings tie at 9.8.
    f["rank_cvss"] = f.cvss.rank(ascending=False, method="min").astype(int)
    f["rank_business"] = f.business_risk.rank(ascending=False, method="min").astype(int)
    return f


def top_n(f: pd.DataFrame, method: str, n: int = 20) -> pd.DataFrame:
    """Top n findings by 'cvss' (today's queue) or 'business' (the proposed one)."""
    col = {"cvss": "rank_cvss", "business": "rank_business"}[method]
    return f.sort_values([col, "finding_id"]).head(n)


def incident_check(f: pd.DataFrame, incidents: pd.DataFrame) -> pd.DataFrame:
    """For each past incident, where its exploited finding ranked under each method."""
    out = incidents.merge(f[["asset_id", "cve_id", "name", "cvss", "epss", "kev", "criticality",
                             "exposure_zone", "business_risk", "confidence", "rank_cvss", "rank_business"]],
                          left_on=["asset_id", "exploited_cve"], right_on=["asset_id", "cve_id"], how="left")
    if out.rank_cvss.isna().any():
        raise ValueError("An incident references a finding that is not in the vulnerability data")
    return out.drop(columns="cve_id")


def incident_summary(check: pd.DataFrame, n_findings: int, cutoffs: tuple[int, ...] = (20, 50)) -> pd.DataFrame:
    """One row per method: how many incident flaws each would have put near the top of the queue."""
    rows = []
    for label, col in (("CVSS severity (today)", "rank_cvss"), ("Business risk (proposed)", "rank_business")):
        row = {"method": label}
        for n in cutoffs:
            row[f"in top {n}"] = int((check[col] <= n).sum())
        row.update({"median rank": int(check[col].median()), "worst rank": int(check[col].max()),
                    "out of": n_findings})
        rows.append(row)
    return pd.DataFrame(rows)
