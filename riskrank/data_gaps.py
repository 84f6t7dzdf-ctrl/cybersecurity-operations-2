"""Real-world data gaps: turn imperfect sources into one asset list you can score.

    build_assets()     IT + OT inventories -> one asset list, missing criticality filled in
    match_findings()   scanner findings -> assets, by ID, hostname or IP
    data_quality()     a scorecard for each business unit

Every filled-in value says where it came from and how far to trust it, so a
low-confidence score is visible rather than silently treated as fact.
"""
from __future__ import annotations

import re

import pandas as pd

AS_OF = pd.Timestamp("2026-12-01")  # date of the data extract

# How a finding was tied to an asset, and how far to trust that link.
MATCH_CONFIDENCE = {"asset ID": 1.0, "hostname": 0.9, "IP address": 0.7, "unmatched": 0.0}

# Where an asset's criticality came from, in the order tried, and how far to trust it.
CRIT_CONFIDENCE = {"inventory": 1.0, "application register": 0.8, "site downtime cost": 0.6,
                   "network zone": 0.5, "default": 0.3}

# Missing ratings are never assumed to be low.
DEFAULT_TIER = 2
# An unrated asset in one of these zones is assumed to be tier 3.
HIGH_EXPOSURE_ZONES = {"Internet-facing", "Production IT", "OT bridged to IT"}


def site_cost_tier(cost_per_hour: float) -> int:
    """An OT asset at a site that loses more per hour of downtime is assumed more critical."""
    return 4 if cost_per_hour >= 150_000 else 3 if cost_per_hour >= 90_000 else 2


def freshness(last_updated: pd.Series, as_of: pd.Timestamp = AS_OF) -> pd.Series:
    """1.0 if the record was updated in the last 45 days, 0.8 within 90 days, otherwise 0.6."""
    age = (as_of - pd.to_datetime(last_updated)).dt.days
    return pd.Series(pd.cut(age, [-1, 45, 90, 10**6], labels=[1.0, 0.8, 0.6]).astype(float), index=age.index)


def norm(ref) -> str:
    """'SUZ/PLC/056', 'suz-plc-056' and 'SUZ_PLC_056' all become 'SUZPLC056'."""
    return re.sub(r"[^A-Z0-9]", "", str(ref).upper())


def build_assets(it: pd.DataFrame, ot: pd.DataFrame, apps: pd.DataFrame, sites: pd.DataFrame,
                 as_of: pd.Timestamp = AS_OF) -> pd.DataFrame:
    """One row per asset from both inventories, with criticality filled in where it is missing."""
    it = it.assign(asset_class="IT", name=it.hostname.str.upper(), equipment_type=pd.NA)
    ot = ot.assign(asset_class="OT", asset_id=ot.ot_tag, name=ot.ot_tag, hostname=pd.NA,
                   equipment_type=ot.get("equipment_type"))
    cols = ["asset_id", "name", "hostname", "ip", "asset_class", "equipment_type", "site", "business_unit", "exposure_zone",
            "owner", "criticality", "last_updated"]
    a = pd.concat([it[cols], ot[cols]], ignore_index=True).rename(columns={"criticality": "criticality_inventory"})
    if a.asset_id.map(norm).duplicated().any():
        raise ValueError("Two inventory records share the same asset ID")

    # Highest-criticality application each host supports
    host_app = (apps.assign(hostname=apps.hosts.fillna("").str.split(";")).explode("hostname")
                .query("hostname != ''").sort_values("criticality", ascending=False)
                .drop_duplicates("hostname").set_index("hostname"))
    a["supports_application"] = a.hostname.map(host_app.application)
    app_tier = a.hostname.map(host_app.criticality)
    site_tier = a.site.map(sites.set_index("site").downtime_cost_per_hour_gbp).map(site_cost_tier)

    # Try each source in order; the first one that has a value wins.
    is_ot = a.asset_class == "OT"
    candidates = [
        ("inventory", a.criticality_inventory),
        ("application register", app_tier),
        ("site downtime cost", site_tier.where(is_ot)),
        ("network zone", pd.Series(3, index=a.index).where(a.exposure_zone.isin(HIGH_EXPOSURE_ZONES))),
        ("default", pd.Series(DEFAULT_TIER, index=a.index)),
    ]
    a["criticality"] = pd.NA
    a["criticality_source"] = pd.NA
    for source, value in candidates:
        fill = a.criticality.isna() & value.notna()
        a.loc[fill, "criticality"] = value[fill]
        a.loc[fill, "criticality_source"] = source
    a["criticality"] = a.criticality.astype(int)
    a["criticality_confidence"] = a.criticality_source.map(CRIT_CONFIDENCE)

    a["as_of"] = pd.to_datetime(a.last_updated)
    a["freshness"] = freshness(a.as_of, as_of)
    return a.drop(columns="last_updated")


def match_findings(vulns: pd.DataFrame, assets: pd.DataFrame) -> pd.DataFrame:
    """Tie each finding's asset_ref to an asset.

    Trust order: asset ID or OT tag, ignoring punctuation and case (1.0); hostname, with any
    domain removed (0.9); IP address, only if exactly one asset has it, since IPs get reused (0.7).
    Anything else is left unmatched and goes on the clean-up list, not into the ranking.
    """
    by_id = dict(zip(assets.asset_id.map(norm), assets.asset_id))
    hosts = assets.dropna(subset=["hostname"])
    by_host = dict(zip(hosts.hostname.str.lower(), hosts.asset_id))
    ip_counts = assets.ip.value_counts()
    by_ip = dict(zip(assets.ip, assets.asset_id))

    def resolve(ref) -> tuple:
        ref = str(ref).strip()
        if norm(ref) in by_id:
            return by_id[norm(ref)], "asset ID"
        host = ref.lower().split(".")[0] if not re.fullmatch(r"[\d.]+", ref) else None
        if host in by_host:
            return by_host[host], "hostname"
        if ip_counts.get(ref, 0) == 1:
            return by_ip[ref], "IP address"
        return None, "unmatched"

    resolved = vulns.asset_ref.map(resolve)
    out = vulns.copy()
    out["asset_id"] = [r[0] for r in resolved]
    out["matched_on"] = [r[1] for r in resolved]
    out["match_confidence"] = out.matched_on.map(MATCH_CONFIDENCE)
    return out


def data_quality(assets: pd.DataFrame, findings: pd.DataFrame) -> pd.DataFrame:
    """Scorecard per business unit. Each measure is a share from 0 to 1; higher is better.

    `findings` is the output of match_findings(). Unmatched findings have no business unit,
    so they are counted on a separate row.
    """
    a = assets.assign(has_owner=assets.owner.notna(), rated=assets.criticality_inventory.notna(),
                      fresh=assets.freshness == 1.0)
    f = findings.merge(assets[["asset_id", "business_unit"]], on="asset_id", how="left")
    f["on_id"] = f.matched_on == "asset ID"
    card = a.groupby("business_unit").agg(
        assets=("asset_id", "size"),
        owner_recorded=("has_owner", "mean"),
        criticality_rated=("rated", "mean"),
        updated_last_45_days=("fresh", "mean"))
    card["findings"] = f.groupby("business_unit").size()
    card["findings_matched_on_id"] = f.groupby("business_unit").on_id.mean()
    measures = ["owner_recorded", "criticality_rated", "updated_last_45_days", "findings_matched_on_id"]
    card["quality_score"] = card[measures].mean(axis=1)
    card = card.sort_values("quality_score", ascending=False).reset_index()
    card["findings"] = card.findings.fillna(0).astype(int)
    return card.round(2)
