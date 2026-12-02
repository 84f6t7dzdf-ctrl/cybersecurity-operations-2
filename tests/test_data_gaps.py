import pandas as pd
import pytest

from riskrank import data_gaps as G
from riskrank import model as M


def _inventories():
    it = pd.DataFrame([
        # rated in the inventory
        dict(asset_id="AS-1", hostname="web-1", ip="10.0.0.1", site="S1", business_unit="BU", exposure_zone="Internet-facing",
             owner="o", criticality=4, last_updated="2026-11-20"),
        # unrated, but the application register lists it
        dict(asset_id="AS-2", hostname="erp-1", ip="10.0.0.2", site="S1", business_unit="BU", exposure_zone="Production IT",
             owner=None, criticality=None, last_updated="2026-09-15"),
        # unrated, not in the register, high-exposure zone
        dict(asset_id="AS-3", hostname="mes-1", ip="10.0.0.3", site="S1", business_unit="BU", exposure_zone="Production IT",
             owner="o", criticality=None, last_updated="2026-03-01"),
        # unrated, nothing to go on
        dict(asset_id="AS-4", hostname="wks-1", ip="10.0.0.9", site="S1", business_unit="BU2", exposure_zone="Corporate IT",
             owner="o", criticality=None, last_updated="2026-11-30"),
    ])
    ot = pd.DataFrame([
        dict(ot_tag="S1/PLC/001", ip="10.0.0.9", site="S1", business_unit="BU2", exposure_zone="Isolated OT",
             owner=None, criticality=None, last_updated="2026-11-01"),
    ])
    apps = pd.DataFrame([dict(app_id="A1", application="ERP", criticality=4, hosts="erp-1;gone-host"),
                         dict(app_id="A2", application="Reports", criticality=2, hosts="erp-1")])
    sites = pd.DataFrame([dict(site="S1", site_name="Site 1", business_unit="BU", downtime_cost_per_hour_gbp=160_000)])
    return it, ot, apps, sites


@pytest.fixture
def assets():
    return G.build_assets(*_inventories()).set_index("asset_id")


def test_criticality_is_filled_in_order(assets):
    expected = {
        "AS-1": (4, "inventory"),
        "AS-2": (4, "application register"),  # highest-criticality app it supports
        "AS-3": (3, "network zone"),
        "AS-4": (2, "default"),  # never assumed low
        "S1/PLC/001": (4, "site downtime cost"),  # £160k/hour site
    }
    for asset_id, (tier, source) in expected.items():
        assert assets.at[asset_id, "criticality"] == tier, asset_id
        assert assets.at[asset_id, "criticality_source"] == source, asset_id


def test_freshness_reflects_as_of_date(assets):
    assert assets.at["AS-1", "freshness"] == 1.0   # 11 days old
    assert assets.at["AS-2", "freshness"] == 0.8   # 77 days old
    assert assets.at["AS-3", "freshness"] == 0.6   # 9 months old


def test_findings_match_by_id_hostname_and_ip():
    a = G.build_assets(*_inventories())
    vulns = pd.DataFrame({"finding_id": list("abcdefg"), "cve_id": "X",
                          "asset_ref": ["as-1", "s1-plc-001", "ERP-1", "mes-1.corp.example", "10.0.0.2",
                                        "10.0.0.9", "old-server"]})
    m = G.match_findings(vulns, a).set_index("finding_id")
    assert m.loc["a", ["asset_id", "matched_on"]].tolist() == ["AS-1", "asset ID"]
    assert m.loc["b", ["asset_id", "matched_on"]].tolist() == ["S1/PLC/001", "asset ID"]  # OT tag, other separator
    assert m.loc["c", ["asset_id", "matched_on"]].tolist() == ["AS-2", "hostname"]
    assert m.loc["d", ["asset_id", "matched_on"]].tolist() == ["AS-3", "hostname"]      # domain removed
    assert m.loc["e", ["asset_id", "matched_on"]].tolist() == ["AS-2", "IP address"]
    assert m.at["f", "matched_on"] == "unmatched"   # IP shared by two assets: don't guess
    assert m.at["g", "matched_on"] == "unmatched"
    assert m.at["e", "match_confidence"] == 0.7


def test_scorecard_per_business_unit():
    a = G.build_assets(*_inventories())
    vulns = pd.DataFrame({"finding_id": ["a", "b"], "cve_id": "X", "asset_ref": ["AS-1", "erp-1"]})
    card = G.data_quality(a, G.match_findings(vulns, a)).set_index("business_unit")
    assert card.at["BU", "assets"] == 3
    assert card.at["BU", "owner_recorded"] == pytest.approx(0.67, abs=0.01)
    assert card.at["BU", "criticality_rated"] == pytest.approx(0.33, abs=0.01)
    assert card.at["BU", "findings_matched_on_id"] == 0.5
    assert card.at["BU2", "findings"] == 0


def test_real_data_every_finding_is_accounted_for():
    d = M.load()
    assert len(d["assets"]) == len(d["it_inventory"]) + len(d["ot_inventory"])
    assert d["assets"].criticality.between(1, 4).all()
    assert d["findings"].matched_on.isin(G.MATCH_CONFIDENCE).all()
    # Every past incident's finding can be tied to an asset, so the incident check still works
    f = M.score(d)
    assert len(M.incident_check(f, d["incidents"])) == len(d["incidents"])


def test_acquired_business_unit_has_weakest_data():
    d = M.load()
    card = G.data_quality(d["assets"], d["findings"])
    assert card.iloc[-1].business_unit == "Industrial Automation"
