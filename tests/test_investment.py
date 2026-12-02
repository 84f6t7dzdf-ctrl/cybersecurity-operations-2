import pandas as pd
import pytest

from riskrank import investment as I
from riskrank import model as M


@pytest.fixture(scope="module")
def d():
    return M.load()


@pytest.fixture(scope="module")
def table(d):
    return I.compare(d, list(I.OPTIONS)).set_index("option")


def test_annual_loss_uses_last_12_months(d):
    inc = pd.to_datetime(d["incidents"].date)
    expected = d["incidents"].loc[inc > pd.Timestamp("2025-12-01"), "business_impact_gbp"].sum()
    assert I.annual_loss(d["incidents"]) == expected


def test_board_measures_improve_with_the_plan(d):
    f, p = I.run(d)
    bm = I.board_measures(f, p, d["incidents"]).set_index("measure")
    assert len(bm) == 4
    for measure in bm.index[:3]:          # fewer open exposures, less risk left
        assert bm.at[measure, "after_plan"] < bm.at[measure, "today"]
    assert bm.iloc[3].after_plan > bm.iloc[3].today  # business-risk queue catches more incident flaws


def test_options_do_not_change_the_input(d):
    before = d["assets"].exposure_zone.value_counts().to_dict(), len(d["team"]), len(d["findings"])
    I.compare(d, list(I.OPTIONS))
    assert (d["assets"].exposure_zone.value_counts().to_dict(), len(d["team"]), len(d["findings"])) == before


def test_baseline_is_the_reference(table):
    base = table.iloc[0]
    assert base.risk_reduction == 0 and base.one_off_cost == 0 and base.annual_cost == 0


def test_segmentation_lowers_risk_and_pays_back(table):
    seg = table.loc[I.OPTIONS["segmentation"]]
    assert seg.total_risk < table.iloc[0].total_risk
    assert seg.risk_reduction > 0 and seg.payback_years < 3
    assert seg.ot_sites_exposed <= table.iloc[0].ot_sites_exposed


def test_contractors_add_hours_and_cost_every_year(table):
    c = table.loc[I.OPTIONS["contractors"]]
    assert c.risk_reduction > 0 and c.annual_cost > 0 and c.one_off_cost == 0


def test_inventory_tool_buys_confidence_not_risk(table):
    inv = table.loc[I.OPTIONS["inventory"]]
    assert inv.risk_reduction == 0
    assert inv.median_confidence > table.iloc[0].median_confidence
    assert inv.verdict.startswith("No risk payback")


def test_extra_shutdown_cost_is_lost_production(d, table):
    _, cost, _, note = I.apply_option(d, "shutdowns", I.Assumptions())
    sites = d["sites"].set_index("site").downtime_cost_per_hour_gbp
    assert cost == (sites[["LYO", "SUZ"]] * 8).sum()
    assert table.loc[I.OPTIONS["shutdowns"]].one_off_cost == cost


def test_combined_row_adds_up_costs(table):
    singles = table.iloc[1:-1]
    combined = table.loc["All of the above"]
    assert combined.one_off_cost == singles.one_off_cost.sum()
    assert combined.annual_cost == singles.annual_cost.sum()
    assert combined.risk_reduction >= singles.risk_reduction.max()


def test_payback_formula():
    r = pd.Series(dict(one_off_cost=200_000, annual_cost=50_000, risk_reduction=0.1, payback_years=2.0))
    assert I.verdict(r) == "Pays back in 2.0 years"
    assert I.verdict(r.copy().replace({2.0: float("nan")})) == "Does not pay for itself on risk alone"
