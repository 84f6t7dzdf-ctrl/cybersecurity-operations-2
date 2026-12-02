import pandas as pd
import pytest

from riskrank import action_plan as A
from riskrank import model as M

S = A.PlanSettings()


def _action(**kw):
    base = dict(asset_class="IT", worst_risk=5.0, disruption_cost_now=0.0)
    return pd.Series(base | kw)


@pytest.mark.parametrize("kw, expected", [
    (dict(asset_class="IT", worst_risk=5.0), A.PATCH_NOW),
    (dict(asset_class="OT", worst_risk=5.0, disruption_cost_now=0), A.PATCH_NOW),          # no production stop
    (dict(asset_class="OT", worst_risk=5.0, disruption_cost_now=300_000), A.PROTECT),
    (dict(asset_class="OT", worst_risk=1.0, disruption_cost_now=300_000), A.SCHEDULE),
    (dict(asset_class="IT", worst_risk=0.5), A.ACCEPT),
])
def test_choose_response(kw, expected):
    assert A.choose_response(_action(**kw), S)[0] == expected


@pytest.fixture(scope="module")
def d():
    return M.load()


@pytest.fixture(scope="module")
def actions(d):
    return A.build_actions(M.score(d), d["sites"], d["maintenance_windows"])


@pytest.fixture(scope="module")
def plan(d, actions):
    return A.plan(actions, d["team"], d["maintenance_windows"])


def test_every_finding_is_in_exactly_one_action(d, actions):
    assert actions.findings.sum() == len(M.score(d))
    assert not actions.duplicated(["fix_id", "site", "asset_class"]).any()


def test_team_has_48_people(d):
    assert len(d["team"]) == 48


def test_plan_never_exceeds_weekly_capacity(plan):
    left = pd.DataFrame(plan.attrs["left"])
    assert (left >= -1e-9).all().all()
    assert all(v >= -1e-9 for v in plan.attrs["crew_left"].values())


def test_ot_patches_only_happen_in_a_shutdown(plan, d):
    windows = pd.to_datetime(d["maintenance_windows"].start).dt.strftime("%d %b")
    ot_patched = plan[(plan.asset_class == "OT") & (plan.status == "Planned") & (plan.response != A.PATCH_NOW)]
    assert len(ot_patched) > 0
    assert ot_patched.when.str.contains("|".join(windows)).all()


def test_plan_stops_no_production_outside_shutdowns(plan):
    s = A.summary(plan)
    assert s["cost_of_plan"] == 0
    assert s["cost_if_patched_now"] > 0
    assert s["urgent_started"] == s["urgent_actions"]


def test_protect_removes_part_of_the_risk_until_patched(plan):
    waiting = plan[plan.status == "Protected; patch later"]
    assert len(waiting) > 0
    assert (waiting.risk_removed.round(2) == (waiting.risk * S.protect_share).round(2)).all()


def test_less_capacity_means_less_risk_removed(d, actions):
    half = d["team"].assign(remediation_hours_per_week=d["team"].remediation_hours_per_week / 2)
    full = A.summary(A.plan(actions, d["team"], d["maintenance_windows"]))
    less = A.summary(A.plan(actions, half, d["maintenance_windows"]))
    assert less["risk_removed"] < full["risk_removed"]


def test_accepted_actions_are_not_planned(plan):
    accepted = plan[plan.response == A.ACCEPT]
    assert (accepted.risk_removed == 0).all() and accepted.week.isna().all()


def test_facility_view_covers_every_site(plan, d):
    fac = A.by_facility(plan, d["sites"], d["maintenance_windows"])
    assert set(fac.site) == set(d["sites"].site)
    assert fac[A.RESPONSES].sum().sum() == len(plan)
