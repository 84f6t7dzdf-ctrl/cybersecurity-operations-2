"""CFO what-if view and board measures ("show me the return").

    board_measures()  four outcome measures, today and at the end of the plan period
    apply_option()    change the inputs the way an investment would change the estate
    compare()         rerun score -> actions -> plan for each option and compare it with today

Costs and effects are ILLUSTRATIVE assumptions, all in Assumptions, all shown on screen.
The money value of risk removed rests on one stated assumption: expected annual loss is
proportional to the average business risk open over a plan period (the midpoint of open at
the start and open at the end), and today's level matches the last 12 months of incident losses.
An option that lowers risk permanently (segmentation) and one that removes it faster
(more hours, more shutdowns) are then valued the same way.
"""
from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from . import action_plan as A
from . import model as M
from .data_gaps import AS_OF


@dataclass(frozen=True)
class Assumptions:
    segmentation_cost_per_site: float = 350_000   # OT firewalls, design and commissioning
    segmentation_sites: tuple = ("CLE", "SUZ")     # the sites with the most OT bridged to IT
    contractors: int = 2                           # contract IT patching specialists
    contractor_hours_per_week: float = 30          # remediation hours each delivers
    contractor_day_rate: float = 850
    contractor_days_per_year: int = 220
    inventory_tool_cost: float = 180_000           # licence and first-year integration
    extra_shutdown_hours: float = 8                # one extra planned stop at sites with none in the period
    extra_shutdown_day: int = 10                   # days from the extract date


OPTIONS = {
    "segmentation": "Segment OT from IT at the two most exposed sites",
    "contractors": "Two contract IT patching specialists",
    "inventory": "Asset inventory clean-up tool",
    "shutdowns": "Extra planned shutdown where none is due",
}


def annual_loss(incidents: pd.DataFrame, as_of: pd.Timestamp = AS_OF) -> float:
    """Incident losses in the 12 months before the extract date."""
    recent = pd.to_datetime(incidents.date) > as_of - pd.DateOffset(years=1)
    return float(incidents.loc[recent, "business_impact_gbp"].sum())


# --------------------------------------------------------------------------- #
def run(d: dict, w: M.Weights | None = None, s: A.PlanSettings | None = None):
    """Score, group into actions and plan, as the app does."""
    s = s or A.PlanSettings()
    f = M.score(d, w)
    actions = A.build_actions(f, d["sites"], d["maintenance_windows"], s)
    return f, A.plan(actions, d["team"], d["maintenance_windows"], s)


def board_measures(f: pd.DataFrame, p: pd.DataFrame, incidents: pd.DataFrame) -> pd.DataFrame:
    """Four outcome measures for the board: today, and once this period's plan is done.

    A finding counts as closed when its action is patched in the period, and as mitigated (not
    closed) when its action is only protected.
    """
    key = ["fix_id", "site", "asset_class"]
    state = p.set_index(key).apply(
        lambda r: "closed" if r.risk_removed >= r.risk - 1e-9 and r.risk_removed > 0
        else "mitigated" if r.risk_removed > 0 else "open", axis=1)
    f = f.assign(state=[state.get(k, "open") for k in zip(f.fix_id, f.site, f.asset_class)])

    # Isolated OT is left out: it cannot be reached from IT or the internet
    kev_crit = f.kev & (f.criticality >= 3) & (f.exposure_zone != "Isolated OT")
    ot_exploitable = f.kev & (f.asset_class == "OT") & (f.exposure_zone == "OT bridged to IT")
    check = M.incident_check(f, incidents)
    total = f.business_risk.sum()
    residual = total - p.risk_removed.sum()
    return pd.DataFrame([
        dict(measure="Known-exploited flaws open on reachable critical systems (tier 3-4)",
             today=int(kev_crit.sum()), after_plan=int((kev_crit & (f.state == "open")).sum()),
             why="The flaws attackers are using now, on the systems the business depends on"),
        dict(measure="Sites where a known-exploited OT flaw is reachable from IT, unprotected",
             today=int(f[ot_exploitable].site.nunique()),
             after_plan=int(f[ot_exploitable & (f.state == "open")].site.nunique()),
             why="Each one is a route to a line stoppage like INC-03"),
        dict(measure="Business risk left open (index, today = 100)",
             today=100, after_plan=round(100 * residual / total),
             why="One number for direction of travel; it should fall every period"),
        dict(measure="Past incident flaws the queue puts in its top 20 (of "
                     f"{len(check)})",
             today=int((check.rank_cvss <= 20).sum()), after_plan=int((check.rank_business <= 20).sum()),
             why="Today = CVSS queue, after = business-risk queue: would we have closed the door?"),
    ])


# --------------------------------------------------------------------------- #
def apply_option(d: dict, option: str, a: Assumptions) -> tuple[dict, float, float, str]:
    """Return (changed inputs, one-off cost £, annual cost £, what changed)."""
    d = {k: v.copy() for k, v in d.items()}
    if option == "segmentation":
        hit = d["assets"].site.isin(a.segmentation_sites) & (d["assets"].exposure_zone == "OT bridged to IT")
        d["assets"].loc[hit, "exposure_zone"] = "Isolated OT"
        return d, a.segmentation_cost_per_site * len(a.segmentation_sites), 0.0, \
            f"{int(hit.sum())} OT assets at {', '.join(a.segmentation_sites)} move to isolated OT"
    if option == "contractors":
        extra = pd.DataFrame({"person_id": [f"C{i + 1:02d}" for i in range(a.contractors)],
                              "skill": "IT patching", "site": "Remote",
                              "remediation_hours_per_week": a.contractor_hours_per_week})
        d["team"] = pd.concat([d["team"], extra], ignore_index=True)
        cost = a.contractors * a.contractor_day_rate * a.contractor_days_per_year
        return d, 0.0, cost, f"+{a.contractors * a.contractor_hours_per_week:g} IT patching hours a week"
    if option == "inventory":
        assets, findings = d["assets"], d["findings"]
        # Owners confirm the filled-in ratings and every record is kept current
        assets["criticality_confidence"] = assets.criticality_confidence.clip(lower=0.9)
        assets["freshness"], assets["as_of"] = 1.0, AS_OF
        # Scanner references reconciled to asset IDs; unmatched findings traced to retired kit and closed
        gone = int((findings.matched_on == "unmatched").sum())
        findings = findings[findings.matched_on != "unmatched"].copy()
        findings["matched_on"], findings["match_confidence"] = "asset ID", 1.0
        d["assets"], d["findings"] = assets, findings
        return d, a.inventory_tool_cost, 0.0, f"ratings confirmed, records current, {gone} unmatched findings resolved"
    if option == "shutdowns":
        w = d["maintenance_windows"]
        start = pd.to_datetime(w.start)
        period_end = AS_OF + pd.Timedelta(weeks=A.PlanSettings().weeks)
        need = sorted(set(d["sites"].site) - set(w[start <= period_end].site))
        day = (AS_OF + pd.Timedelta(days=a.extra_shutdown_day)).date().isoformat()
        extra = pd.DataFrame({"window_id": [f"MW-{s}-X" for s in need], "site": need, "start": day,
                              "hours": a.extra_shutdown_hours})
        d["maintenance_windows"] = pd.concat([w, extra], ignore_index=True)
        cost = float((d["sites"].set_index("site").downtime_cost_per_hour_gbp[need] * a.extra_shutdown_hours).sum())
        return d, cost, 0.0, f"{a.extra_shutdown_hours:g}h stop at {', '.join(need)} (cost = lost production)"
    raise ValueError(f"Unknown option: {option}")


def evaluate(d: dict, w: M.Weights | None = None, s: A.PlanSettings | None = None) -> dict:
    f, p = run(d, w, s)
    total = f.business_risk.sum()
    bm = board_measures(f, p, d["incidents"]).set_index("measure").after_plan
    residual = total - p.risk_removed.sum()
    return dict(total_risk=total, residual=residual, average_open=(total + residual) / 2,
                kev_critical_open=int(bm.iloc[0]), ot_sites_exposed=int(bm.iloc[1]),
                median_confidence=float(f.confidence.median()))


def compare(d: dict, options: list[str], a: Assumptions = Assumptions(), w: M.Weights | None = None,
            s: A.PlanSettings | None = None) -> pd.DataFrame:
    """One row per option (and all chosen options together), compared with today's baseline."""
    loss = annual_loss(d["incidents"])
    base = evaluate(d, w, s)
    rows = [dict(option="Baseline: today's team and estate", one_off_cost=0.0, annual_cost=0.0, change="",
                 **base)]
    runs = [[o] for o in options] + ([options] if len(options) > 1 else [])
    for combo in runs:
        dd, one_off, annual, notes = d, 0.0, 0.0, []
        for o in combo:
            dd, c1, c2, n = apply_option(dd, o, a)
            one_off, annual = one_off + c1, annual + c2
            notes.append(n)
        label = OPTIONS[combo[0]] if len(combo) == 1 else "All of the above"
        rows.append(dict(option=label, one_off_cost=one_off, annual_cost=annual, change="; ".join(notes),
                         **evaluate(dd, w, s)))
    t = pd.DataFrame(rows)
    t["risk_reduction"] = (base["average_open"] - t.average_open) / base["average_open"]
    t["annual_loss_avoided"] = t.risk_reduction.clip(lower=0) * loss
    net = t.annual_loss_avoided - t.annual_cost
    # Years for the yearly net benefit to repay the one-off cost; never if the benefit doesn't cover running costs
    t["payback_years"] = (t.one_off_cost / net).where(net > 0)
    t.loc[(net > 0) & (t.one_off_cost == 0), "payback_years"] = 0.0
    t["verdict"] = [verdict(r) for r in t.itertuples()]
    t.attrs["annual_loss"] = loss
    return t


def verdict(r) -> str:
    """One line a CFO can read without the table."""
    if r.one_off_cost == 0 and r.annual_cost == 0:
        return "Reference point"
    if r.risk_reduction <= 0:
        return "No risk payback: buys confidence in the numbers"
    if pd.isna(r.payback_years):
        return "Does not pay for itself on risk alone"
    if r.payback_years <= 3:
        return f"Pays back in {r.payback_years:.1f} years"
    return f"Slow: {r.payback_years:.0f} years to pay back"
