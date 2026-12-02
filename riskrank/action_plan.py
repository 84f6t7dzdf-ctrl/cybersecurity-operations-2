"""From ranked findings to an OT-aware action plan (the COO's "don't stop production").

    build_actions()   group findings into fix actions: one vendor fix, at one site, on IT or OT
    choose_response() patch now / protect, then patch at shutdown / schedule / accept
    plan()            fit the actions into the team's weekly hours and the sites' shutdown windows
    by_facility()     one row per site

Every number here is an assumption you can see and change in PlanSettings.
"""
from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from .data_gaps import AS_OF

PATCH_NOW = "Patch now"
PROTECT = "Protect, then patch at shutdown"
SCHEDULE = "Schedule"
ACCEPT = "Accept and record"
RESPONSES = [PATCH_NOW, PROTECT, SCHEDULE, ACCEPT]

# Hours of production lost while an OT asset of this type is patched and restarted. Historians
# run in pairs, so one can be patched while the other keeps recording.
OT_DOWNTIME_HOURS = {"PLC": 3, "HMI": 1, "Historian": 0, "Robot controller": 6}


@dataclass
class PlanSettings:
    act_now: float = 3.0              # worst finding's business risk at or above this -> act now
    schedule: float = 0.75            # at or above this -> schedule; below -> accept and record
    patch_now_max_cost: float = 25_000  # an urgent OT fix is done now only if the lost production costs less
    weeks: int = 4                    # plan period
    it_hours_per_asset: float = 1.5   # patch, reboot, check
    ot_hours_per_asset: float = 4.0   # vendor-approved patch, test, restart, sign-off
    hours_per_action: float = 2.0     # change ticket and testing, once per action
    protect_hours: float = 3.0        # network team: block or isolate the exposed service, add monitoring
    protect_share: float = 0.5        # share of the risk a compensating control removes until the patch
    shutdown_crew: int = 4            # OT engineers on site for each planned shutdown


def build_actions(f: pd.DataFrame, sites: pd.DataFrame, windows: pd.DataFrame,
                  s: PlanSettings | None = None) -> pd.DataFrame:
    """Group scored findings by (fix, site, IT/OT). One action closes every finding in its group."""
    s = s or PlanSettings()
    f = f.copy()
    f["downtime_hours"] = f.equipment_type.map(OT_DOWNTIME_HOURS).fillna(3).where(f.asset_class == "OT", 0)
    a = (f.groupby(["fix_id", "site", "asset_class"])
         .agg(product=("product", "first"), findings=("finding_id", "size"), assets=("asset_id", "nunique"), cves=("cve_id", "nunique"),
              kev_findings=("kev", "sum"), risk=("business_risk", "sum"), worst_risk=("business_risk", "max"),
              downtime_hours=("downtime_hours", "max"), confidence=("confidence", "min"))
         .reset_index())
    cost = a.site.map(sites.set_index("site").downtime_cost_per_hour_gbp)
    a["disruption_cost_now"] = a.downtime_hours * cost  # assets at a site are patched in one stop
    per_asset = a.asset_class.map({"IT": s.it_hours_per_asset, "OT": s.ot_hours_per_asset})
    a["effort_hours"] = a.assets * per_asset + s.hours_per_action
    a["skill"] = a.asset_class.map({"IT": "IT patching", "OT": "OT engineering"})
    a["action"] = (a["product"] + " update on "
                   + a.assets.astype(str) + " " + a.asset_class + " assets at " + a.site)

    a["next_window"] = [(_windows(windows, r.site, r.downtime_hours) or [pd.NaT])[0] if r.asset_class == "OT"
                        else pd.NaT for r in a.itertuples()]

    a[["response", "reason"]] = a.apply(lambda r: pd.Series(choose_response(r, s)), axis=1)
    a = a.sort_values(["response", "worst_risk"], key=lambda c: c.map(RESPONSES.index) if c.name == "response"
                      else -c).reset_index(drop=True)
    a.insert(0, "action_id", [f"ACT-{i + 1:03d}" for i in range(len(a))])
    return a


def _windows(windows: pd.DataFrame, site: str, downtime_hours: float) -> list[pd.Timestamp]:
    """Upcoming shutdowns at a site that are long enough for the fix, earliest first."""
    w = windows.assign(start=pd.to_datetime(windows.start))
    w = w[(w.site == site) & (w.hours >= downtime_hours) & (w.start >= AS_OF)]
    return sorted(w.start)


def choose_response(r, s: PlanSettings) -> tuple[str, str]:
    """The response for one action, and the reason in plain words."""
    if r.worst_risk >= s.act_now:
        if r.asset_class == "IT":
            return PATCH_NOW, "High risk; IT patch needs no production stop"
        if r.disruption_cost_now <= s.patch_now_max_cost:
            return PATCH_NOW, f"High risk; stopping now costs only £{r.disruption_cost_now:,.0f}"
        return PROTECT, (f"High risk, but patching now stops production (£{r.disruption_cost_now:,.0f}); "
                         "add a compensating control now and patch in the next shutdown")
    if r.worst_risk >= s.schedule:
        where = "next shutdown" if r.asset_class == "OT" else "next monthly patch cycle"
        return SCHEDULE, f"Medium risk; fix in the {where}"
    return ACCEPT, "Low risk; record the decision and review in 90 days"


def capacity(team: pd.DataFrame, weeks: int) -> pd.DataFrame:
    """Remediation hours per skill per week (rows: skill, columns: week 1..weeks)."""
    per_week = team.groupby("skill").remediation_hours_per_week.sum()
    per_week = per_week[per_week > 0]
    return pd.DataFrame({w: per_week for w in range(1, weeks + 1)}).astype(float)


def _week_of(day: pd.Timestamp) -> int:
    return int((day - AS_OF).days // 7) + 1


def plan(actions: pd.DataFrame, team: pd.DataFrame, windows: pd.DataFrame,
         s: PlanSettings | None = None) -> pd.DataFrame:
    """Place each action in a week, within the team's hours and the sites' shutdown windows.

    Urgent actions (patch now, protect) go first, highest risk first. Scheduled actions then
    fill the hours left, most risk removed per hour first. Accepted actions are not planned.
    OT patches only go into a shutdown long enough for them. Shutdown work is done by a crew
    (shutdown hours x crew size), not from the weekly hours; if no shutdown in the period has room,
    the action waits for a later one.
    Adds: week, when, hours_used, risk_removed, status. Weekly hours per skill are in
    .attrs["capacity"] and .attrs["left"], crew hours left per shutdown in .attrs["crew_left"].
    """
    s = s or PlanSettings()
    cap = capacity(team, s.weeks)
    left = cap.copy()

    def book(skill: str, hours: float, earliest: int = 1, only: int | None = None) -> int | None:
        weeks = [only] if only else range(earliest, s.weeks + 1)
        for w in weeks:
            if skill in left.index and w in left.columns and left.at[skill, w] >= hours:
                left.at[skill, w] -= hours
                return w
        return None

    p = actions.copy()
    p["week"], p["when"], p["status"] = pd.NA, "", ""
    p["hours_used"], p["risk_removed"] = 0.0, 0.0
    urgent = p.response.isin([PATCH_NOW, PROTECT])
    order = list(p[urgent].sort_values("worst_risk", ascending=False).index) + \
        list(p[p.response == SCHEDULE].assign(rph=p.risk / p.effort_hours).sort_values("rph", ascending=False).index)

    crew = {(w.site, pd.Timestamp(w.start)): w.hours * s.shutdown_crew for w in windows.itertuples()}

    def book_shutdown(r) -> pd.Timestamp | None:
        """Book crew hours in the first shutdown in the period that is long enough and has room."""
        for day in _windows(windows, r.site, r.downtime_hours):
            if _week_of(day) <= s.weeks and crew[(r.site, day)] >= r.effort_hours:
                crew[(r.site, day)] -= r.effort_hours
                return day
        return None

    def later(r) -> str:
        after = [d for d in _windows(windows, r.site, r.downtime_hours) if _week_of(d) > s.weeks]
        return f"shutdown {after[0]:%d %b}" if after else "a shutdown after the next 12 weeks"

    for i in order:
        r = p.loc[i]

        if r.response == PROTECT:
            w = book("Network", s.protect_hours)
            if w is None:
                p.loc[i, ["status", "when"]] = ["Over capacity", "Network team fully booked"]
                continue
            p.loc[i, ["week", "hours_used", "risk_removed"]] = [w, s.protect_hours, r.risk * s.protect_share]
            day = book_shutdown(r)
            if day is not None:
                p.loc[i, "hours_used"] += r.effort_hours
                p.loc[i, "risk_removed"] = r.risk
                p.loc[i, ["status", "when"]] = ["Planned", f"Protect wk {w}; patch at shutdown {day:%d %b}"]
            else:
                p.loc[i, ["status", "when"]] = ["Protected; patch later", f"Protect wk {w}; patch at {later(r)}"]
        elif r.response == SCHEDULE and r.asset_class == "OT":
            day = book_shutdown(r)
            if day is not None:
                p.loc[i, ["week", "hours_used", "risk_removed"]] = [_week_of(day), r.effort_hours, r.risk]
                p.loc[i, ["status", "when"]] = ["Planned", f"Shutdown {day:%d %b}"]
            else:
                p.loc[i, ["status", "when"]] = ["Next period", "S" + later(r)[1:]]
        else:  # patch now (IT or cheap OT), or scheduled IT
            w = book(r.skill, r.effort_hours)
            if w is None:
                p.loc[i, ["status", "when"]] = ["Over capacity" if r.response == PATCH_NOW else "Next period",
                                                f"{r.skill} fully booked"]
                continue
            p.loc[i, ["week", "hours_used", "risk_removed"]] = [w, r.effort_hours, r.risk]
            p.loc[i, ["status", "when"]] = ["Planned", f"Week {w}"]

    p.loc[p.response == ACCEPT, ["status", "when"]] = ["Accepted", "Review in 90 days"]
    p["risk_removed"] = p.risk_removed.round(2)
    # Plain dicts, so slices of the plan copy them safely
    p.attrs["capacity"], p.attrs["left"] = cap.to_dict(), left.to_dict()
    p.attrs["crew_left"] = {k: float(v) for k, v in crew.items()}
    p.attrs["crew_total"] = {(w.site, pd.Timestamp(w.start)): float(w.hours * s.shutdown_crew)
                             for w in windows.itertuples() if _week_of(pd.Timestamp(w.start)) <= s.weeks}
    return p


def summary(p: pd.DataFrame) -> dict:
    """Headline numbers for the plan period."""
    urgent = p.response.isin([PATCH_NOW, PROTECT])
    protect = p.response == PROTECT
    cap, left = pd.DataFrame(p.attrs["capacity"]), pd.DataFrame(p.attrs["left"])
    return {
        "actions": len(p),
        "urgent_actions": int(urgent.sum()),
        "urgent_started": int((urgent & p.week.notna()).sum()),
        "risk_total": round(p.risk.sum(), 1),
        "risk_removed": round(p.risk_removed.sum(), 1),
        "share_removed": round(p.risk_removed.sum() / p.risk.sum(), 2) if p.risk.sum() else 0.0,
        # Lost production if every urgent OT fix were done now, against what the plan actually spends
        "cost_if_patched_now": float(p.loc[urgent & (p.asset_class == "OT"), "disruption_cost_now"].sum()),
        "cost_of_plan": float(p.loc[(p.response == PATCH_NOW) & (p.asset_class == "OT") & p.week.notna(),
                                    "disruption_cost_now"].sum()),
        "protected_waiting": int((protect & (p.status == "Protected; patch later")).sum()),
        "shutdown_hours_available": float(sum(p.attrs["crew_total"].values())),
        "shutdown_hours_used": float(p.loc[p.asset_class.eq("OT") & p.when.str.contains("hutdown")
                                           & p.status.eq("Planned"), "effort_hours"].sum()),
        "hours_used": (cap - left).sum(axis=1).round(1).to_dict(),
        "hours_available": cap.sum(axis=1).round(1).to_dict(),
    }


def by_facility(p: pd.DataFrame, sites: pd.DataFrame, windows: pd.DataFrame) -> pd.DataFrame:
    """One row per site: what is open, what the plan does there, and what it avoids losing."""
    w = windows.assign(start=pd.to_datetime(windows.start)).sort_values("start")
    nxt = w[w.start >= AS_OF].groupby("site").first()
    counts = pd.crosstab(p.site, p.response).reindex(columns=RESPONSES, fill_value=0)
    urgent_ot = p.response.isin([PATCH_NOW, PROTECT]) & (p.asset_class == "OT")
    g = p.groupby("site")
    out = sites.set_index("site")[["site_name", "business_unit", "downtime_cost_per_hour_gbp"]].copy()
    out["next_shutdown"] = nxt.start.dt.strftime("%d %b")
    out["shutdown_hours"] = nxt.hours
    out = out.join(counts).fillna({c: 0 for c in RESPONSES})
    out["risk_open"] = g.risk.sum().round(1)
    out["risk_removed_in_plan"] = g.risk_removed.sum().round(1)
    out["protected_waiting_for_shutdown"] = p[p.status == "Protected; patch later"].groupby("site").size()
    out["lost_production_avoided_gbp"] = (p[urgent_ot & (p.response == PROTECT)].groupby("site")
                                          .disruption_cost_now.sum())
    out = out.fillna({"protected_waiting_for_shutdown": 0, "lost_production_avoided_gbp": 0})
    for c in RESPONSES + ["protected_waiting_for_shutdown"]:
        out[c] = out[c].astype(int)
    return out.reset_index()
