"""Before/after risk ranking ("are we fixing what matters?") and the data gaps behind it.

Run:  streamlit run app.py
"""
import hashlib
import importlib
from pathlib import Path

import pandas as pd
import streamlit as st

from riskrank import action_plan as A
from riskrank import data_gaps as G
from riskrank import investment as I
from riskrank import model as M

st.set_page_config(page_title="Are we fixing what matters?", layout="wide")


def _fingerprint() -> str:
    """A hash of the data files and model code. It changes whenever either changes."""
    h = hashlib.sha256()
    for path in sorted([*M.DATA_DIR.glob("*.csv"), *Path(M.__file__).parent.glob("*.py")]):
        h.update(path.name.encode())
        h.update(path.read_bytes())
    return h.hexdigest()


@st.cache_data
def _data(fingerprint: str):
    # The fingerprint is part of the cache key, so after a redeploy that changes the data or the
    # model, this runs again instead of returning data cached by the old version. A redeploy can
    # also leave the old riskrank modules in memory, so reload them before loading the data.
    importlib.reload(G)
    importlib.reload(M)
    importlib.reload(A)
    importlib.reload(I)
    return M.load()


d = _data(_fingerprint())

with st.sidebar:
    st.header("Formula weights")
    st.caption("business risk = impact × likelihood × exposure")
    st.markdown("**Likelihood** (scaled to sum to 1)")
    kev = st.slider("Known exploited (KEV)", 0.0, 1.0, 0.45, 0.05)
    epss = st.slider("Exploit probability (EPSS)", 0.0, 1.0, 0.40, 0.05)
    cvss = st.slider("Technical severity (CVSS / 10)", 0.0, 1.0, 0.15, 0.05)
    with st.expander("Impact by criticality tier"):
        impact = {t: st.slider(f"Tier {t}", 0.0, 10.0, v, 0.5) for t, v in M.IMPACT.items()}
    with st.expander("Exposure by network zone"):
        exposure = {z: st.slider(z, 0.0, 1.0, v, 0.05) for z, v in M.EXPOSURE.items()}
    top = st.slider("Rows in each list", 10, 50, 20, 5)
    st.header("Action plan")
    weeks = st.slider("Plan period (weeks)", 1, 12, 4)
    act_now = st.slider("Act now at risk ≥", 1.0, 6.0, 3.0, 0.25)
    patch_now_max = st.slider("Stop production now only if it costs under (£k)", 0, 500, 25, 5) * 1_000
    capacity_pct = st.slider("Team remediation hours (% of today)", 50, 200, 100, 10)
    st.divider()
    st.caption("All data is made up. CVE IDs use the year 2099 so they can't be mistaken for real ones.")

if kev + epss + cvss == 0:
    st.error("Set at least one likelihood weight above zero.")
    st.stop()

w = M.Weights(kev=kev, epss=epss, cvss=cvss, impact=impact, exposure=exposure)
f = M.score(d, w)
k, e, c = w.likelihood_weights()

st.title("Are we fixing what matters?")
unmatched = d["findings"][d["findings"].matched_on == "unmatched"]
st.caption(f"Data as of {G.AS_OF:%d %b %Y}. {len(f)} open findings on {f.asset_id.nunique()} assets, ranked two ways. "
           f"{len(unmatched)} findings could not be tied to any asset and are left out (see Data quality).")

tab_rank, tab_plan, tab_fac, tab_cfo, tab_dq = st.tabs(
    ["Before / after", "Action plan", "By facility", "CFO view", "Data quality"])

with tab_rank:
    before, after = M.top_n(f, "cvss", top), M.top_n(f, "business", top)
    m1, m2, m3 = st.columns(3)
    m1.metric("Known-exploited flaws in the list", f"{int(after.kev.sum())} of {top}",
              f"{int(after.kev.sum() - before.kev.sum()):+d} vs CVSS list")
    m2.metric("Critical (tier 4) assets in the list", f"{int((after.criticality == 4).sum())} of {top}",
              f"{int((after.criticality == 4).sum() - (before.criticality == 4).sum()):+d} vs CVSS list")
    overlap = len(set(before.finding_id) & set(after.finding_id))
    m3.metric("Findings in both lists", f"{overlap} of {top}")

    base = {"rank": "#", "name": "asset", "criticality": "tier", "exposure_zone": "zone"}
    cols_before = base | {"cvss": "CVSS", "kev": "KEV", "business_risk": "risk"}
    cols_after = base | {"kev": "KEV", "business_risk": "risk", "confidence": "conf", "as_of": "as of"}
    fmt = {"CVSS": "{:.1f}", "risk": "{:.2f}", "conf": "{:.2f}", "as of": lambda x: f"{x:%d %b %y}"}
    height = 35 * (top + 1) + 3

    left, right = st.columns(2)
    with left:
        st.subheader("Before: sorted by CVSS")
        st.caption("How the queue is worked today. Tied scores share a rank.")
        t = before.assign(rank=before.rank_cvss)[list(cols_before)].rename(columns=cols_before)
        st.dataframe(t.style.format({k: v for k, v in fmt.items() if k in t}), hide_index=True, width="stretch",
                     height=height)
    with right:
        st.subheader("After: sorted by business risk")
        st.caption(f"Impact × likelihood × exposure. Likelihood = {k:.2f} × KEV + {e:.2f} × EPSS + {c:.2f} × CVSS/10. "
                   "Conf is how far to trust the score (verify below 0.5 before acting).")
        t = after.assign(rank=after.rank_business)[list(cols_after)].rename(columns=cols_after)
        st.dataframe(t.style.format({k: v for k, v in fmt.items() if k in t}), hide_index=True, width="stretch",
                     height=height)

    st.divider()
    st.subheader("Incident check: would either list have caught past incidents?")
    st.caption("Each past incident exploited one flaw on one asset. This is where that finding ranks today "
               "under each method (1 = fix first). Tied CVSS scores share the best rank, which flatters CVSS.")
    check = M.incident_check(f, d["incidents"])
    st.dataframe(M.incident_summary(check, len(f), tuple(sorted({top, 50}))),
                 hide_index=True, width="stretch")
    detail = check[["incident_id", "description", "name", "exploited_cve", "cvss", "epss", "kev",
                    "criticality", "confidence", "rank_cvss", "rank_business", "business_impact_gbp"]]
    st.dataframe(detail.rename(columns={"name": "asset", "exploited_cve": "CVE", "criticality": "tier",
                                        "rank_cvss": "CVSS rank", "rank_business": "risk rank",
                                        "business_impact_gbp": "impact (£)"})
                 .style.format({"epss": "{:.3f}", "cvss": "{:.1f}", "confidence": "{:.2f}", "impact (£)": "£{:,.0f}"}),
                 hide_index=True, width="stretch")

    with st.expander("Why does a finding rank where it does?"):
        pick = st.selectbox("Finding", f.sort_values("rank_business").finding_id,
                            format_func=lambda i: f"{i}: {f.set_index('finding_id').at[i, 'name']} / "
                                                  f"{f.set_index('finding_id').at[i, 'cve_id']}")
        r = f.set_index("finding_id").loc[pick]
        st.markdown(
            f"**{r['name']}** ({r.business_unit}, {r.exposure_zone}) has **{r.cve_id}**.\n\n"
            f"- Impact: tier {r.criticality} (from {r.criticality_source}) → **{r.impact:g}**\n"
            f"- Likelihood: {k:.2f} × KEV {int(r.kev)} + {e:.2f} × EPSS {r.epss:.3f} + {c:.2f} × CVSS {r.cvss}/10 "
            f"= **{r.likelihood:.3f}**\n"
            f"- Exposure: {r.exposure_zone} → **{r.exposure:g}**\n"
            f"- Business risk = {r.impact:g} × {r.likelihood:.3f} × {r.exposure:g} = **{r.business_risk:.2f}**\n\n"
            f"Rank by CVSS: **{r.rank_cvss}**. Rank by business risk: **{r.rank_business}**.\n\n"
            f"**Confidence {r.confidence:.2f}** = matched on {r.matched_on} ({r.match_confidence:g}) × criticality "
            f"from {r.criticality_source} ({r.criticality_confidence:g}) × record freshness ({r.freshness:g}, "
            f"as of {r.as_of:%d %b %Y}).")

with tab_dq:
    a, fm = d["assets"], d["findings"]
    st.subheader("Can we trust the ranking?")
    st.caption("The ranking is only as good as the data under it. IT and OT assets come from separate inventories "
               "with different ID formats; scanners name assets by ID, hostname, FQDN or IP; many assets have "
               "no criticality rating.")
    q1, q2, q3, q4 = st.columns(4)
    q1.metric(f"Assets ({(a.asset_class == 'IT').sum()} IT + {(a.asset_class == 'OT').sum()} OT inventory)", len(a))
    q2.metric("Findings tied to an asset", f"{len(fm) - len(unmatched)} of {len(fm)}")
    q3.metric("Criticality filled in", f"{(a.criticality_source != 'inventory').sum()} of {len(a)} assets")
    q4.metric("Ranked findings below 0.5 confidence", f"{(f.confidence < 0.5).sum()} of {len(f)}")

    st.markdown("**Data quality by business unit** (share of records, higher is better)")
    card = G.data_quality(a, fm)
    pct = {c: st.column_config.ProgressColumn(c.replace("_", " "), min_value=0, max_value=1, format="percent")
           for c in ["owner_recorded", "criticality_rated", "updated_last_45_days", "findings_matched_on_id",
                     "quality_score"]}
    st.dataframe(card.rename(columns={"business_unit": "business unit"}), hide_index=True, width="stretch",
                 column_config=pct)

    col_l, col_r = st.columns(2)
    with col_l:
        st.markdown("**How findings were tied to assets**")
        st.dataframe(fm.groupby("matched_on").agg(findings=("finding_id", "size"),
                                                  confidence=("match_confidence", "first"))
                     .reindex(G.MATCH_CONFIDENCE).dropna().astype({"findings": int}).rename_axis("matched on").reset_index(),
                     hide_index=True, width="stretch")
    with col_r:
        st.markdown("**Where each asset's criticality came from** (first source that has a value)")
        st.dataframe(a.groupby("criticality_source").agg(assets=("asset_id", "size"),
                                                         confidence=("criticality_confidence", "first"))
                     .reindex(G.CRIT_CONFIDENCE).dropna().astype({"assets": int}).rename_axis("source").reset_index(),
                     hide_index=True, width="stretch")

    st.markdown(f"**Clean-up list: {len(unmatched)} findings with no matching asset**")
    st.caption("Retired, unmanaged or mistyped assets. They are left out of the ranking until someone identifies them.")
    st.dataframe(unmatched.merge(d["cve_catalogue"], on="cve_id")[["finding_id", "asset_ref", "cve_id", "cvss", "kev",
                                                                   "discovered"]],
                 hide_index=True, width="stretch")

    with st.expander("Assets whose criticality was filled in"):
        filled = a[a.criticality_source != "inventory"]
        st.dataframe(filled[["name", "asset_class", "business_unit", "site", "exposure_zone", "supports_application",
                             "criticality", "criticality_source", "criticality_confidence", "as_of"]]
                     .rename(columns=lambda c: {"criticality": "tier used"}.get(c, c.replace("_", " ")))
                     .style.format({"as of": lambda x: f"{x:%d %b %Y}", "criticality confidence": "{:.1f}"}),
                     hide_index=True, width="stretch")

# --------------------------------------------------------------------------- #
settings = A.PlanSettings(act_now=act_now, patch_now_max_cost=patch_now_max, weeks=weeks)
team = d["team"].assign(remediation_hours_per_week=d["team"].remediation_hours_per_week * capacity_pct / 100)
actions = A.build_actions(f, d["sites"], d["maintenance_windows"], settings)
p = A.plan(actions, team, d["maintenance_windows"], settings)
ps = A.summary(p)

with tab_plan:
    st.subheader("What to fix, when, without stopping production")
    st.caption("Findings are grouped into fix actions: one vendor update, at one site, on IT or OT. Each action gets "
               "one of four responses, then is fitted into the team's hours and the sites' planned shutdowns.")
    p1, p2, p3, p4 = st.columns(4)
    p1.metric("Urgent actions started", f"{ps['urgent_started']} of {ps['urgent_actions']}",
              help="Patch now, or protect now and patch at the next shutdown")
    p2.metric(f"Risk removed in {weeks} weeks", f"{ps['share_removed']:.0%}",
              help=f"{ps['risk_removed']:,.0f} of {ps['risk_total']:,.0f} business-risk points")
    p3.metric("Lost production avoided", f"£{(ps['cost_if_patched_now'] - ps['cost_of_plan']) / 1e6:,.1f}m",
              help="Cost of stopping lines now for every urgent OT fix, minus what this plan stops")
    p4.metric("Protected, waiting for a later shutdown", ps["protected_waiting"])

    rules = pd.DataFrame({
        "response": A.RESPONSES,
        "rule (on the action's worst finding)": [
            f"Risk ≥ {act_now:g}; IT, or OT costing under £{patch_now_max / 1000:,.0f}k to stop now",
            f"Risk ≥ {act_now:g}; OT costing more. Control now ({settings.protect_share:.0%} of risk), patch at shutdown",
            f"Risk ≥ {settings.schedule:g}: next monthly cycle (IT) or next shutdown (OT)",
            f"Risk < {settings.schedule:g}: record the decision, review in 90 days"],
        "actions": [int((p.response == r).sum()) for r in A.RESPONSES],
    })
    st.dataframe(rules, hide_index=True, width="stretch")

    st.markdown(f"**Team capacity over {weeks} weeks** ({len(d['team'])} people; most of each week goes on "
                "operations, projects and incidents)")
    people = d["team"].groupby("skill").agg(people=("person_id", "size"),
                                            hours_per_person_per_week=("remediation_hours_per_week", "first"))
    cap = people.assign(hours_available=pd.Series(ps["hours_available"]),
                        hours_used=pd.Series(ps["hours_used"])).fillna(0)
    cap = cap[cap.hours_available > 0]
    cap.loc["OT shutdown crews"] = [settings.shutdown_crew, None, ps["shutdown_hours_available"],
                                    ps["shutdown_hours_used"]]
    st.dataframe(cap.reset_index().rename(columns=lambda c: c.replace("_", " ")), hide_index=True, width="stretch",
                 column_config={"hours per person per week": st.column_config.NumberColumn(format="%.1f"),
                                "hours available": st.column_config.NumberColumn(format="%.0f"),
                                "hours used": st.column_config.NumberColumn(format="%.0f")})
    st.caption(f"Not shown: {int(people[people.hours_per_person_per_week == 0].people.sum())} people with no "
               f"fixing hours (vulnerability analysts and team leads). Shutdown crews: {settings.shutdown_crew} OT engineers on "
               "site for each planned shutdown in the period.")

    pick = st.multiselect("Show responses", A.RESPONSES, default=[A.PATCH_NOW, A.PROTECT, A.SCHEDULE])
    show = p[p.response.isin(pick)]
    st.dataframe(show[["action_id", "action", "response", "when", "status", "kev_findings", "worst_risk",
                       "risk_removed", "effort_hours", "disruption_cost_now", "confidence", "reason"]]
                 .rename(columns={"action_id": "#", "kev_findings": "KEV", "worst_risk": "worst risk",
                                  "effort_hours": "hours", "risk_removed": "risk removed",
                                  "disruption_cost_now": "cost to stop now (£)", "confidence": "conf"})
                 .style.format({"worst risk": "{:.2f}", "risk": "{:.1f}", "risk removed": "{:.1f}",
                                "cost to stop now (£)": "£{:,.0f}", "conf": "{:.2f}", "hours": "{:.1f}"}),
                 hide_index=True, width="stretch", height=560)

with tab_fac:
    st.subheader("By facility")
    st.caption("What is open at each site, what the plan does there, and the production it avoids stopping. "
               "Waiting = protected now, patch at a shutdown after the plan period. Loss avoided = cost of stopping "
               "now for the urgent OT fixes the plan moves to a shutdown.")
    fac = A.by_facility(p, d["sites"], d["maintenance_windows"])
    short = {"site_name": "name", "business_unit": "business unit", "downtime_cost_per_hour_gbp": "downtime £/h",
             "next_shutdown": "next shutdown", "shutdown_hours": "hours", A.PATCH_NOW: "patch now",
             A.PROTECT: "protect", A.SCHEDULE: "schedule", A.ACCEPT: "accept", "risk_open": "risk open",
             "risk_removed_in_plan": "risk removed", "protected_waiting_for_shutdown": "waiting",
             "lost_production_avoided_gbp": "loss avoided"}
    st.dataframe(fac.drop(columns="site").rename(columns=short)
                 .style.format({"downtime £/h": "£{:,.0f}", "loss avoided": "£{:,.0f}",
                                "risk open": "{:.1f}", "risk removed": "{:.1f}"}),
                 hide_index=True, width="stretch")
    site = st.selectbox("Site", fac.site, format_func=lambda x: f"{x}: {fac.set_index('site').at[x, 'site_name']}")
    mw = d["maintenance_windows"]
    st.caption("Planned shutdowns: " + ", ".join(f"{pd.Timestamp(r.start):%d %b} ({r.hours}h)"
                                                 for r in mw[mw.site == site].itertuples()))
    st.dataframe(p[p.site == site][["action_id", "action", "worst_risk", "response", "when", "status",
                                    "disruption_cost_now"]]
                 .rename(columns={"action_id": "#", "worst_risk": "worst risk",
                                  "disruption_cost_now": "cost to stop now (£)"})
                 .style.format({"worst risk": "{:.2f}", "cost to stop now (£)": "£{:,.0f}"}),
                 hide_index=True, width="stretch")

# --------------------------------------------------------------------------- #
@st.cache_data(show_spinner="Running each investment option through the plan...")
def _compare(fingerprint: str, options: tuple, a: I.Assumptions, w: M.Weights, s: A.PlanSettings, pct: int):
    dd = _data(fingerprint)
    dd = dict(dd, team=dd["team"].assign(remediation_hours_per_week=dd["team"].remediation_hours_per_week * pct / 100))
    return I.compare(dd, list(options), a, w, s)


with tab_cfo:
    st.subheader("Show me the return")
    st.caption("Spend has risen but incidents have not fallen, because spend was never tied to the risk it removes. "
               "These measures track outcomes, not activity, and each investment option is run through the same "
               "ranking and plan so its effect is measured the same way.")

    st.markdown("**Board measures**")
    bm = I.board_measures(f, p, d["incidents"])
    st.dataframe(bm.rename(columns={"after_plan": f"after {weeks}-week plan"}), hide_index=True, width="stretch")

    st.markdown("**Investment options**")
    picked = st.multiselect("Options", list(I.OPTIONS), default=list(I.OPTIONS), format_func=I.OPTIONS.get)
    with st.expander("Assumptions (illustrative, change them)"):
        c1, c2, c3 = st.columns(3)
        seg_cost = c1.number_input("Segmentation cost per site (£)", 0, 2_000_000, 350_000, 50_000)
        day_rate = c2.number_input("Contractor day rate (£)", 0, 2_000, 850, 50)
        tool_cost = c3.number_input("Inventory tool cost (£)", 0, 1_000_000, 180_000, 20_000)
    assumptions = I.Assumptions(segmentation_cost_per_site=seg_cost, contractor_day_rate=day_rate,
                                inventory_tool_cost=tool_cost)
    if picked:
        t = _compare(_fingerprint(), tuple(picked), assumptions, w, settings, capacity_pct)
        st.caption(f"Money value of risk: incident losses in the last 12 months were £{t.attrs['annual_loss'] / 1e6:,.2f}m. "
                   "Expected loss is assumed to move in line with the average business risk open over a plan period, "
                   "so a 10% cut in that risk is worth 10% of £" f"{t.attrs['annual_loss'] / 1e6:,.2f}m a year.")
        payback = ["" if i == 0 else "never" if pd.isna(y) else f"{y:.1f}" for i, y in enumerate(t.payback_years)]
        show = t.assign(payback=payback)[["option", "verdict", "one_off_cost", "annual_cost", "risk_reduction",
                                          "annual_loss_avoided", "payback", "kev_critical_open", "ot_sites_exposed",
                                          "median_confidence", "change"]]
        st.dataframe(show.rename(columns={"one_off_cost": "one-off cost", "annual_cost": "annual cost",
                                          "risk_reduction": "risk reduction", "annual_loss_avoided": "loss avoided / yr",
                                          "payback": "payback (years)", "kev_critical_open": "KEV critical open",
                                          "ot_sites_exposed": "OT sites exposed", "median_confidence": "confidence",
                                          "change": "what changes"})
                     .style.format({"one-off cost": "£{:,.0f}", "annual cost": "£{:,.0f}", "risk reduction": "{:.1%}",
                                    "loss avoided / yr": "£{:,.0f}", "confidence": "{:.2f}"}),
                     hide_index=True, width="stretch")
        st.caption("KEV critical open and OT sites exposed are the first two board measures after the plan with that "
                   "option; confidence is the median score confidence. Payback = one-off cost ÷ (loss avoided per year "
                   "− annual cost); never means the yearly benefit does not cover the running cost.")
