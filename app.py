"""Before/after risk ranking: "are we fixing what matters?"

Run:  streamlit run app.py
"""
import pandas as pd
import streamlit as st

from riskrank import model as M

st.set_page_config(page_title="Are we fixing what matters?", layout="wide")


@st.cache_data
def _data():
    return M.load()


d = _data()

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
    st.divider()
    st.caption("All data is made up. CVE IDs use the year 2099 so they can't be mistaken for real ones.")

if kev + epss + cvss == 0:
    st.error("Set at least one likelihood weight above zero.")
    st.stop()

w = M.Weights(kev=kev, epss=epss, cvss=cvss, impact=impact, exposure=exposure)
f = M.score(d, w)
k, e, c = w.likelihood_weights()

st.title("Are we fixing what matters?")
st.caption(f"{len(f)} open findings on {f.asset_id.nunique()} assets, ranked two ways. "
           f"Likelihood = {k:.2f} × KEV + {e:.2f} × EPSS + {c:.2f} × CVSS/10.")

before, after = M.top_n(f, "cvss", top), M.top_n(f, "business", top)
m1, m2, m3 = st.columns(3)
m1.metric("Known-exploited flaws in the list", f"{int(after.kev.sum())} of {top}",
          f"{int(after.kev.sum() - before.kev.sum()):+d} vs CVSS list")
m2.metric("Critical (tier 4) assets in the list", f"{int((after.criticality == 4).sum())} of {top}",
          f"{int((after.criticality == 4).sum() - (before.criticality == 4).sum()):+d} vs CVSS list")
overlap = len(set(before.finding_id) & set(after.finding_id))
m3.metric("Findings in both lists", f"{overlap} of {top}")

cols = {"rank": "#", "name": "asset", "criticality": "tier",
        "exposure_zone": "zone", "cve_id": "CVE", "cvss": "CVSS", "epss": "EPSS", "kev": "KEV",
        "business_risk": "risk"}
fmt = {"EPSS": "{:.3f}", "CVSS": "{:.1f}", "risk": "{:.2f}"}

left, right = st.columns(2)
with left:
    st.subheader("Before: sorted by CVSS")
    st.caption("How the queue is worked today. Tied scores share a rank.")
    t = before.assign(rank=before.rank_cvss)[list(cols)].rename(columns=cols)
    st.dataframe(t.style.format(fmt), hide_index=True, width="stretch", height=35 * (top + 1) + 3)
with right:
    st.subheader("After: sorted by business risk")
    st.caption("Impact × likelihood × exposure.")
    t = after.assign(rank=after.rank_business)[list(cols)].rename(columns=cols)
    st.dataframe(t.style.format(fmt), hide_index=True, width="stretch", height=35 * (top + 1) + 3)

st.divider()
st.subheader("Incident check: would either list have caught past incidents?")
st.caption("Each past incident exploited one flaw on one asset. This is where that finding ranks today "
           "under each method (1 = fix first). Tied CVSS scores share the best rank, which flatters CVSS.")
check = M.incident_check(f, d["incidents"])
st.dataframe(M.incident_summary(check, len(f), tuple(sorted({top, 50}))),
             hide_index=True, width="stretch")
detail = check[["incident_id", "description", "name", "exploited_cve", "cvss", "epss", "kev",
                "criticality", "rank_cvss", "rank_business", "business_impact_gbp"]]
st.dataframe(detail.rename(columns={"name": "asset", "exploited_cve": "CVE", "criticality": "tier",
                                    "rank_cvss": "CVSS rank", "rank_business": "risk rank",
                                    "business_impact_gbp": "impact (£)"})
             .style.format({"epss": "{:.3f}", "cvss": "{:.1f}", "impact (£)": "£{:,.0f}"}),
             hide_index=True, width="stretch")

with st.expander("Why does a finding rank where it does?"):
    pick = st.selectbox("Finding", f.sort_values("rank_business").finding_id,
                        format_func=lambda i: f"{i}: {f.set_index('finding_id').at[i, 'name']} / "
                                              f"{f.set_index('finding_id').at[i, 'cve_id']}")
    r = f.set_index("finding_id").loc[pick]
    st.markdown(
        f"**{r['name']}** ({r.business_service}, tier {r.criticality}, {r.exposure_zone}) has **{r.cve_id}**.\n\n"
        f"- Impact: tier {r.criticality} → **{r.impact:g}**\n"
        f"- Likelihood: {k:.2f} × KEV {int(r.kev)} + {e:.2f} × EPSS {r.epss:.3f} + {c:.2f} × CVSS {r.cvss}/10 "
        f"= **{r.likelihood:.3f}**\n"
        f"- Exposure: {r.exposure_zone} → **{r.exposure:g}**\n"
        f"- Business risk = {r.impact:g} × {r.likelihood:.3f} × {r.exposure:g} = **{r.business_risk:.2f}**\n\n"
        f"Rank by CVSS: **{r.rank_cvss}**. Rank by business risk: **{r.rank_business}**.")
