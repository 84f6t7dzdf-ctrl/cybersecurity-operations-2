"""Before/after risk ranking ("are we fixing what matters?") and the data gaps behind it.

Run:  streamlit run app.py
"""
import hashlib
import importlib
from pathlib import Path

import pandas as pd
import streamlit as st

from riskrank import data_gaps as G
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

tab_rank, tab_dq = st.tabs(["Before / after", "Data quality"])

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
