import pandas as pd
import pytest

from riskrank import model as M


@pytest.fixture(scope="module")
def d():
    return M.load()


@pytest.fixture(scope="module")
def f(d):
    return M.score(d)


def test_every_matched_finding_is_scored(d, f):
    assert len(f) == d["findings"].asset_id.notna().sum()
    assert f.business_risk.notna().all()
    assert f.likelihood.between(0, 1).all()


def test_formula_by_hand():
    d = {
        "assets": pd.DataFrame([{"asset_id": "A", "name": "a", "criticality": 4, "exposure_zone": "Internet-facing"},
                                {"asset_id": "B", "name": "b", "criticality": 1, "exposure_zone": "Isolated OT"}]),
        "cve_catalogue": pd.DataFrame([{"cve_id": "X", "cvss": 7.0, "epss": 0.5, "kev": True},
                                       {"cve_id": "Y", "cvss": 10.0, "epss": 0.01, "kev": False}]),
        "vulnerabilities": pd.DataFrame([{"finding_id": "1", "asset_id": "A", "cve_id": "X"},
                                         {"finding_id": "2", "asset_id": "B", "cve_id": "Y"}]),
    }
    f = M.score(d).set_index("finding_id")
    # 10 x (0.45 + 0.40*0.5 + 0.15*0.7) x 1.0 = 7.55
    assert f.at["1", "business_risk"] == pytest.approx(7.55)
    # 1 x (0.40*0.01 + 0.15*1.0) x 0.35 = 0.0539
    assert f.at["2", "business_risk"] == pytest.approx(0.054, abs=1e-3)
    # The CVSS 10 finding wins on CVSS but loses on business risk
    assert f.at["2", "rank_cvss"] == 1 and f.at["1", "rank_business"] == 1


def test_likelihood_weights_are_normalised():
    assert sum(M.Weights(kev=1, epss=1, cvss=2).likelihood_weights()) == pytest.approx(1)
    with pytest.raises(ValueError):
        M.Weights(kev=0, epss=0, cvss=0).likelihood_weights()


def test_higher_tier_or_exposure_never_lowers_risk(f):
    # Same CVE: a more critical or more exposed asset must never score lower
    g = f[f.cve_id == f.cve_id.iloc[0]]
    for (_, a) in g.iterrows():
        for (_, b) in g.iterrows():
            if a.criticality >= b.criticality and a.exposure >= b.exposure:
                assert a.business_risk >= b.business_risk


def test_weights_change_the_ranking(d):
    base = M.top_n(M.score(d), "business").finding_id.tolist()
    cvss_only = M.Weights(kev=0, epss=0, cvss=1, impact={1: 1, 2: 1, 3: 1, 4: 1},
                          exposure={z: 1 for z in M.EXPOSURE})
    # With impact and exposure flattened and only CVSS in likelihood, both methods agree
    f2 = M.score(d, cvss_only)
    assert (f2.rank_business == f2.rank_cvss).all()
    assert M.top_n(f2, "business").finding_id.tolist() != base


def test_business_top20_favours_exploited_critical(f):
    before, after = M.top_n(f, "cvss"), M.top_n(f, "business")
    assert after.kev.sum() > before.kev.sum()
    assert (after.criticality == 4).sum() > (before.criticality == 4).sum()


def test_incident_check(d, f):
    check = M.incident_check(f, d["incidents"])
    assert len(check) == len(d["incidents"])
    s = M.incident_summary(check, len(f)).set_index("method")
    assert s.loc["Business risk (proposed)", "in top 20"] > s.loc["CVSS severity (today)", "in top 20"]
    assert s.loc["Business risk (proposed)", "median rank"] < s.loc["CVSS severity (today)", "median rank"]


def test_unknown_asset_id_is_rejected(d):
    bad = dict(d, findings=pd.concat([d["findings"], pd.DataFrame(
        [{"finding_id": "VF-X", "asset_ref": "x", "asset_id": "NOPE", "cve_id": "CVE-2099-1001",
          "matched_on": "asset ID", "match_confidence": 1.0}])]))
    with pytest.raises(ValueError):
        M.score(bad)


def test_unmatched_findings_are_left_out_of_the_ranking(d, f):
    unmatched = d["findings"].matched_on.eq("unmatched")
    assert unmatched.sum() > 0
    assert len(f) == (~unmatched).sum()
    assert not f.finding_id.isin(d["findings"][unmatched].finding_id).any()


def test_confidence_is_product_of_its_parts(f):
    expected = (f.match_confidence * f.criticality_confidence * f.freshness).round(2)
    assert (f.confidence == expected).all()
    assert f.confidence.between(0, 1).all()
