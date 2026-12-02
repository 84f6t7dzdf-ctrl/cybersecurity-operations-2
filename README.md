# Are we fixing what matters?

A small tool that answers the CISO's question for a made-up industrial company. It takes the same open
vulnerability findings and ranks them two ways, side by side:

* **Before:** by CVSS severity, which is how most remediation queues are worked today.
* **After:** by **business risk = impact × likelihood × exposure**.

It then checks both rankings against past incidents: where did the flaw each incident exploited sit in
the queue?

![Before/after screen](docs/screenshot.png)

## Run it

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py          # opens http://localhost:8501
pytest -q                     # 8 tests
```

The data is already in `data/`. To rebuild it (seeded, so you get the same files): `python scripts/make_data.py`.

## The formula

| Part | Inputs | Values |
|---|---|---|
| **Impact** | Asset criticality tier (1 low to 4 critical) | 1, 3, 6, 10 |
| **Likelihood** | 0.45 × KEV + 0.40 × EPSS + 0.15 × CVSS/10 | 0 to 1 |
| **Exposure** | Where the asset sits on the network | Internet-facing 1.0, OT bridged to IT 0.8, production IT 0.6, corporate IT 0.5, isolated OT 0.35 |

* **KEV** (known exploited, 1 or 0) gets the largest weight because attackers are already using the flaw.
* **EPSS** is the estimated chance of exploitation in the next 30 days.
* **CVSS** still counts, but only as a small part of likelihood. It measures how bad a flaw *could* be,
  not how likely it is to be used, or what it would hit.
* Impact steps up steeply (1 to 10) so a flaw on a critical system outranks the same flaw on a workstation.

Every weight is a slider in the sidebar. Likelihood weights are scaled to sum to 1. The expander at the
bottom of the page breaks down any single finding's score, line by line.

## The data (all made up)

| File | Rows | Contents |
|---|---|---|
| `data/assets.csv` | 78 | IT and OT assets with site, business service, network zone and criticality tier |
| `data/vulnerabilities.csv` | 385 | Open findings: one asset + one CVE each |
| `data/cve_catalogue.csv` | 43 | CVSS, EPSS and KEV for each CVE |
| `data/incidents.csv` | 6 | Past incidents, the CVE exploited, the asset hit and the cost |

CVE IDs use the year 2099 so they can't be mistaken for real advisories. The catalogue has three kinds
of flaw: "loud" ones (CVSS 9+, almost never exploited), known-exploited ones (mid-to-high CVSS, high
EPSS), and an ordinary long tail. Five incidents used a known-exploited flaw; one used an ordinary flaw on
a lab workstation, so the check shows a case that **neither** method would have caught.

## What the default settings show

| | CVSS top 20 | Business-risk top 20 |
|---|---|---|
| Known-exploited flaws | 0 | 20 |
| Tier-4 (critical) assets | 5 | 18 |
| Past-incident flaws in the top 20 | 0 of 6 | 3 of 6 (5 of 6 in the top 50) |
| Median rank of past-incident flaws | 255 | 25 |

## Demo script (about 3 minutes)

1. **Set up the question.** "The team fixes the highest CVSS scores first. Is that the work that
   reduces risk?" Point at the left list: every row is a CVSS 10, all tied at rank 1, eight of them on office
   workstations, and none known to be exploited.
2. **Show the right list.** Same findings, ranked by impact × likelihood × exposure. Every row is
   known-exploited, and 18 of 20 sit on critical systems: remote access, the order portal, PLCs bridged
   to the IT network. The two lists share no findings.
3. **Run the incident check.** "If we had worked either list, would we have closed the door before past
   incidents?" Under CVSS, none of the six incident flaws reach the top 50. Under business risk, three
   are in the top 20 and five in the top 50. The VPN ransomware flaw moves from rank 301 to 2.
4. **Be honest about the miss.** INC-06 (lab workstation, ordinary flaw) ranks low under both methods.
   Prioritisation reduces risk; it does not remove it. That gap is what other controls are for.
5. **Show it is transparent.** Open "Why does a finding rank where it does?" and pick the VPN finding:
   every number is visible. Then move the KEV slider to 0 and CVSS to 1: the right list drifts towards the
   left one. The weights are a business decision, and the tool makes the trade-off visible.

## Not in this version

Data matching and quality checks, credit for compensating controls, an action plan, OT shutdown planning,
a CFO view, SOC alerts, suppliers and FAIR. These are planned for later pull requests.

## Layout

```
app.py                Streamlit screen
riskrank/model.py     load(), score(), top_n(), incident_check(), incident_summary()
scripts/make_data.py  seeded generator for data/
tests/test_model.py   formula, ranking and incident-check tests
```
