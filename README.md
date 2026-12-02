# Are we fixing what matters?

A small tool that answers the CISO's question for a made-up industrial company. It takes the same open
vulnerability findings and ranks them two ways, side by side:

* **Before:** by CVSS severity, which is how most remediation queues are worked today.
* **After:** by **business risk = impact × likelihood × exposure**.

It then checks both rankings against past incidents: where did the flaw each incident exploited sit in
the queue?

A second tab deals with the data underneath: separate IT and OT inventories, assets named differently by
each tool, and missing criticality ratings. Every score carries a **confidence** and an **as of** date,
and each business unit gets a **data quality scorecard**.

The **Action plan** and **By facility** tabs answer the COO: findings are grouped into fix actions, each
gets one of four responses using downtime costs and planned shutdowns, and the plan is fitted to what a
48-person team can actually do.

The **CFO view** closes the loop on "spend hasn't reduced incidents": four board measures that track
outcomes, and a what-if that runs each investment option through the same ranking and plan to compare
cost, risk removed and payback.

![Before/after screen](docs/screenshot.png)

## Run it

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py          # opens http://localhost:8501
pytest -q                     # 40 tests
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

## Real-world data gaps

Real inventories don't line up, so before anything is scored `riskrank/data_gaps.py` does three things.

**1. One asset list from two inventories.** The IT inventory keys on `AS-001` IDs and hostnames. The OT
tool keys on tags like `SUZ/PLC/056` and has no hostnames. Both go into one list.

**2. Tie every finding to an asset.** Scanners name the same asset in different ways. Each finding is
matched in this order, and the method sets how far the link is trusted:

| Matched on | Example | Confidence |
|---|---|---|
| Asset ID or OT tag, ignoring case and punctuation | `as-001`, `SUZ-PLC-056` | 1.0 |
| Hostname, with any domain removed | `BHM-WEB-003`, `bhm-web-003.asterion.example` | 0.9 |
| IP address, only if exactly one asset has it (IPs get reused) | `10.20.4.17` | 0.7 |
| Nothing matches | `old-srv-893` | left out of the ranking and put on a clean-up list |

**3. Fill in missing criticality.** The first source that has a value wins. A missing rating is never
assumed to be low.

| Source | Rule | Confidence |
|---|---|---|
| Inventory | The rating as recorded | 1.0 |
| Application register | The highest-criticality application the host supports | 0.8 |
| Site downtime cost (OT only) | £150k+/hour → 4, £90k+ → 3, otherwise 2 | 0.6 |
| Network zone | Internet-facing, production IT or OT bridged to IT → 3 | 0.5 |
| Default | 2 | 0.3 |

**Confidence and "as of".** Each score's confidence = match confidence × criticality confidence ×
freshness. Freshness is 1.0 if the asset record was updated in the 45 days before the extract date
(1 Dec 2026), 0.8 within 90 days, and 0.6 if older. The record's date is shown as **as of**. Confidence
does not change the risk score. It tells you which high-risk findings to verify before acting on them.

**Scorecard.** For each business unit: owners recorded, criticality rated in the inventory, records
updated in the last 45 days, findings matched on ID, and a quality score (the average of the four).

![Data quality tab](docs/data-quality.png)

## Action plan: "don't stop production"

`riskrank/action_plan.py` turns ranked findings into work.

**1. Group findings into fix actions.** One vendor update closes every CVE in that product, so findings
are grouped by (fix, site, IT or OT). 385 findings become 63 actions.

**2. Choose a response.** The action's worst finding decides how urgent it is. For OT, the cost of
stopping now is the longest production stop the fix needs at that site (PLC 3h, HMI 1h, robot
controller 6h, historian 0h because historians run in pairs) × the site's downtime cost per hour.

| Response | When (defaults, all sliders) |
|---|---|
| **Patch now** | Worst risk ≥ 3, and IT, or OT that costs under £25k to stop now |
| **Protect, then patch at shutdown** | Worst risk ≥ 3, OT, and stopping now costs more. A compensating control now (block or isolate the exposed service, add monitoring) removes 50% of the risk; the patch goes into the next planned shutdown long enough for it |
| **Schedule** | Worst risk ≥ 0.75: next monthly patch cycle (IT) or next shutdown (OT) |
| **Accept and record** | Worst risk < 0.75: record the decision and an owner, review in 90 days |

**3. Fit the plan to the team.** The team has 48 people, but most of each week goes on operations,
projects and incidents. Only IT patching (18 × 4h a week), network (8 × 3h) and OT engineering (8 × 3h)
have fixing hours; 14 analysts and leads have none. Urgent actions are placed first, highest risk first,
in the earliest week with hours left. Scheduled actions then fill what remains, most risk removed per hour
first. OT patches only go into a planned shutdown long enough for them, done by a crew of 4 OT
engineers for the length of the shutdown. Whatever does not fit waits for the next period, and the plan
says so. Effort: 1.5h per IT asset, 4h per OT asset, plus 2h per action for the change and testing; 3h of
network time for a compensating control.

**4. View by facility.** For each site: downtime cost, next shutdown, actions by response, risk open and
removed, OT fixes protected and waiting for a later shutdown, and the production loss avoided.

![Action plan tab](docs/action-plan.png)

## CFO view: "show me the return"

`riskrank/investment.py` measures outcomes, not activity, and prices each investment the same way.

**Board measures** (today, and after this period's plan)

| Measure | Today | After 4-week plan | Why it matters |
|---|---|---|---|
| Known-exploited flaws open on reachable critical systems (tier 3-4) | 33 | 0 | The flaws attackers use now, on the systems the business depends on |
| Sites where a known-exploited OT flaw is reachable from IT, unprotected | 4 | 1 | Each is a route to a line stoppage like INC-03 |
| Business risk left open (index, today = 100) | 100 | 23 | Direction of travel; should fall every period |
| Past incident flaws the queue puts in its top 20 (of 6) | 0 (CVSS) | 3 (business risk) | Would we have closed the door? |

A protected finding counts as mitigated, not open. Isolated OT is not counted as reachable.

**Investment options.** Each option changes the inputs the way the investment would change the estate,
then the whole pipeline (score, actions, plan) runs again:

| Option | What changes | Cost (illustrative) |
|---|---|---|
| Segment OT from IT at CLE and SUZ | 8 OT assets move from "OT bridged to IT" to "Isolated OT" | £350k per site, one-off |
| Two contract IT patching specialists | +60 IT patching hours a week | £850/day × 220 days each, every year |
| Asset inventory clean-up tool | Ratings confirmed, records kept current, scanner refs reconciled, 14 unmatched findings resolved | £180k, one-off |
| Extra planned shutdown where none is due | 8h stop at LYO and SUZ in week 2 | Lost production: 8h × the site's cost per hour |

**Putting a value on risk.** Incident losses in the last 12 months were £3.75m. Expected loss is assumed to
move in line with the average business risk open over a plan period (the midpoint of open at the start
and at the end), so a 10% cut in that is worth £375k a year. Payback = one-off cost ÷ (loss avoided per
year − annual cost). This values a permanent cut (segmentation) and faster fixing (more hours, more
shutdowns) on the same scale.

| Option | Risk reduction | Loss avoided / yr | Payback |
|---|---|---|---|
| Segment OT at CLE and SUZ | 10.5% | £394k | 1.8 years |
| Two contractors | 2.4% | £89k | Never (costs £374k a year) |
| Inventory tool | 0% | £0 | No risk payback: buys confidence (median 0.70 → 1.00) |
| Extra shutdowns | 3.5% | £131k | 18 years (£2.4m of lost production) |
| All four | 16.4% | £615k | 14 years |

![CFO view](docs/cfo-view.png)

## The data (all made up)

| File | Rows | Contents |
|---|---|---|
| `data/it_inventory.csv` | 52 | IT assets: ID, hostname, IP, site, business unit, zone, owner, criticality, last updated |
| `data/ot_inventory.csv` | 26 | OT assets: tag, IP, site, business unit, zone, owner, criticality, last updated |
| `data/applications.csv` | 9 | Application register: criticality and supporting hosts (incomplete) |
| `data/sites.csv` | 5 | Sites with business unit and downtime cost per hour |
| `data/vulnerabilities.csv` | 399 | Scanner findings: asset reference (ID, hostname, FQDN or IP) + CVE |
| `data/cve_catalogue.csv` | 43 | CVSS, EPSS and KEV for each CVE |
| `data/incidents.csv` | 6 | Past incidents, the CVE exploited, the asset hit and the cost |
| `data/maintenance_windows.csv` | 9 | Planned production shutdowns per site over the next 12 weeks, with length in hours |
| `data/team.csv` | 48 | The security team: skill, site and remediation hours per week |

The CVE catalogue also gives each CVE's product and the vendor fix (`fix_id`) that closes it, and the OT
inventory gives each asset's equipment type.

The generator builds one clean picture of the estate, then degrades it business unit by business unit.
Industrial Automation, the recent acquisition, has the weakest records: 35% of assets rated, 47% updated
recently, 71% with an owner.

CVE IDs use the year 2099 so they can't be mistaken for real advisories. The catalogue has three kinds
of flaw: "loud" ones (CVSS 9+, almost never exploited), known-exploited ones (mid-to-high CVSS, high
EPSS), and an ordinary long tail. Five incidents used a known-exploited flaw; one used an ordinary flaw on
a lab workstation, so the check shows a case that **neither** method would have caught.

## What the default settings show

| | CVSS top 20 | Business-risk top 20 |
|---|---|---|
| Known-exploited flaws | 0 | 20 |
| Tier-4 (critical) assets | 5 | 17 |
| Past-incident flaws in the top 20 | 0 of 6 | 3 of 6 (5 of 6 in the top 50) |
| Median rank of past-incident flaws | 255 | 23 |
| Findings below 0.5 confidence | | 8 of 20 (6 of them in Industrial Automation) |

## Demo script (about 10 minutes)

1. **Set up the question.** "The team fixes the highest CVSS scores first. Is that the work that
   reduces risk?" Point at the left list: every row is a CVSS 10, all tied at rank 1, eight of them on office
   workstations, and none known to be exploited.
2. **Show the right list.** Same findings, ranked by impact × likelihood × exposure. Every row is
   known-exploited, and 17 of 20 sit on critical systems: remote access, the order portal, PLCs bridged
   to the IT network. The two lists share no findings.
3. **Run the incident check.** "If we had worked either list, would we have closed the door before past
   incidents?" Under CVSS, none of the six incident flaws reach the top 50. Under business risk, three
   are in the top 20 and five in the top 50. The VPN ransomware flaw moves from rank 301 to 2.
4. **Be honest about the miss.** INC-06 (lab workstation, ordinary flaw) ranks low under both methods.
   Prioritisation reduces risk; it does not remove it. That gap is what other controls are for.
5. **Show it is transparent.** Open "Why does a finding rank where it does?" and pick the VPN finding:
   every number is visible. Then move the KEV slider to 0 and CVSS to 1: the right list drifts towards the
   left one. The weights are a business decision, and the tool makes the trade-off visible.
6. **Pre-empt "but your data is wrong".** Point at the conf column: 8 of the top 20 are below 0.5, and
   6 of those 8 are in Industrial Automation. Open the Data quality tab: that business unit has rated
   only 35% of its assets and updated under half its records in the last 45 days. "The ranking says where
   to look first. The confidence says where to check the data first."
7. **Show how gaps were filled.** 28 of 78 assets had no rating. Expand "Assets whose criticality was
   filled in": each one says where its tier came from (application register, site downtime cost, zone or
   default 2, never low). 14 findings match no asset at all; they sit on the clean-up list, not hidden.
8. **Answer the COO: "don't stop production".** Open Action plan. 385 findings became 63 fix actions.
   All 17 urgent actions start in the 4-week plan, and 77% of the risk is removed. The plan stops no
   production outside planned shutdowns. Patching every urgent OT fix now would have cost £4.3m of lost
   production; instead those sites get a compensating control in week 1 and the patch in the next
   shutdown long enough for it.
9. **Show the trade-offs.** Set team hours to 50%: risk removed falls from 77% to 63%, but every urgent
   action still starts, so scheduled work is what slips. Raise "Stop production now only if it costs under"
   and watch OT actions move from protect to patch now.
10. **Go by facility.** Open By facility and pick Suzhou: the most expensive site to stop (£160k an hour)
    has only one shutdown, on 11 Feb, so two urgent OT fixes stay protected until then. That is the
    conversation to have with the site manager.
11. **Show the CFO the return.** Open CFO view. The board measures are outcomes: known-exploited flaws
    on reachable critical systems go from 33 to 0, and the queue would have caught 3 of 6 past incident
    flaws instead of none. That is the answer to "spend hasn't reduced incidents": the spend wasn't
    aimed. Then the options: segmenting two sites pays back in under two years; contractors don't pay
    for themselves on risk alone; extra shutdowns are the most expensive way to buy risk; the inventory
    tool buys confidence, not risk reduction, which is still worth it if the board won't trust the
    numbers otherwise. Change an assumption under "Assumptions" and the table reruns.

## Not in this version

SOC alert triage, supplier risk and FAIR loss modelling.

## Layout

```
app.py                   Streamlit screen (Before / after, Action plan, By facility, CFO view, Data quality)
riskrank/data_gaps.py    build_assets(), match_findings(), data_quality()
riskrank/model.py        load(), score(), top_n(), incident_check(), incident_summary()
riskrank/action_plan.py  build_actions(), choose_response(), plan(), summary(), by_facility()
riskrank/investment.py   board_measures(), apply_option(), compare()
scripts/make_data.py     seeded generator for data/
tests/test_data_gaps.py  matching, criticality filling, freshness and scorecard tests
tests/test_model.py      formula, ranking, confidence and incident-check tests
tests/test_action_plan.py responses, grouping, capacity limits, shutdown-only OT patching, facility view
tests/test_investment.py board measures, each option's effect and cost, payback, inputs left unchanged
```
