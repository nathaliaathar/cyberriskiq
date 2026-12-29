# CyberRiskIQ

**Vulnerability Intelligence & Risk Management**

A decision-support project that shows security teams which published vulnerabilities to investigate first, and what evidence supports that order.

[Live Dashboard](https://nathaliaathar.github.io/cyberriskiq/) | [Technical Documentation](#technical-documentation-and-reproducibility) | [Notebooks](notebooks)

![Executive overview page of the CyberRiskIQ dashboard, with the conclusion, the recommended investigation order, and headline counts](reports/screenshots/overview.png)

## Executive Summary

**How can security teams prioritize vulnerability investigations when analyst capacity is limited and technical severity alone is insufficient?**

Start with confirmed exploitation (CISA KEV), then likely exploitation (EPSS), and use CVSS as severity context. A machine learning experiment tested whether a custom model could improve on that order.

> Technical vulnerability characteristics contain meaningful information associated with known exploitation. However, the current EPSS score demonstrates stronger retrospective ranking performance than the custom Random Forest models. Although the custom models outperform a CVSS-only ranking and the constant-prevalence baseline, the study does not demonstrate incremental operational value over EPSS. Consequently, the recommended investigation strategy retains CISA KEV and EPSS as the primary exploitation-related signals, with CVSS providing technical severity context. The custom Random Forest is retained as a research and explainability benchmark rather than deployed as an unvalidated operational risk score.

## Key Findings

| Evidence | Result | Implication |
|---|---:|---|
| CVEs rated High or Critical | 208,186 of 416,489 (49.99%) | Severity alone leaves half of the catalog in the queue |
| CVEs with confirmed exploitation (KEV) | 1,870 (0.45%) | Confirmed exploitation is rare enough to review first |
| KEV CVEs rated Medium or Low | 235 | A severity filter would miss them |
| CVEs with an EPSS of at least 10% | 4.3% | Likelihood narrows the queue far more than severity |
| KEV CVEs found in a 1,000-CVE test queue | EPSS 215, technical model 90, CVSS 2 | The model beats CVSS, but EPSS remains the better signal |

## Business Problem

Public catalogs publish more vulnerabilities than any team can investigate. CVSS describes how severe a vulnerability could be. It does not say whether attackers are likely to use it, or already have. A team that works from the highest CVSS score down spends scarce hours on severe-looking CVEs while exploited ones wait.

This project supports one decision: **which published CVEs should an analyst open first?**

## Analytical Approach

```mermaid
flowchart LR
    A[Public CVE data] --> B[Data quality checks and KEV repair]
    B --> C[Severity and likelihood analysis]
    C --> D[Machine learning experiment]
    D --> E[Robustness tests]
    E --> F[Recommendation]
    F --> G[Dashboard and risk register]
```

| Signal | Question it answers | Role here |
|---|---|---|
| CISA KEV | Has exploitation been confirmed? | First priority |
| EPSS | How likely is exploitation in the next 30 days? | Second priority |
| CVSS | How severe could it be technically? | Context |

Terms are explained in the [cybersecurity glossary](docs/cybersecurity_glossary.md).

## Finding 1: Severity Alone Is Insufficient

![Matrix of CVSS severity against EPSS bands, showing that most High and Critical CVEs have an EPSS below 10 percent](reports/figures/executive/01_severity_vs_epss.png)

- 93% of High and Critical CVEs have an EPSS below 10%.
- CVSS and EPSS are weakly related: Pearson 0.157, Spearman 0.255.
- The top 1,000 CVEs by CVSS and the top 1,000 by EPSS share only 95 CVEs.

**Decision:** do not start a queue from severity.

## Finding 2: Machine Learning Adds Signal Beyond CVSS, But Does Not Beat Current EPSS

The experiment asked whether public CVE characteristics can rank the CVEs that are on the KEV list. All rankings use the same historical test set: 83,298 CVEs, of which 374 are in KEV.

![Bar chart of KEV CVEs found in the top 1,000 by each ranking, led by current EPSS with 215 of 374](reports/figures/executive/03_kev_captured_top_1000.png)

| Ranking | Average Precision | KEV found in top 1,000 | Share of 374 |
|---|---:|---:|---:|
| Constant prevalence | 0.00449 | Not applicable | Not applicable |
| CVSS only | 0.01230 | 2 | 0.5% |
| Technical Random Forest | 0.05495 | 90 | 24.1% |
| Full Random Forest, with CVE age | 0.19882 | 136 | 36.4% |
| Current EPSS, descriptive comparator | 0.37283 | 215 | 57.5% |

A random queue of 1,000 would be expected to contain 4.49 KEV CVEs.

> Technical vulnerability characteristics contain meaningful information associated with known exploitation. However, the current EPSS score demonstrates stronger retrospective ranking performance than the custom Random Forest models. Although the custom models outperform a CVSS-only ranking and the constant-prevalence baseline, the study does not demonstrate incremental operational value over EPSS. Consequently, the recommended investigation strategy retains CISA KEV and EPSS as the primary exploitation-related signals, with CVSS providing technical severity context. The custom Random Forest is retained as a research and explainability benchmark rather than deployed as an unvalidated operational risk score.

<details>
<summary>How to read these numbers</summary>

- Average Precision measures ranking quality. It is not accuracy. Labelling every CVE as "not KEV" is about 99.55% accurate and finds nothing.
- The target is membership in the KEV snapshot of 28 December 2026. It is not a forecast.
- EPSS was never a model input. The current score may include information from after a CVE joined KEV, so it is a descriptive comparator.
- The test set was already inspected during the project. It is a historical benchmark, not an untouched holdout.
- The technical model was trained on 333,191 CVEs and the full model on 249,893, with different settings. Use the cross-validation below to compare feature sets.

</details>

## Finding 3: Model Robustness Matters More Than a Higher Score

The full model scored higher. The next question was why.

![Bar chart of Average Precision for four feature sets, showing the full model well above the technical, CVSS-only, and age-only sets](reports/figures/executive/04_feature_ablation.png)

- **Temporal context matters.** Shuffling CVE age and publication year together removes 0.154 of a 0.171 baseline. Older CVEs had more time to enter KEV.
- **Age is not the whole story.** Alone, age and year reach only 0.017. The technical set also adds two CVSS subscores, so the gap is not purely temporal.
- **Weakness data helps.** Adding CWE fields to the same CVSS fields lifts Average Precision from 0.018 to 0.047.
- **Both models are weak on recent CVEs.** For 2025-2026, they reach 0.031 and 0.016. See the [cohort chart](reports/figures/executive/05_cohort_robustness.png).

The technical model is kept for research because it fits the question about technical signal. It is not claimed to generalize better.

## Business Recommendation

1. Review CISA KEV entries first, whatever their severity.
2. Then review the remaining CVEs with an EPSS of at least 10%.
3. Use CVSS to understand technical severity, not to open the queue.
4. Do not use the Random Forest score to prioritize work.
5. Match the queue to an asset inventory before calling anything a company risk.
6. Record confirmed risks with an owner, a treatment, a due date, and an assessed residual score.

| Queue | Rule | CVEs |
|---|---|---:|
| Watchlist | KEV, or High/Critical with EPSS of at least 10% | 14,303 |
| Investigation List | KEV, or EPSS of at least 10% at any severity | 18,335 |
| Screening Queue | KEV, or the Critical zone of the likelihood and impact matrix | 18,176 |

The queues overlap and must not be added. The thresholds are project assumptions, not industry standards.

## Product Demonstration

**Investigation queue: which CVE should an analyst open next?**

![Investigation queue page with the three queue definitions, filters, and CVEs sorted by KEV and EPSS](reports/screenshots/queue.png)

**Risk management: which risks need a leadership decision?** The records shown are synthetic.

![Risk management page with open, critical, overdue, and pending risk counts and a leadership attention list](reports/screenshots/risk-management.png)

**Model performance: is the custom model good enough to use?**

![Model performance page with the conclusion and the historical test comparison of five rankings](reports/screenshots/model.png)

The dashboard is one offline HTML file. Register changes stay in the visitor's browser.

## Data Quality & Trust

The Kaggle dataset has a `cisa_kev` column that is false on every row, including Log4Shell. Used as it is, it would report zero exploited vulnerabilities. The flag was rebuilt by joining the official CISA catalog on CVE ID, and all 1,870 catalog entries matched. The source files were not changed.

- Missing EPSS (282 CVEs) is kept as missing, never as zero.
- The analysis covers the 416,489 CVEs that have a score. The wider corpus has 454,724.
- The dashboard build stops if its totals do not reconcile.

Details are in the [data quality assessment](docs/data_quality_assessment.md) and the [project audit](docs/audit_report.md).

## Scope and Limitations

- Public data only. It does not show which assets a company owns or whether they are exposed.
- A CVE missing from KEV may still have been exploited.
- The model results are retrospective. They do not predict future KEV entries.
- One snapshot cannot show how EPSS or CVSS changed over time.
- The risk register contains synthetic demo records.

More in [model limitations](docs/model_limitations.md).

## Technical Documentation and Reproducibility

| Topic | Document |
|---|---|
| Problem and stakeholders | [Business understanding](docs/business_understanding.md) |
| Data | [Data dictionary](docs/data_dictionary.md), [feature dictionary](docs/feature_dictionary.md), [snapshot record](data/SNAPSHOT.md) |
| Method | [Analytical approach](docs/analytical_approach.md), [modeling methodology](docs/modeling_methodology.md), [robustness methodology](docs/model_robustness_methodology.md) |
| KPIs and rules | [KPI framework](docs/kpi_framework.md), [risk policies](docs/risk_policies.md) |
| Project record | [Status](PROJECT_STATUS.md), [plan](PROJECT_PLAN.md), [decisions](DECISIONS.md), [changelog](CHANGELOG.md), [audit](docs/audit_report.md) |

| Notebook | Question |
|---|---|
| [01-EDA](notebooks/01-EDA.ipynb) | Do severity, likelihood, and confirmed exploitation agree? |
| [02-Classification](notebooks/02-Classification.ipynb) | Can public characteristics rank KEV CVEs? |
| [03-Model-Robustness](notebooks/03-Model-Robustness.ipynb) | Why did the full model score higher? |
| [04-Risk-Management](notebooks/04-Risk-Management.ipynb) | Which CVEs deserve attention first? |

**Set up.** Results were verified with Python 3.12.12 and the exact versions in `requirements.txt`.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Rebuild the reports and the dashboard.** The first and third commands need `cve_corpus.csv` (350 MB), which is too large for GitHub. Download version 329 from [Kaggle](https://www.kaggle.com/datasets/francescomanzoni/vulnerability-management-datasets) into `data/`. The charts, the tests, and the published dashboard work without it.

```bash
python scripts/export_historical_test.py
python scripts/build_executive_charts.py
python dashboard/build_dashboard.py
```

Edit `dashboard/template.html`, not the generated pages. The builder writes `dashboard/CyberRiskIQ_dashboard.html` and an identical `index.html`.

**Test.** Browser tests and screenshots need Google Chrome.

```bash
pip install -r requirements-dev.txt
python -m pytest tests
python scripts/capture_screenshots.py
```

**Licensing.** All rights reserved. The code and documents can be viewed and evaluated, but not reused without permission. See [LICENSE](LICENSE). The Kaggle dataset keeps its own license, Apache 2.0.

## Future Work

Optional extensions, not missing parts of this release:

- Point-in-time KEV prediction, using EPSS, CVSS, and CWE values as they were on each date
- Matching to an asset inventory
- Daily snapshots to measure change
- AI-assisted investigation that only reads validated results
