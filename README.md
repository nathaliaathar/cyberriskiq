# CyberRiskIQ — Vulnerability Intelligence for Remediation Priority

Published dashboard: https://nathaliaathar.github.io/cyberriskiq/

Security teams cannot remediate every published vulnerability. This project builds a public vulnerability intelligence view that helps analysts understand the CVE landscape and compare prioritization rules based on severity, exploitation likelihood, and confirmed exploitation.

The current phase is Experiment A robustness: feature ablation, cross-validation, and explainability for retrospective official KEV membership. An offline HTML dashboard presents the results. An AI security analyst remains a later phase.

## Business problem

Public catalogs publish far more CVEs than a security team can handle at once. CVSS severity is widely used to sort that queue, but severity does not say whether attackers are likely to exploit a vulnerability, or whether exploitation has already been confirmed. A team that patches only by CVSS can spend scarce effort on severe-looking CVEs while missing vulnerabilities with stronger exploitation signals.

CyberRiskIQ is designed to support one decision:

**Which published vulnerabilities should a security analyst investigate first, and what evidence supports that order?**

## What this project can and cannot decide

This project can:

- Describe the public CVE landscape
- Compare CVSS, EPSS, and CISA KEV as prioritization signals
- Show where those signals disagree
- Summarize weakness types and affected vendors or products
- Test whether a KEV ranking model is using technical fields or mostly exposure time

This project cannot:

- Tell a company which of its own assets are exposed
- Measure patch compliance, SLA performance, or mean time to remediation
- Compute organizational risk

Those decisions need inventory, scanner, and remediation data that are not in the current sources.

## Dataset

| Item | Detail |
|---|---|
| Source | [Kaggle: CVE, CISA KEV & EPSS Datasets](https://www.kaggle.com/datasets/francescomanzoni/vulnerability-management-datasets) |
| Version inspected | 329 |
| Local snapshot | Downloaded 28 December 2026 |
| Extra source | Official CISA KEV catalog, version 2026.12.28 |
| Files | `cve_cisa_epss_enriched_dataset.csv`, `cve_corpus.csv`, `data/raw/cisa_known_exploited_vulnerabilities.json` |
| License | Apache 2.0 for the Kaggle dataset |
| Grain | One row per CVE in each Kaggle file |

The enriched file contains CVSS, EPSS, and publication fields for 416,489 CVEs. That scored table is the EDA analysis population. The corpus file is joined only to attach descriptions, CWE mappings, and CPE mappings.

Important limitation: the local `cisa_kev` column is `False` for every row, including all 1,870 CVEs in the official CISA KEV catalog. The analysis therefore joins the official CISA feed and leaves the Kaggle files unchanged.

## Main findings from the executed EDA

- High or Critical labels cover 208,186 CVEs, 49.99% of the scored catalog.
- Official KEV membership covers 1,870 CVEs, 0.45% of the scored catalog. 235 of those KEV CVEs are Medium or Low.
- Median EPSS is 0.00628. Only 4.3% of CVEs with an EPSS score reach 0.10.
- Pearson correlation between CVSS and EPSS is 0.157. Spearman correlation is 0.255.
- The top-1,000 CVSS and EPSS queues share only 95 CVEs. The CVSS queue contains 72 KEV CVEs; the EPSS queue contains 568.
- `CWE-79` is the most common official weakness category, with 51,412 unique CVEs.

These findings support a combined review rule: confirmed KEV first, then severity and EPSS together. They do not replace asset matching.

## Classification and model

Experiment A asks which current vulnerability characteristics are associated with official KEV membership. The notebook `notebooks/02-Classification.ipynb` follows four review sections: classification EDA, feature handling, trial models, and the final model.

The selected model is an original-distribution random forest, chosen by validation Average Precision.

| Split | Average Precision |
|---|---:|
| Train | 0.28372 |
| Validation | 0.17343 |
| Test | 0.19882 |

Test set: 83,298 CVEs, 374 official KEV CVEs.

| Strategy | Average Precision | Recall@1000 | KEV captured in top 1,000 |
|---|---:|---:|---:|
| Constant prevalence | 0.00449 | 0.00000 | 0 |
| CVSS only | 0.01230 | 0.00535 | 2 |
| Random forest | 0.19882 | 0.36364 | 136 |
| Current EPSS, descriptive only | 0.37283 | 0.57487 | 215 |

The forest ranks KEV CVEs better than CVSS. It does not beat current EPSS. Train Average Precision is higher than test Average Precision, so the forest overfits. Age and publication year lead the importance table, which fits a retrospective KEV snapshot.

## Model robustness

Phase 3 asks whether that forest learned technical vulnerability characteristics or mainly historical exposure time. The notebook is `notebooks/03-Model-Robustness.ipynb`. Development data are the original train and validation rows: 333,191 CVEs, 1,496 positives. The original test set stays a historical benchmark.

Mean five-fold Average Precision on development data:

| Feature set | Mean AP | Std AP | Mean Recall@1000 |
|---|---:|---:|---:|
| Full model, with age and year | 0.16794 | 0.01981 | 0.37902 |
| Technical model, no age or year | 0.04710 | 0.00436 | 0.24465 |
| CVSS only | 0.01773 | 0.00211 | 0.09024 |
| Temporal only | 0.01675 | 0.00461 | 0.06953 |

Temporal features alone do not reproduce the full ranking. Technical features remain above CVSS-only, and CWE raises CVSS-only Average Precision from 0.01773 to 0.04710. Models C and E used the same columns, so their scores match.

The full model's out-of-fold Average Precision falls from 0.67789 on 1988-2014 CVEs to 0.03084 on 2025-2026 CVEs. On development out-of-fold rankings, the top 1,000 captures 262 KEV CVEs for the full model, 84 for the technical model, 0 for CVSS, and 502 for current EPSS.

The retained Phase 3 model is the technical random forest. Its historical test benchmark is Average Precision 0.05495 and 90 KEV CVEs in the top 1,000. That test set has already been inspected.

## Risk management screening

`notebooks/04-Risk-Management.ipynb` applies the five risk-management steps to the public CVE snapshot. It uses the same 1-5 scales as the dashboard tracker. The result is a screening queue, not company risk.

The first-pass queue has 18,176 CVEs:

1. 366 KEV CVEs with known ransomware use
2. 1,504 other KEV CVEs
3. 15,480 Critical-zone CVEs that are not KEV and are reachable over the network
4. 826 other Critical-zone CVEs

High or Critical severity covers 208,067 placed CVEs. 91.7% of them fall outside the Critical zone. The saved queue is `reports/risk_attention_queue.csv`.

## Dashboard

Open `dashboard/CyberRiskIQ_dashboard.html` in a browser, or use the published site at https://nathaliaathar.github.io/cyberriskiq/. It works offline.

The watchlist is KEV, or High/Critical with EPSS of at least 10%. That definition is used by the overview KPI, the default queue filter, and the export flag. The investigation list is wider: 18,335 CVEs, KEV or EPSS of at least 10%.

Public CVE counts and the risk register are shown separately. The register starts with four example risks. Older saved records are migrated without dropping the values already entered. Policy definitions are in `docs/risk_policies.md`.

The previous dashboard is saved as `dashboard/CyberRiskIQ_dashboard_backup_2026-12-29.html`.

Rebuild it after the data or the notebook 02 and 03 reports change:

```bash
python dashboard/build_dashboard.py
```

Edit `dashboard/template.html`, not the generated page. The build stops if its totals do not reconcile.

## Current status

Completed:

- Business understanding
- Cybersecurity glossary
- Dataset inspection and data quality assessment
- Data dictionary
- KPI framework
- Executed EDA notebook: `notebooks/01-EDA.ipynb`
- Modeling methodology and feature dictionary
- Executed classification and model notebook: `notebooks/02-Classification.ipynb`
- Executed robustness notebook: `notebooks/03-Model-Robustness.ipynb`
- Executed risk management notebook: `notebooks/04-Risk-Management.ipynb`

Not started:

- AI security analyst

## Repository layout

```text
Cyber-Risk-Project/
├── data/                     <- Local raw snapshot from Kaggle
│   ├── raw/                  <- Official CISA KEV catalog
│   └── processed/            <- Saved classification split IDs
├── docs/                     <- Business, glossary, KPI, dictionary, quality, approach, model notes
├── notebooks/                <- EDA, classification, robustness, and helpers
├── dashboard/                <- Offline HTML dashboard and its builder
├── models/                   <- Selected model artifacts
├── reports/                  <- Result tables and figures
├── references/               <- Template data dictionary location
├── requirements.txt
└── README.md
```

## Documentation

- [Business understanding](docs/business_understanding.md)
- [Cybersecurity glossary](docs/cybersecurity_glossary.md)
- [KPI framework](docs/kpi_framework.md)
- [Data dictionary](docs/data_dictionary.md)
- [Data quality assessment](docs/data_quality_assessment.md)
- [Analytical approach](docs/analytical_approach.md)
- [Modeling methodology](docs/modeling_methodology.md)
- [Feature dictionary](docs/feature_dictionary.md)
- [Model robustness methodology](docs/model_robustness_methodology.md)
- [Model limitations](docs/model_limitations.md)
- [Risk policies](docs/risk_policies.md)

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Place the two Kaggle CSV files in `data/`. Keep the official CISA KEV JSON in `data/raw/`.

`data/cve_corpus.csv` is not stored in this repository. The file is 350 MB, and GitHub rejects files larger than 100 MB. Download it from the Kaggle dataset linked above. `data/cve_cisa_epss_enriched_dataset.csv` is included.

Run the EDA notebook, the classification notebook, the robustness notebook, and the risk management notebook from the `notebooks/` folder with a Python environment that includes the packages in `requirements.txt`.

## Reproducibility

- Keep the raw CSV files unchanged.
- Record the Kaggle version, CISA catalog version, and download date.
- Parse `published_date` with mixed datetime formats.
- Do not treat missing EPSS as zero.
- Do not use the local `cisa_kev` flag. Use the official CISA catalog.
- Re-running on a newer Kaggle version will change counts.

## Next phase

Review the technical model, the cohort drop on recent CVEs, and the EPSS comparison. Asset matching remains necessary before any company-specific priority list. Experiment B waits for point-in-time inputs.
