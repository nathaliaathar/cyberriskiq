# Project status

Phase: Experiment A model robustness  
Status: COMPLETED  
Last updated: 29 December 2026

## Completed

- Inspected the local Kaggle snapshot, version 329
- Documented business problem, stakeholders, and glossary
- Documented schema, grain, joins, and data quality issues
- Defined intelligence KPIs and excluded operational KPIs that the data cannot support
- Added the official CISA KEV catalog as a separate raw source
- Executed `notebooks/01-EDA.ipynb` with 0 errors
- Saved EDA figures under `reports/figures/`
- Approved Experiment A methodology for retrospective KEV membership
- Wrote `docs/modeling_methodology.md` and `docs/feature_dictionary.md`
- Rebuilt and executed `notebooks/02-Classification.ipynb` with classification EDA, trial models, and the final model, with 0 errors
- Saved `models/selected_model.joblib`
- Executed `notebooks/03-Model-Robustness.ipynb` with 0 errors
- Wrote `docs/model_robustness_methodology.md` and `docs/model_limitations.md`
- Saved `models/robust_selected_model.joblib`
- Built `dashboard/CyberRiskIQ_dashboard.html` from project data with `dashboard/build_dashboard.py`
- Added the Risk Management Tracker tab to the dashboard, with an editable example risk register. Review pending
- Executed `notebooks/04-Risk-Management.ipynb` with 0 errors and saved `reports/risk_attention_queue.csv`
- Redesigned the dashboard into executive, intelligence, model, and administration pages. Watchlist definition aligned. Review pending
- Fixed dashboard event binding so risk filters, register export, and the risk drawer attach after the page elements exist

## Key EDA results

- Scored population: 416,489 unique CVEs. The corpus is a support table for CWE, CPE, and description, not a second analysis population
- High or Critical: 208,186 CVEs, 49.99%
- Official KEV: 1,870 CVEs, 0.45%
- EPSS median: 0.00628
- Top-1,000 CVSS and EPSS overlap: 95 CVEs

## Key classification results

Validation set: 83,298 CVEs, 374 official KEV CVEs. Selected model: original-distribution random forest.

- Validation Average Precision: 0.17343
- Train Average Precision: 0.28372
- Test Average Precision: 0.19882
- Test Recall@1000: 0.36364; KEV captured in top 1,000: 136
- Test CVSS-only KEV captured in top 1,000: 2
- Test current EPSS descriptive KEV captured in top 1,000: 215

## Key robustness results

Development set: 333,191 CVEs, 1,496 official KEV CVEs. Five stratified folds. Historical test kept as a benchmark only.

- Mean CV Average Precision, full model: 0.16794
- Mean CV Average Precision, technical model: 0.04710
- Mean CV Average Precision, CVSS only: 0.01773
- Mean CV Average Precision, temporal only: 0.01675
- Full-model cohort Average Precision: 0.67789 on 1988-2014, 0.03084 on 2025-2026
- Development top-1,000 KEV capture: full model 262, technical model 84, CVSS 0, current EPSS 502
- Retained model: technical random forest
- Historical test benchmark for the retained model: Average Precision 0.05495, 90 KEV CVEs in the top 1,000

## Key risk-management results

Placed population: 416,207 CVEs with EPSS or KEV. 282 CVEs have no EPSS and are not KEV.

- First-pass queue: 18,176 CVEs, 4.4% of placed CVEs
- Queue order: 366 ransomware KEV, 1,504 other KEV, 15,480 network Critical-zone, 826 other Critical-zone
- High or Critical severity outside the Critical zone: 190,820 of 208,067, 91.7%
- Critical-zone CVEs missing from the dashboard watchlist: 3,873
- Top 1,000 KEV capture: CVSS 72, risk score 468, EPSS 568

## Next step

Review the technical model, the recent-cohort drop, and the EPSS comparison. Experiment B and asset matching remain later work.

## Out of scope for this phase

- AI agent
- Databricks or application development
- Experiment B future KEV prediction
