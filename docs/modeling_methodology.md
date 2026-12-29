# Modeling methodology

Phase 2 studies whether public vulnerability characteristics can rank CVEs that appear in the official CISA KEV catalog. The study supports investigation priority. It does not decide company-specific remediation.

## Business problem

Security teams cannot investigate every published CVE. KEV membership is confirmed exploitation evidence, but it arrives after CISA has already listed the CVE. A team that waits only for KEV reacts late. CVSS measures technical severity. EPSS estimates near-term exploitation probability. Neither score knows which products a company runs.

The user of this study is a vulnerability-management analyst or security data analyst. The decision is which CVEs deserve investigation first when analyst capacity is limited.

| Error | Cost |
|---|---|
| False positive | Analyst time is spent reviewing a CVE that is not on the current KEV snapshot. |
| False negative | A KEV CVE stays outside the review queue. |

A missed known-exploited CVE usually costs more than one extra review. Ranking and recall at a fixed capacity therefore matter more than accuracy.

A new model is useful only if it ranks KEV-associated CVEs better than CVSS, and only if that comparison is interpreted next to EPSS. Beating CVSS is not enough to claim that the model should replace EPSS.

## Experimental design

Two designs were considered.

**Experiment A. Retrospective KEV membership.** This is the first implemented study. The target is `cisa_kev_official`. Class 1 means the CVE is on the official KEV snapshot `2026.12.28`. Class 0 means it is not on that snapshot. Class 0 is not proof that a CVE was never exploited. Experiment A studies association and ranking inside the current snapshot. It is not a validated forecast of future exploitation.

**Experiment B. Future KEV inclusion.** This is the better predictive question: will a CVE that is not yet in KEV enter the catalog within 90 days? It is not the primary experiment yet. The local snapshot has KEV `dateAdded`, but it does not have historical EPSS files or point-in-time CVSS, CWE, and descriptions. Current NVD fields cannot be assumed to have existed on a past prediction date. Experiment B waits until those point-in-time inputs are collected. No historical values are fabricated.

KEV `dateAdded` is the catalog date, not the date exploitation began.

## Target and population

- Population: 416,489 scored CVEs.
- Target: `cisa_kev_official`.
- Positive class: 1,870 CVEs, 0.449%.
- The local Kaggle `cisa_kev` column is unused. It is `False` on every scored row.
- Current `epss_score` and `epss_perc` are excluded from model features. They remain available only as a descriptive comparator.

## Split strategy

Experiment A uses a stratified train, validation, and test split with `random_state=42`. The split preserves the rare positive rate. Each `cve_id` appears once.

A random stratified split is suitable for association and ranking inside this snapshot. It is not a forecast. A later publication-period check will test whether patterns learned on older CVEs still rank newer CVEs.

The test set stays closed until the final model comparison. Trial models are selected on validation Average Precision.

## Leakage controls

| Risk | Handling |
|---|---|
| Current EPSS after exploitation or KEV inclusion | Excluded from features. Used only as a descriptive comparator. |
| KEV membership and KEV metadata | Target only. No `dateAdded`, due date, ransomware flag, or required action. |
| Descriptions updated after exploitation | Excluded from the first structured model. |
| CVSS, CWE, or descriptions revised after exploitation | Residual risk is acknowledged. Current fields are a snapshot, not a point-in-time record. |
| Age calculated from the wrong date | Age uses calendar days from the parsed publication date to 2026-12-28. |
| Duplicate CVEs across splits | One row per `cve_id`. Uniqueness is asserted before splitting. |
| Preprocessing fitted before the split | Encoders, imputers, and later model preprocessing are fit on training data only. |
| Sampling before the split | No sampling before the split. |
| Selecting rows with future information | The scored population is used in full. Class 0 rows are not dropped because they look unexploited. |

Excluding EPSS does not remove every post-event signal.

## Baselines

All rankings use `cve_id` as the deterministic tie-break. EPSS is not used to break CVSS ties.

1. Constant prevalence ranking: the no-skill floor.
2. CVSS-only ranking by `base_score`.
3. Exploitability ranking by within-version percentile, because CVSS v2 and v3.x use different exploitability scales.
4. Current EPSS ranking, labeled as a descriptive comparator.

Missing EPSS is ranked last. It is never treated as zero.

## Metrics

Primary selection metric: Average Precision.

Capacity metrics: Precision@K, Recall@K, and Lift@K at 100, 500, 1,000, and 5,000, plus the top 1%, 5%, and 10% of the evaluation population.

Accuracy is not used for selection. A model that labels every CVE as non-KEV is about 99.55% accurate and useless. ROC-AUC is a reference metric only.

Thresholds, when used later, will be chosen on validation data only.

## Class imbalance

The first modeling pass compares the original class distribution and class-weighted models. SMOTE is not applied by default. Any later sampling stays inside training folds.

On this snapshot, the original-distribution random forest had the highest validation Average Precision. The fully weighted LightGBM ranking collapsed, so class weight is not assumed to help a ranking metric.

## Trial and test results

These numbers come from the executed `notebooks/02-Classification.ipynb`.

Validation Average Precision:

| Model | Average Precision |
|---|---:|
| Random forest | 0.17343 |
| XGBoost | 0.16046 |
| LightGBM | 0.15190 |
| Weighted XGBoost | 0.14584 |
| Balanced random forest | 0.13935 |
| Logistic regression | 0.05287 |
| Balanced logistic regression | 0.03480 |
| Weighted LightGBM | 0.00902 |
| Dummy | 0.00449 |

The selected model is the original-distribution random forest. Train Average Precision is 0.28372. Test Average Precision is 0.19882. The train gap shows overfitting.

On the test set of 83,298 CVEs with 374 KEV CVEs:

| Strategy | Average Precision | Recall@1000 | KEV captured in top 1,000 |
|---|---:|---:|---:|
| Constant prevalence | 0.00449 | Not applicable | Not applicable |
| CVSS only | 0.01230 | 0.00535 | 2 |
| Technical random forest, from Phase 3 | 0.05495 | 0.24064 | 90 |
| Full random forest | 0.19882 | 0.36364 | 136 |
| Current EPSS, descriptive only | 0.37283 | 0.57487 | 215 |

A random queue of 1,000 would be expected to contain 4.49 KEV CVEs, which is 1,000 × prevalence. The constant-prevalence ranking has only tied scores. The deterministic tie-break orders them by CVE ID, which is not a random queue, so no capture is reported for it.

The table is saved in `reports/historical_test_comparison.csv` and `reports/historical_test_capacity.csv`. `scripts/export_historical_test.py` rebuilds both from the saved models. The technical forest was trained on 333,191 development rows with tuned settings, and the full forest on 249,893 training rows. The difference between those two rows is therefore not a clean ablation.

The forests rank KEV CVEs better than CVSS. They do not beat current EPSS. Age and publication year lead the forest importance, which fits a retrospective snapshot: older CVEs have had more time to enter KEV.

## Validation baselines from the first executed pass

These numbers come from `notebooks/02-Classification.ipynb` on the validation set of 83,298 CVEs, with 374 official KEV CVEs. Rankings use `cve_id` as the tie-break. The test set stayed closed.

| Strategy | Average Precision | ROC-AUC | Recall@1000 | KEV captured in top 1,000 |
|---|---:|---:|---:|---:|
| Constant prevalence, tied scores ordered by CVE ID | 0.00449 | 0.500 | 0.00267 | 1 |
| CVSS only | 0.01135 | 0.745 | 0.00000 | 0 |
| Exploitability within version | 0.00627 | 0.562 | 0.03743 | 14 |
| Current EPSS, descriptive only | 0.35260 | 0.945 | 0.51872 | 194 |

CVSS-only ranking captures no validation KEV CVE in the top 1,000 because many CVEs share `base_score` 10.0 and the tie-break is `cve_id`. Current EPSS ranks KEV CVEs much higher, but it remains a descriptive comparator. It is not a model feature in Experiment A.

## Limitations

- Experiment A does not predict future KEV inclusion.
- Current CVSS, CWE, and descriptions may contain post-event updates.
- Public intelligence does not measure asset presence, exposure, or business impact.
- EPSS comparison is descriptive in Experiment A because current EPSS is not a point-in-time feature.
