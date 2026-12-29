# Model robustness methodology

Phase 3 asks whether the Phase 2 random forest learned technical vulnerability characteristics associated with KEV membership, or mainly historical exposure time.

## Research questions

- How much ranking power comes from temporal features?
- How much ranking power remains in technical characteristics?
- Does CWE information improve ranking beyond CVSS?
- Does performance hold across publication cohorts?
- Does the model improve a limited investigation queue over simple rankings?
- Which KEV and non-KEV CVEs are hard to rank?

These questions matter because an analyst queue that mostly recovers older CVEs is not the same as a queue that recognizes technical exploitation patterns.

## Audit of the Phase 2 experiment

The saved files confirm the Phase 2 report:

| Item | Verified value |
|---|---|
| Scored CVEs | 416,489 |
| Positive class | 1,870, rate 0.00449 |
| Selected model | Random forest, 100 trees, max depth 16, no class weight |
| Train Average Precision | 0.28372 |
| Validation Average Precision | 0.17343 |
| Test Average Precision | 0.19882 |
| Test ROC-AUC | 0.90769 |
| Age impurity importance | 0.35041 |
| Year impurity importance | 0.18752 |

Development data are the original train and validation rows: 333,191 CVEs, 1,496 positives. The original test set stays a historical benchmark. It has already been inspected.

Age and publication year have correlation -0.998976. They are two encodings of the same snapshot timing.

On development rows, KEV rate by age group is:

| Age group | CVEs | KEV | Rate |
|---|---:|---:|---:|
| 0-1 year | 89,233 | 242 | 0.00271 |
| 1-3 years | 67,527 | 296 | 0.00438 |
| 3-5 years | 42,996 | 232 | 0.00540 |
| 5-10 years | 69,509 | 534 | 0.00768 |
| 10 years or more | 63,926 | 192 | 0.00300 |

Older CVEs have had more time to enter KEV, but the rate is not strictly increasing. CVEs older than 10 years have a lower rate than the 5-10 year group. Recent publication years also have lower rates: 2026 development rows have rate 0.00272.

This is temporal confounding. It is not the same as putting `cisa_kev_official` or KEV `dateAdded` into the features. Removing age does not remove later CVSS or CWE updates.

## Feature ablation

All ablation models use the same random forest settings and the same five stratified development folds.

| Model | Included | Excluded |
|---|---|---|
| A full | Phase 2 inputs, including age, year, CVSS fields, and CWE flags | Exploitability and impact, as in Phase 2 |
| B temporal | Age and publication year | All technical fields |
| C technical | CVSS fields, exploitability, impact, version group, CWE count, placeholder, top 15 CWE flags | Age and year |
| D CVSS | CVSS fields, exploitability, impact, version group | Temporal and CWE fields |
| E CVSS + CWE | Same columns as Model C | Age and year |

Under the Phase 3 definitions used here, Model C and Model E contain the same columns. Their scores therefore match. The useful CWE comparison is Model D versus Model E.

Top CWE flags are chosen inside each fold's training rows.

## Cross-validation results

| Feature set | Mean AP | Std AP | Mean ROC-AUC | Mean Recall@1000 |
|---|---:|---:|---:|---:|
| A full | 0.16794 | 0.01981 | 0.91588 | 0.37902 |
| C technical | 0.04710 | 0.00436 | 0.89045 | 0.24465 |
| E CVSS + CWE | 0.04710 | 0.00436 | 0.89045 | 0.24465 |
| D CVSS | 0.01773 | 0.00211 | 0.81193 | 0.09024 |
| B temporal | 0.01675 | 0.00461 | 0.68545 | 0.06953 |

The full model ranks best, and its result depends heavily on temporal context. Temporal features alone do not reproduce that ranking. The gap between Models A and C is not purely temporal, because Model C removes age and year and also adds the exploitability and impact subscores. Technical features alone remain well above CVSS-only and temporal-only. Models D and E share folds and settings and differ only in 17 weakness fields, so the gain from 0.01773 to 0.04710 can be attributed to CWE.

The full model is less stable across folds than the technical model. Cross-validation on this retrospective snapshot does not establish future predictive performance.

## Publication cohorts

Out-of-fold Average Precision falls sharply for newer cohorts.

| Cohort | Full model AP | Technical model AP |
|---|---:|---:|
| 1988-2014 | 0.67789 | 0.41118 |
| 2015-2019 | 0.29594 | 0.07882 |
| 2020-2022 | 0.10452 | 0.07592 |
| 2023-2024 | 0.03300 | 0.03047 |
| 2025-2026 | 0.03084 | 0.01646 |

The full model's advantage is largest in older cohorts. Both models are weaker on 2025-2026 CVEs.

## Importance and errors

On a held-out development split, permutation importance is led by age, CWE count, and publication year. The split holds 66,639 CVEs. Shuffling age and year together lowers Average Precision by 0.15431 on average, from a baseline of 0.17105. This analysis explains the full model, not the retained technical model.

SHAP on a 400-row sample also ranks age, CWE count, and year first. These values describe the fitted forest. They are not causal effects.

High-scoring non-KEV examples are mostly older High CVEs. Low-scoring KEV examples are mostly newer Medium or High CVEs. A high score on a non-KEV CVE is not proof that the CVE was never exploited.

## Tuning, calibration, and queues

A small randomized search did not improve the full model on the original validation split: 0.17885 before tuning, 0.16668 after. The technical model moved from 0.04794 to 0.04805.

Uncalibrated Brier score on a development evaluation split is 0.004146. Sigmoid and isotonic calibration did not improve it. Mean uncalibrated score is 0.00446, close to the observed rate 0.00448. These scores are retrospective KEV membership scores.

On development out-of-fold rankings, the top 1,000 captures:

| Strategy | KEV captured |
|---|---:|
| Expected random | 4.49 |
| CVSS only | 0 |
| Exploitability within version | 26 |
| Technical model | 84 |
| Full model | 262 |
| Current EPSS, descriptive | 502 |

Removing temporal features reduces queue capture, but the technical queue still beats CVSS, exploitability, and random expectation.

## Selected model

The retained Phase 3 model is the technical random forest, Model C, with the small tuned settings that did not use class weight. It is retained as a research benchmark because the question is about technical signal, the full model's advantage depends heavily on temporal context and older cohorts, and the technical model ranks better than CVSS. This is not a claim that it generalizes better. It is not used to prioritize work.

The historical test benchmark for that technical model is Average Precision 0.05495 and 90 KEV CVEs in the top 1,000. This is not an untouched holdout.

## Future KEV inclusion

Predicting whether a CVE will enter KEV within 90 days is a different task from classifying current KEV membership. The current snapshot cannot answer it.

A later experiment would need:

1. A prediction date for each CVE, such as NVD publication or a later review date.
2. CVSS, CWE, and description fields as they existed on that date.
3. Historical EPSS as of that date. The current EPSS column cannot be used as a past value.
4. KEV `dateAdded` from the official catalog, used only as the outcome date.
5. A complete 90-day window after the prediction date. CVEs whose window is still open must stay unlabeled.
6. A time-based split, so later CVEs are not used to train a model scored on earlier dates.

The positive class would be KEV inclusion within 90 days after the prediction date. Class 0 would mean the CVE was not added in that window, not that it was never exploited.

This phase does not train that model. Current CVSS, CWE, and EPSS may already include later updates.
