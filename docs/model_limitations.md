# Model limitations

These limits apply to the Phase 2 forest and the Phase 3 robustness study.

## Target and snapshot

- The target is membership in the official KEV snapshot 2026.12.28.
- Class 0 is not proof that a CVE was never exploited.
- KEV `dateAdded` is the catalog date, not the date exploitation began.
- 261 KEV CVEs were added to KEV before NVD publication in the earlier audit.

## Temporal confounding

- Age and publication year are almost the same signal.
- Older CVEs have had more opportunity to enter KEV.
- The KEV rate is higher in the 5-10 year group than in the newest group, and lower again after 10 years.
- The full model is much stronger on older cohorts than on 2025-2026 CVEs.
- Removing temporal features does not remove every source of bias.

## Post-event information

- Current CVSS, CWE, and descriptions may have been updated after exploitation or KEV inclusion.
- Current EPSS is a descriptive comparator only. It is not a point-in-time feature.
- No historical EPSS file is local, so no past EPSS value was invented.

## Evaluation limits

- The original test set has already been inspected. It is a historical benchmark, not an untouched holdout.
- Cross-validation and publication cohorts are retrospective checks.
- No independent future holdout is available in this snapshot.
- A single train-validation split is unstable at a 0.449% positive rate. Full-model fold Average Precision ranged from 0.13647 to 0.18541.

## Model behavior

- Impurity importance favors continuous fields such as age.
- Permutation and SHAP agree that age, CWE count, and year lead the full model.
- The technical model keeps some ranking power, but its Average Precision is far below the full model.
- Tuning did not produce a material gain.
- Calibration did not improve the already small Brier score.
- Forest scores are not probabilities of future exploitation.

## Business limits

- Public intelligence does not measure asset presence, exposure, or business impact.
- Beating CVSS is not enough to replace EPSS. No operational gain over EPSS was demonstrated, so the model score does not enter any queue.
- A high-scoring non-KEV CVE may still deserve review.
- This phase does not produce a company-specific patch order.
