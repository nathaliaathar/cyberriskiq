# Project plan

| Phase | Objective | Acceptance check | Status |
|---|---|---|---|
| 1. Business and data understanding | Define the decision, the sources, and the KPIs | KEV repaired, grain and joins verified | COMPLETED |
| 2. Exploratory analysis | Test whether severity is a good proxy for exploitation | Results recomputed from the source files | COMPLETED |
| 3. Classification experiment | Rank KEV CVEs from public characteristics | Compared with CVSS, constant prevalence, and EPSS | COMPLETED |
| 4. Robustness study | Explain where the model's ranking comes from | Ablation, cohorts, and importance documented | COMPLETED |
| 5. Risk screening | Turn public signals into a review order | Queue counts and overlaps verified | COMPLETED |
| 6. Dashboard and risk register | Support analyst and leadership decisions | Browser tests pass | COMPLETED |
| 7. Audit and portfolio release | Make the project credible and reproducible | Audit issues corrected or listed for the owner | COMPLETED |

Publication to the live site waits for the owner's approval.

## Optional later phases

These are extensions, not missing parts of the release.

- Point-in-time KEV prediction. It needs historical EPSS, CVSS, and CWE values.
- Asset inventory matching. It needs company data.
- Daily snapshots.
- AI-assisted investigation based on validated results.
