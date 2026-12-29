# Project status

**Portfolio release. Status: COMPLETED on the `portfolio-release` branch.** Publication waits for the owner's approval.
Last updated: 29 December 2026

## Conclusion

> Technical vulnerability characteristics contain meaningful information associated with known exploitation. However, the current EPSS score demonstrates stronger retrospective ranking performance than the custom Random Forest models. Although the custom models outperform a CVSS-only ranking and the constant-prevalence baseline, the study does not demonstrate incremental operational value over EPSS. Consequently, the recommended investigation strategy retains CISA KEV and EPSS as the primary exploitation-related signals, with CVSS providing technical severity context. The custom Random Forest is retained as a research and explainability benchmark rather than deployed as an unvalidated operational risk score.

## Recommendation

Review CISA KEV first, then CVEs with an EPSS of at least 10%. Use CVSS as context. Confirm the affected product is in use before opening a risk.

## Completed work

| Area | Result |
|---|---|
| Data | 416,489 scored CVEs. KEV flag rebuilt from the official CISA catalog |
| Analysis | Severity, EPSS, and KEV compared in notebook 01 |
| Model | Classification and robustness studies in notebooks 02 and 03 |
| Screening | Likelihood and impact zones in notebook 04 |
| Product | Offline dashboard with investigation queues and a risk register |
| Quality | Full audit, automated tests, and reproducible charts and screenshots |

## Dashboard functions

- Executive overview, recent activity, and vulnerability landscape
- Watchlist, Investigation List, and Screening Queue with filters and CSV export
- Model performance on two separate evaluation populations, and full-model explainability
- Risk register with inherent and residual scores, deadlines, acceptance review, and CSV export

## Known limitations

- Public data only. No asset inventory, exposure, or company impact
- Retrospective KEV membership, not a forecast
- The historical test set was already inspected
- Both models are weak on recent CVEs
- One snapshot, so changes over time are not measured
- The register is stored in one browser and is not shared between users

## Owner decisions

- Choose a software license. `LICENSE` is empty
- Decide whether to delete the unused copies in `reports/images/`

## Optional enhancements

- Point-in-time KEV prediction
- Asset inventory matching
- Daily snapshots
- AI-assisted investigation based on validated results
