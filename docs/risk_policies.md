# Risk policies and KPI definitions

These rules are project settings for the CyberRiskIQ dashboard. They are not universal cybersecurity standards.

## Populations

| Population | Definition |
|---|---|
| Scored CVEs | One row per CVE in the enriched snapshot. |
| Investigation list | KEV, or EPSS of at least 10%. Missing EPSS is excluded unless the CVE is in KEV. |
| Watchlist | KEV, or High/Critical severity with EPSS of at least 10%. |
| Risk register | Records stored in the browser. The four starting records are examples. |

The watchlist is the priority investigation KPI. The investigation list is wider so lower-severity CVEs with high EPSS remain reviewable.

## Scoring

Risk score = likelihood × impact. Both scales run from 1 to 5.

| Level | Score |
|---|---|
| Low | 1-4 |
| Medium | 5-14 |
| Critical | 15-25 |

A score of 5 is Medium.

Inherent risk is the assessment before controls. Residual risk is the assessment after controls currently in place. Residual scores are entered by the user. They are not calculated from a control-effectiveness percentage.

On migration, an older record that stored one likelihood and one impact copies those values into both inherent and residual fields and marks residual as not reassessed.

## Appetite and treatment

- Open: any status other than Closed. Accepted risks stay open.
- Above appetite: open, and residual score 15 or more.
- Overdue: open, not Accepted, due date before the snapshot date. Records without a due date are excluded. The denominator is the count of open, non-accepted records that have a due date. If that count is zero, the KPI is Unavailable.
- Completion rate: Closed records divided by records in scope. Accepted is not completed remediation.
- On-time completion: Closed records whose completion date is on or before the due date, divided by Closed records that have both dates. If none have both dates, the metric is Unavailable.
- Review: an Accepted risk needs a review date. A review within 30 days, already past, or missing, needs attention.

## Treatment strategies

Mitigate, Avoid, Transfer, and Accept.

## Escalation

Leadership attention covers:

- Critical residual risks without a treatment plan
- Risks above appetite
- Overdue treatments
- Open risks without an owner
- Blocked treatments
- Acceptances due for review

## Public CVE scales

The vulnerability landscape compares CVSS severity with EPSS. Those public scales are not organizational likelihood or impact. A CVE becomes a register risk only after exposure, asset, impact, and owner are confirmed.

## Unavailable history

The snapshot has no second dated extract. EPSS changes, CVSS revisions, watchlist additions and removals, and newly scored CVEs are not measured. Publication dates and KEV addition dates are recorded events, not snapshot-to-snapshot changes.
