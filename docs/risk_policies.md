# Risk policies and KPI definitions

These rules are project settings for the CyberRiskIQ dashboard. They are not universal cybersecurity standards.

## Investigation order

1. CISA KEV: exploitation is confirmed.
2. EPSS: probability of exploitation in the next 30 days.
3. CVSS: technical severity, used as context.

The custom Random Forest does not enter any queue. This is a deliberate product decision, because the study did not show an operational gain over EPSS. KEV, EPSS, CVSS, and the model score are never added or multiplied into one ranking.

## Populations

| Population | Definition | CVEs |
|---|---|---:|
| Scored CVEs | One row per CVE in the enriched snapshot. | 416,489 |
| Watchlist | KEV, or High/Critical severity with EPSS of at least 10%. | 14,303 |
| Investigation List | KEV, or EPSS of at least 10%. Missing EPSS is excluded unless the CVE is in KEV. | 18,335 |
| Screening Queue | KEV, or the Critical zone of the public likelihood and impact matrix. | 18,176 |
| Risk register | Records stored in the browser. The starting records are synthetic. | Not applicable |

The queues overlap. The thresholds are project assumptions.

## Scoring

Risk score = likelihood × impact. Both scales run from 1 to 5.

| Level | Score |
|---|---|
| Low | 1-4 |
| Medium | 5-14 |
| Critical | 15-25 |

A score of 5 is Medium.

Inherent risk is the assessment before controls. Residual risk is the assessment after controls currently in place. Residual scores are entered by the user. They are not calculated from a control-effectiveness percentage.

On migration, an older record that stored one likelihood and one impact copies those values into both inherent and residual fields and marks the residual score as not assessed. The copied value stays visible for reference. It is left out of residual KPIs and the residual matrix until the assessment box is ticked in the form.

## Dates

| Date | Meaning |
|---|---|
| Data snapshot | When the public CVE data was taken, 28 December 2026. |
| Last register review | The newest review date recorded on any risk. |
| Operational date | Today, or a date the user selects. It decides what is overdue, upcoming, or due for review. |

## Appetite and treatment

- Open: any status other than Closed. Accepted and Blocked risks stay open.
- Active: open, and neither Accepted nor Blocked.
- Above appetite: open, assessed, and residual score at or above the selected threshold. The default is 15.
- Residual assessment pending: open, and the residual score was never assessed.
- Overdue: open, not Accepted, due date before the operational date. Records without a due date are excluded, and the denominator is shown. If no open record has a due date, the KPI is Unavailable.
- Upcoming: open, not Accepted, due on or after the operational date.
- Risk closure: Closed records divided by records in scope. Accepted is not closed.
- Completed remediation: Closed, treated by Mitigate or Avoid, with a completion date.
- On-time completion: Closed records whose completion date is on or before the due date, among Closed records that have both dates.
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
- Residual assessments that are still pending

## Public CVE scales

The vulnerability landscape compares CVSS severity with EPSS. The Screening Queue uses EPSS bands as likelihood and CVSS severity as impact to define a zone. The product of the two bands is a filter, not a ranking score. Those public scales are not organizational likelihood or impact. A CVE becomes a register risk only after exposure, asset, impact, and owner are confirmed.

## Unavailable history

The snapshot has no second dated extract. EPSS changes, CVSS revisions, watchlist additions and removals, and newly scored CVEs are not measured. Publication dates and KEV addition dates are recorded events, not snapshot-to-snapshot changes.

The dashboard counts 141 KEV additions in 90 calendar days, 30 September to 28 December 2026. Notebook 04 reports 142 because its window also includes 29 September.

## Saved records

The register is stored only in the browser. Opening a new dashboard version never rewrites saved records. Restoring the demo asks for confirmation and keeps every record the user added or edited. CSV exports place an apostrophe before text that a spreadsheet could run as a formula.
