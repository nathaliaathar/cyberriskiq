# KPI framework

These KPIs support public vulnerability intelligence: understanding the published CVE landscape and ranking vulnerabilities for analyst attention. They are not operational vulnerability management KPIs.

## Intelligence metrics vs operational metrics

| Type | Question it answers | Available in this project? |
|---|---|---|
| Vulnerability intelligence metric | What does the public CVE landscape look like, and which published vulnerabilities look more urgent? | Yes, with the limits documented in the data quality assessment. |
| Operational vulnerability management metric | What is exposed in our environment, and are we fixing it on time? | No. Asset, scanner, and ticket data are missing. |

Do not calculate asset exposure, patch compliance, remediation SLA, mean time to remediation, or organizational risk from these files.

## Threshold policy

| Threshold | Status | Use in this project |
|---|---|---|
| CVSS v3.x None / Low / Medium / High / Critical bands | Official FIRST / NVD standard | Use for CVSS v3.x rows. |
| CVSS v2 Low / Medium / High bands | Official NVD mapping | Use for CVSS v2 rows. Do not invent a v2 Critical label. |
| EPSS >= 0.10 | Commonly cited in practice. FIRST states that 0.10 has no special authority. | Configurable analytical assumption for a "higher EPSS" bucket. |
| EPSS >= 0.04 | FIRST example of an effort level similar in size to a CVSS Critical filter, not a recommended universal cutoff. | Optional comparison threshold, labeled as an assumption. |
| EPSS used as a continuous score | Recommended by FIRST | Preferred for distributions, correlations, and ranking. |

Missing EPSS is excluded from EPSS rates. It is never treated as zero.

## Primary KPIs

### 1. Total unique vulnerabilities

| Field | Content |
|---|---|
| KPI name | Total unique vulnerabilities |
| Business definition | Number of distinct CVE IDs in the analysis population after rejected IDs are removed. |
| Calculation formula | Count of unique `cve_id` in the scored analysis population. |
| Required columns | `cve_id`, description text for rejected-ID screening |
| Business interpretation | Size of the scored public vulnerability catalog the team is looking at. |
| Decision supported | Confirm the denominator used by later severity, EPSS, and KEV rates. |
| Limitations | A larger catalog is not itself a measure of company risk. Corpus-only IDs are outside this KPI. |
| Priority | Primary |

Why it matters: every later rate needs a clear denominator.

### 2. Critical and high-severity vulnerabilities

| Field | Content |
|---|---|
| KPI name | Critical and high-severity vulnerabilities |
| Business definition | Count of CVEs whose CVSS severity is Critical or High, reported separately by CVSS version. |
| Calculation formula | Count where `base_severity` is `CRITICAL` or `HIGH`. Also report CVSS v2 `HIGH` with `base_score >= 9.0` as a separate severe-v2 group. |
| Required columns | `cve_id`, `base_severity`, `base_score`, CVSS version group |
| Business interpretation | Size of the severity queue a CVSS-first process would notice. |
| Decision supported | How large a "patch High and Critical" policy would be before any exploitation signal is applied. |
| Limitations | CVSS v2 has no Critical label. Severity is not exploitation likelihood. |
| Priority | Primary |

Why it matters: analysts need to know how large the traditional severity queue is.

### 3. Critical vulnerability rate

| Field | Content |
|---|---|
| KPI name | Critical vulnerability rate |
| Business definition | Share of scored CVEs labeled Critical. |
| Calculation formula | Critical count / scored CVE count. Report on CVSS v3.x rows, and report the full-file rate only with a version note. |
| Required columns | `base_severity`, CVSS version group |
| Business interpretation | How common the Critical label is. |
| Decision supported | Whether Critical-only triage is a narrow queue or a large share of the catalog. |
| Limitations | The official Critical label exists only in CVSS v3.x. |
| Priority | Primary |

Why it matters: if Critical is common, severity labels lose filtering power.

### 4. Known exploited vulnerabilities

| Field | Content |
|---|---|
| KPI name | Known exploited vulnerabilities |
| Business definition | Count of CVEs present in the CISA KEV catalog. |
| Calculation formula | Count of unique CVE IDs that match the official KEV list. |
| Required columns | `cve_id`, official KEV membership |
| Business interpretation | Number of published CVEs with confirmed in-the-wild exploitation according to CISA. |
| Decision supported | Which CVEs deserve review because exploitation is already confirmed. |
| Limitations | The local `cisa_kev` column is unusable in this snapshot, so the official CISA catalog is required. Absence from KEV does not prove a CVE was never exploited. |
| Priority | Primary |

Why it matters: confirmed exploitation is a stronger operational signal than severity alone.

### 5. Known exploitation rate

| Field | Content |
|---|---|
| KPI name | Known exploitation rate |
| Business definition | Share of scored CVEs that appear in CISA KEV. |
| Calculation formula | KEV CVE count / scored CVE count. |
| Required columns | `cve_id`, official KEV membership |
| Business interpretation | How rare confirmed KEV membership is relative to the full catalog. |
| Decision supported | Whether a KEV-first queue is small enough to handle as an escalation path. |
| Limitations | KEV is a curated catalog, not a complete list of every exploited CVE. The official CISA join is required because the local flag is unusable. |
| Priority | Primary |

Why it matters: analysts need the base rate before they treat KEV as a rare or common event.

### 6. EPSS probability distribution

| Field | Content |
|---|---|
| KPI name | EPSS probability distribution |
| Business definition | Shape of EPSS scores across scored CVEs with a non-missing EPSS value. |
| Calculation formula | Count, mean, median, percentiles, and histogram of `epss_score`. |
| Required columns | `epss_score` |
| Business interpretation | Most CVEs have low near-term exploitation probability; a small tail has much higher probability. |
| Decision supported | Whether a chosen EPSS cutoff is realistic given the actual distribution. |
| Limitations | EPSS is a 30-day global probability, not a statement about one company. 282 rows have missing EPSS. |
| Priority | Primary |

Why it matters: EPSS thresholds that look intuitive, such as 0.50, can hide most of the relevant population.

### 7. High exploitation probability vulnerabilities

| Field | Content |
|---|---|
| KPI name | High exploitation probability vulnerabilities |
| Business definition | CVEs whose EPSS score is at or above a stated threshold. |
| Calculation formula | Count and share where `epss_score >= threshold`, excluding missing EPSS. Default reporting threshold: 0.10, labeled as a configurable assumption. Also report the continuous ranking. |
| Required columns | `cve_id`, `epss_score` |
| Business interpretation | Size of a likelihood-first investigation queue. |
| Decision supported | How many CVEs a likelihood filter would send to analysts. |
| Limitations | No official EPSS "high" band exists. The right cutoff depends on capacity. |
| Priority | Primary |

Why it matters: this is the main alternative to a severity-only queue.

### 8. High-severity and high-EPSS vulnerabilities

| Field | Content |
|---|---|
| KPI name | High-severity and high-EPSS vulnerabilities |
| Business definition | CVEs that are both severe by CVSS and high by the chosen EPSS threshold. |
| Calculation formula | Count where severity is High or Critical, or CVSS v2 High with score >= 9.0, and `epss_score >= threshold`. |
| Required columns | `base_severity`, `base_score`, `epss_score`, CVSS version group |
| Business interpretation | Intersection of "could be serious" and "more likely to be exploited soon". |
| Decision supported | A short list for immediate analyst review, still without asset context. |
| Limitations | Intersection queues miss High-EPSS Medium CVEs and High-severity low-EPSS CVEs. Both miss groups need separate review. |
| Priority | Primary |

Why it matters: this is the first transparent combination of severity and likelihood, without a weighted score.

## Secondary KPIs

### 9. Vulnerabilities by vendor and product

| Field | Content |
|---|---|
| KPI name | Vulnerabilities by vendor and product |
| Business definition | Number of distinct CVEs mapped to each CPE vendor and product. |
| Calculation formula | Explode CPE strings, parse vendor and product, then count unique `cve_id`. |
| Required columns | `cve_id`, `cpe_data` |
| Business interpretation | Where public vulnerability records concentrate by named software. |
| Decision supported | Which product families deserve closer inventory matching later. |
| Limitations | Raw counts are not a vendor security ranking. Empty CPE lists, version-level CPE explosion, and product popularity all affect counts. |
| Priority | Secondary |

Why it matters: analysts often start from products they actually run, not from the global CVE list.

### 10. Vulnerabilities by CWE category

| Field | Content |
|---|---|
| KPI name | Vulnerabilities by CWE category |
| Business definition | Number of distinct CVEs associated with each weakness type. |
| Calculation formula | Explode `cwe_data` and count unique `cve_id` per CWE. Report NVD placeholders separately. |
| Required columns | `cve_id`, `cwe_data` |
| Business interpretation | Which kinds of software flaws appear most often in the catalog. |
| Decision supported | Where secure-development or detection attention may be useful. |
| Limitations | One CVE can have several CWEs. Placeholder labels are not weakness types. Frequency is not exploitability. |
| Priority | Secondary |

Why it matters: CWE patterns help explain the landscape, not just count CVEs.

### 11. Vulnerability publication trends

| Field | Content |
|---|---|
| KPI name | Vulnerability publication trends |
| Business definition | Number of scored CVEs published over time. |
| Calculation formula | Count unique `cve_id` by publication year and month. |
| Required columns | `cve_id`, `published_date` |
| Business interpretation | How the inbound public vulnerability workload has changed. |
| Decision supported | Whether staffing and triage processes are sized for current publication volume. |
| Limitations | Publication date is not discovery date or exploitation date. Early years are sparse. |
| Priority | Secondary |

Why it matters: a rising publication volume is one reason CVSS-only queues become unmanageable.

### 12. Vulnerability age

| Field | Content |
|---|---|
| KPI name | Vulnerability age |
| Business definition | Time from NVD publication date to the snapshot date. |
| Calculation formula | Snapshot date minus parsed `published_date`, summarized by median and age bands. |
| Required columns | `published_date` |
| Business interpretation | Whether the catalog is dominated by recent CVEs or by a long historical tail. |
| Decision supported | Whether analysis should focus on recent publications, the full history, or both. |
| Limitations | Age is not time-to-exploit and not time-to-patch. Snapshot date must be stated. |
| Priority | Secondary |

Why it matters: a 1999 CVE and a CVE published last week should not be treated as the same operational object.

### 13. Severity vs EPSS disagreement

| Field | Content |
|---|---|
| KPI name | Severity vs EPSS disagreement |
| Business definition | CVEs where severity and exploitation probability point in different directions. |
| Calculation formula | Count lower-severity CVEs with high EPSS, and Critical CVEs with low EPSS, using stated thresholds. |
| Required columns | `base_severity`, `base_score`, `epss_score` |
| Business interpretation | Direct evidence that one ranking rule will miss cases the other rule would catch. |
| Decision supported | Whether the team should stop using a single-score queue. |
| Limitations | Threshold choice changes the counts. Disagreement is not proof of attacker activity. |
| Priority | Secondary |

Why it matters: this is the analytical core of the prioritization question.

## Dashboard populations

The dashboard keeps public CVE counts and the risk register apart. The queues overlap and are never added together.

| Population | Definition | Where it appears |
|---|---|---|
| Scored CVEs | One unique CVE in the enriched snapshot. | Executive overview, landscape, vendors, data quality. |
| Watchlist, 14,303 CVEs | KEV, or High/Critical severity with EPSS of at least 10%. | Watchlist KPI, default queue filter, and the `in_watchlist` export flag. |
| Investigation List, 18,335 CVEs | KEV, or EPSS of at least 10%. Missing EPSS is excluded unless the CVE is in KEV. | Queue filter and the `in_investigation_list` export flag. |
| Screening Queue, 18,176 CVEs | KEV, or the Critical zone of the public likelihood and impact matrix in notebook 04. | Queue filter and the `in_screening_queue` export flag. |
| Risk register | Records stored in the browser. The starting records are synthetic. | Organizational risk cards and the risk management page. |

The Watchlist sits inside both other queues. The Investigation List and the Screening Queue share 14,997 CVEs. The Investigation List adds 3,338 lower-severity CVEs with high EPSS. The Screening Queue adds 3,179 Critical CVEs with EPSS above 4% and below 10%. All thresholds are project assumptions. Policy details are in `docs/risk_policies.md`.

Register KPIs use only register records:

| KPI | Calculation | Exclusions |
|---|---|---|
| Open risks | Status is not Closed. | None. Accepted stays open. |
| Critical residual risks | Open, assessed, and residual likelihood × residual impact is 15 or more. | Closed risks and risks without an assessed residual score. |
| Above risk appetite | Open, assessed, and residual score at or above the selected threshold. The default is 15. | Same as above. |
| Residual assessment pending | Open risks whose residual score was never assessed / all open risks. | Closed risks. |
| Overdue treatments | Open, not Accepted, due date before the operational date. | Records without a due date. If the dated denominator is zero, the KPI is Unavailable. |
| Risk closure | Closed records / records in scope. | Accepted is not closed. |
| Completed remediation | Closed, treated by Mitigate or Avoid, with a completion date. | Transferred or accepted risks. |
| On-time completion | Closed records with completion date on or before the due date / closed records that have both dates. | Records missing either date. Unavailable when the denominator is zero. |
| Needs attention | Critical residual without a plan, above appetite, overdue, no owner, blocked, an acceptance due for review, or a pending residual assessment. | Closed risks. |

Historical EPSS changes, CVSS revisions, and watchlist additions or removals are not calculated. This snapshot has no second dated extract.

## KPIs that will not be calculated

| KPI | Why it is out of scope |
|---|---|
| Asset exposure | No inventory of installed products. |
| Patch compliance | No patch status. |
| Remediation SLA | No ticket open and close times. |
| Mean time to remediation | No remediation events. |
| Organizational risk | No asset criticality, exposure, or business impact. |
| KEV metrics from local `cisa_kev` | The local flag is false for every row. |
