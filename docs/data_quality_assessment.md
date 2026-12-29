# Data quality assessment

Inspection date: 29 December 2026.  
All counts below were computed from the local files in `data/`. Raw files were not modified.

## Snapshot

| Item | Value |
|---|---|
| Kaggle dataset | francescomanzoni/vulnerability-management-datasets, version 329 |
| Enriched file | `data/cve_cisa_epss_enriched_dataset.csv` |
| Corpus file | `data/cve_corpus.csv` |
| Enriched shape | 416,489 rows x 17 columns |
| Corpus shape | 454,724 rows x 4 columns |
| Enriched unique `cve_id` | 416,489 |
| Corpus unique `cve_id` | 454,724 |
| Duplicate CVE IDs | 0 in both files |
| Fully duplicated rows | 0 in both files |
| CVE ID format failures | 0 in both files |
| Publication coverage in enriched file | 1988-10-01 to 2026-12-28 |

The Kaggle page currently describes about 416,489 unique IDs in the enriched file, which matches the local file.

## Dataset roles and relationships

The enriched file is the CVE-level scoring table: CVSS, EPSS, publication date, and the intended KEV flag.

The corpus file is the CVE-level text and mapping table: description, CWE list, and CPE list.

Relationship:

- Inner join on `cve_id`: 416,489 rows. No row multiplication.
- Left join from enriched to corpus: 416,489 rows. Every scored CVE has a corpus record.
- Corpus-only CVEs: 38,235.

The corpus is larger because it includes IDs that never entered the scoring table.

## Missing values

### Enriched file

| Column | Missing rows | Missing share | Interpretation |
|---|---:|---:|---|
| `epss_score` | 282 | 0.07% | EPSS not available. Do not fill with 0. |
| `epss_perc` | 282 | 0.07% | Same 282 rows as missing EPSS score. |
| `privileges_required` | 72,397 | 17.38% | CVSS v2 rows. The v2 standard does not use this field. |
| `user_interaction` | 72,397 | 17.38% | Same CVSS v2 rows. |
| `scope` | 72,397 | 17.38% | Same CVSS v2 rows. |
| All other columns | 0 | 0% | Complete in this snapshot. |

No EPSS score is stored as 0. The minimum observed EPSS score is 0.00046. Missing EPSS and zero EPSS are different states. This file has missing EPSS and no zero EPSS.

All 282 missing EPSS rows have `published_date` in 2026. That pattern is consistent with very recent CVEs that had not yet received an EPSS score at snapshot time. This is an interpretation of the date pattern, not a field stored in the file.

### Corpus file

No column is null. Empty lists are stored as the text `[]`:

| Field | Empty lists in corpus | Empty lists after joining to enriched CVEs |
|---|---:|---:|
| `cwe_data` | 30,700 | 4,167 |
| `cpe_data` | 122,905 | 84,676 |

An empty CWE or CPE list is missing mapping information. It is not evidence that the CVE affects no product or has no weakness type.

## Critical issue: `cisa_kev` is unusable

The column `cisa_kev` is boolean and equals `False` on all 416,489 enriched rows.

This is not a plausible real-world result. The official CISA KEV catalog, version 2026.12.28, contains 1,870 CVEs. All 1,870 of those CVE IDs are present in both local files. In the local enriched file, every one of them has `cisa_kev = False`.

Examples that are on the official KEV catalog and locally flagged `False`:

| CVE | Why it is a useful check | Local `cisa_kev` | Local CVSS | Local EPSS |
|---|---|---|---|---|
| `CVE-2021-44228` | Log4Shell, widely known KEV | False | 10.0 Critical | 0.99999 |
| `CVE-2017-0144` | EternalBlue | False | 8.8 High | 0.99311 |
| `CVE-2023-34362` | MOVEit Transfer | False | 9.8 Critical | 0.99934 |
| `CVE-2024-3400` | PAN-OS command injection | False | 10.0 Critical | 0.99999 |

Impact: any KEV KPI, KEV vs EPSS comparison, or KEV vendor ranking computed from the local flag would be wrong. The EDA must not treat "0 KEV vulnerabilities" as a finding about the threat landscape.

Repair used in the EDA: the Kaggle files were kept unchanged, the official CISA KEV JSON was stored as `data/raw/cisa_known_exploited_vulnerabilities.json`, and `cisa_kev_official` was created by matching `cve_id`.

## CVSS v2 and CVSS v3.x are mixed in one table

There is no CVSS version column. Version can be inferred:

- 72,397 rows are missing `privileges_required`, `user_interaction`, and `scope`. These rows use CVSS v2 impact labels (`PARTIAL`, `COMPLETE`) and CVSS v2 complexity (`MEDIUM` appears).
- 344,092 rows have the CVSS v3.x fields populated.

Scale differences that will break naive analysis:

| Field | Likely CVSS v2 range | Likely CVSS v3.x range |
|---|---|---|
| `exploitability_score` | 1.2 to 10.0 | 0.1 to 3.9 |
| `impact_score` | 0.0 to 10.0 | 0.0 to 6.0 |
| `base_severity` | LOW, MEDIUM, HIGH | NONE, LOW, MEDIUM, HIGH, CRITICAL |

A first pass that applied CVSS v3 bands to every row found 10,281 "mismatches". After splitting by version, mismatches against the official v2 and v3 bands were 0. The earlier mismatches were a method error, not bad scores. Example: CVSS v2 can label a score of 10.0 as `HIGH`, because v2 has no `CRITICAL` rating.

There are 10,260 likely CVSS v2 rows with `base_score >= 9.0` and label `HIGH`. A Critical-only filter would miss these older severe records.

`base_score = 0.0` appears 72 times: 51 labeled `NONE` and 21 labeled `LOW`. The 21 `LOW` rows are consistent with CVSS v2, where Low includes 0.0.

## Date parsing

`published_date` is complete, but stored as text in two lengths:

- 6,250 values with length 19, such as `1988-10-01 04:00:00`
- 410,239 values with length 23, such as `2026-12-28 07:18:29.130`

A default datetime parse failed on the longer format. A mixed-format parse succeeded on all 416,489 rows.

Year counts rise sharply in later years. 2026 alone has 110,703 published CVEs through 28 December. Trend analysis should use the parsed datetime and should not treat early NVD history as equally complete.

## Rejected and reserved records

The corpus contains rejected and reserved CVE notices.

| Check | Count |
|---|---:|
| Corpus descriptions containing "rejected" | 20,426 |
| Corpus descriptions containing "reserved" | 1,832 |
| Corpus-only IDs | 38,235 |
| Corpus-only and rejected | 19,812 |
| Corpus-only and reserved | 1,285 |
| Corpus-only, neither rejected nor reserved | 18,256 |
| Enriched rows whose description contains "rejected" | 614 |
| Enriched rows whose description contains "reserved" | 547 |

Rejected IDs should be excluded from vulnerability counts. Corpus-only IDs stay outside the EDA analysis population because they have no CVSS or EPSS. The corpus remains a support table for description, CWE, and CPE on the scored CVEs.

The word checks above are screening rules, not a final classification. EDA should inspect sample descriptions before applying a filter.

## One-to-many mappings

CWE and CPE values are stored as lists inside one CVE row.

| Mapping | Result |
|---|---|
| CWE parse failures | 0 |
| CPE parse failures | 0 |
| CVEs with more than one CWE | 87,246 |
| Maximum CWEs on one CVE | 11 |
| CVEs with more than one CPE | 177,724 |
| Maximum CPEs on one CVE | 5,821 |
| Parsed CPE strings | 3,338,083 |
| Unique CPE vendors | 36,718 |
| Unique CPE products | 166,097 |

If `cpe_data` is exploded and then counted as if each row were a unique CVE, totals will inflate. Qualcomm, Microsoft, and other large vendors will look even larger because one CVE can map to many product versions.

CWE placeholders are common:

- `NVD-CWE-noinfo`: 36,492 mentions
- `NVD-CWE-Other`: 30,001 mentions

These should be reported separately from official CWE IDs.

## Numerical ranges

| Column | Observed min | Observed max | Invalid outside expected range |
|---|---:|---:|---|
| `base_score` | 0.0 | 10.0 | 0 |
| `epss_score` | 0.00046 | 0.99999 | 0 values above 1 |
| `epss_perc` | 0.0 | 1.0 | 0 values above 1 |
| `exploitability_score` | 0.1 | 10.0 | Not invalid, but mixed CVSS versions |
| `impact_score` | 0.0 | 10.0 | Not invalid, but mixed CVSS versions |

On non-missing EPSS rows, the median score is 0.00628 and the mean is 0.025968. That right-skew is expected for EPSS. It is recorded here as a data characteristic, not as an EDA conclusion.

## Join coverage summary

| Join | Rows | Safe for CVE counts? |
|---|---:|---|
| Enriched inner corpus | 416,489 | Yes |
| Enriched left corpus | 416,489 | Yes |
| Corpus left enriched | 454,724 | Yes, if unmatched rows are labeled |
| Explode CWE | more than 416,489 | No, unless aggregated back to CVE |
| Explode CPE | about 3.3 million CPE strings | No, unless aggregated back to CVE or vendor-product |

## Analysis impact

1. Do not compute KEV metrics from `cisa_kev` in the current file.
2. Do not fill missing EPSS with 0.
3. Split CVSS v2 and v3.x before comparing severity labels, exploitability, or impact.
4. Parse dates with mixed formats.
5. Exclude rejected CVEs from counts after confirming the description rule.
6. Keep CVE-level and product-level grains separate.
7. Do not interpret vendor CVE counts as a security ranking.

## Reproducibility notes

- Keep the two Kaggle CSVs unchanged as the raw snapshot.
- Record Kaggle version 329 and the file timestamps above.
- If the official CISA KEV catalog is added, store it as a separate raw file with catalog version `2026.12.28` and release timestamp `2026-12-28T18:50:03.3861Z`.
- Re-running the analysis on a later Kaggle version will change counts, because the source is updated frequently.
