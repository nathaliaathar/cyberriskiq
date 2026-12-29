# Data dictionary

This dictionary describes the local snapshot inspected on 29 December 2026. Column names are unchanged from the source files.

**Sources**

- Kaggle dataset: [CVE, CISA KEV & EPSS Datasets](https://www.kaggle.com/datasets/francescomanzoni/vulnerability-management-datasets), version 329
- Local files downloaded through Kaggle Hub into `data/`
- File timestamps: `cve_cisa_epss_enriched_dataset.csv` 2026-12-28 19:11; `cve_corpus.csv` 2026-12-28 19:15
- Latest `published_date` in the enriched file: 2026-12-28 07:18:29

**Grain**

- `cve_cisa_epss_enriched_dataset.csv`: one row per CVE
- `cve_corpus.csv`: one row per CVE
- Join key: `cve_id`

## File 1. `cve_cisa_epss_enriched_dataset.csv`

416,489 rows, 17 columns. Primary key: `cve_id`. No duplicate CVE IDs.

| Column | Data type in file | Meaning | Business relevance |
|---|---|---|---|
| `cve_id` | text | Public CVE identifier. | Join key and unique vulnerability ID. |
| `base_severity` | text | Qualitative CVSS severity label. Values: `NONE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. | Common reporting bucket. Must be interpreted with CVSS version, because v2 has no `CRITICAL`. |
| `base_score` | float | CVSS Base Score from 0.0 to 10.0. | Main severity number. Comparable within a CVSS version more safely than across versions. |
| `exploitability_score` | float | CVSS exploitability subscore. | Useful only after splitting CVSS v2 and v3.x, because the scales differ. |
| `impact_score` | float | CVSS impact subscore. | Same version warning as exploitability score. |
| `epss_score` | float | EPSS probability of exploitation activity in the next 30 days. | Likelihood signal for prioritization. Missing values are not zero. |
| `epss_perc` | float | EPSS percentile from 0 to 1. | Relative rank of the EPSS score. Useful when absolute probabilities look small. |
| `cisa_kev` | boolean | Intended flag for CISA KEV membership. | In this snapshot the column is `False` for every row, including known KEV CVEs. Do not use it until it is repaired from the official CISA catalog. |
| `attack_vector` | text | CVSS attack vector: `NETWORK`, `ADJACENT_NETWORK`, `LOCAL`, `PHYSICAL`. | Shows whether the flaw can be reached remotely. |
| `attack_complexity` | text | CVSS attack complexity. CVSS v3.x uses `LOW` / `HIGH`. CVSS v2 also uses `MEDIUM`. | Helps explain how hard exploitation is, after version split. |
| `privileges_required` | text | CVSS v3.x privileges needed: `NONE`, `LOW`, `HIGH`. Missing on CVSS v2 rows. | Missingness is a version marker, not a data-entry accident. |
| `user_interaction` | text | CVSS v3.x user interaction: `NONE`, `REQUIRED`. Missing on CVSS v2 rows. | Same version marker as `privileges_required`. |
| `scope` | text | CVSS v3.x scope: `UNCHANGED`, `CHANGED`. Missing on CVSS v2 rows. | Same version marker as `privileges_required`. |
| `confidentiality_impact` | text | Confidentiality impact. CVSS v3.x: `NONE`, `LOW`, `HIGH`. CVSS v2: `NONE`, `PARTIAL`, `COMPLETE`. | Impact language must not be mixed across versions. |
| `integrity_impact` | text | Integrity impact, with the same version-specific values as confidentiality. | Same as above. |
| `availability_impact` | text | Availability impact, with the same version-specific values as confidentiality. | Same as above. |
| `published_date` | text / datetime | NVD publication timestamp. Two string formats are present. | Used for trends and vulnerability age. Parse with a mixed datetime format. |

## File 2. `cve_corpus.csv`

454,724 rows, 4 columns. Primary key: `cve_id`. No duplicate CVE IDs.

| Column | Data type in file | Meaning | Business relevance |
|---|---|---|---|
| `cve_id` | text | Public CVE identifier. | Join key to the enriched file. |
| `description_data` | text storing a one-item Python list | CVE description, or a rejected/reserved notice. | Needed to identify rejected IDs and to explain a CVE to an analyst. |
| `cwe_data` | text storing a Python list | One or more CWE or NVD placeholder labels. Empty list `[]` means no CWE was recorded. | Weakness-type analysis. One CVE can have several CWEs. |
| `cpe_data` | text storing a Python list | Affected CPE 2.3 strings. Empty list `[]` means no CPE match was recorded. | Vendor and product analysis. One CVE can affect many products. |

## Fields expected but not usable in the current snapshot

| Expected field | Status | Impact |
|---|---|---|
| Usable CISA KEV flag | Column exists, but every value is `False`. | KEV counts, KEV rates, and KEV vendor rankings cannot be computed from the Kaggle file as stored. |
| Asset inventory | Not present | Cannot measure exposure. |
| Scanner findings | Not present | Cannot tell which CVEs exist in a real environment. |
| Patch / ticket history | Not present | Cannot measure SLA, MTTR, or compliance. |
| CVSS version column | Not present | Version must be inferred from missing v3-only fields and v2 impact labels. |
| EPSS snapshot date | Not present as a column | EPSS is a daily score. The file does not store the EPSS model date separately from the download. |

## Relationships

```text
cve_corpus.cve_id  1 ---- 0..1  enriched.cve_id
cve_id             1 ---- 0..n  CWE labels inside cwe_data
cve_id             1 ---- 0..n  CPE strings inside cpe_data
CPE string         n ---- 1     vendor + product
```

- Every enriched CVE is present in the corpus.
- 38,235 corpus CVEs are absent from the enriched file. Those IDs are outside the EDA analysis population.
- Joining the two CVE tables on `cve_id` does not multiply rows, because both tables are unique on `cve_id`.
- The EDA uses the corpus as a support table for description, CWE, and CPE on the scored CVEs.
- Exploding `cwe_data` or `cpe_data` **does** multiply rows. Product counts must be aggregated back to CVE level before they are compared with CVE-level KPIs.

## Derived fields planned for analysis

These fields do not exist in the raw files. They will be created only in processed data or notebook steps, and the raw files will stay unchanged.

| Derived field | Rule | Why |
|---|---|---|
| `cvss_version_group` | `v2` if `privileges_required` is missing, otherwise `v3_or_later` | Prevents mixing incompatible severity systems. |
| `published_datetime` | Parse `published_date` with mixed formats | Date coverage and age. |
| `description_text` | First item of `description_data` | Readable description. |
| `is_rejected` | Description contains a rejected-CVE notice | Exclude IDs that should not be counted. |
| `cwe_list` / `cpe_list` | Parse the stored lists | Enable CWE and CPE analysis. |
| `vendor` / `product` / `cpe_part` | Split CPE 2.3 fields | Vendor and product summaries. |
| `cisa_kev_official` | Join to the official CISA KEV catalog | Repair the unusable local KEV flag. |
