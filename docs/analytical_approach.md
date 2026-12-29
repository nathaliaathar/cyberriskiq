# Analytical approach

This is the plan used for the first EDA. The notebook `notebooks/01-EDA.ipynb` follows this order.

## Working folder

The work stays in `Cyber-Risk-Project/`, which already contains the downloaded files. The requested CyberRiskIQ layout is applied inside this folder:

- raw Kaggle files remain in `data/` for now, unchanged
- `data/raw/` and `data/processed/` are created for later snapshot copies and derived tables
- documentation lives in `docs/`
- the EDA notebook is `notebooks/01-EDA.ipynb`

The original CSVs will not be overwritten.

## Analysis population

Use one analysis population:

1. **Scored population:** 416,489 CVEs in the enriched file, after rejected-ID screening.

The corpus file is a support table. It supplies description, CWE, and CPE for the scored CVEs. Corpus-only IDs are outside this EDA because they have no CVSS or EPSS and cannot enter the ranking queues.

Default KPI denominator: scored population, because CVSS and EPSS exist there.

## Step order

1. Load both files with explicit paths from `notebooks/src/config.py`.
2. Confirm shapes, keys, and missingness again in the notebook so the EDA is reproducible.
3. Parse dates, descriptions, CWE lists, and CPE lists in small steps, showing intermediate output.
4. Create a CVSS version group and keep v2 and v3.x visible in severity analysis.
5. Screen rejected CVEs with a documented rule, then recount.
6. Repair KEV only if the official CISA catalog is approved as an extra raw source.
7. Answer the business questions in sections A to E.
8. Compare the three prioritization rules with overlap tables, not with a custom weighted score.
9. Write insights only from computed results.

## Business questions and methods

### A. Vulnerability landscape

| Question | Method | Why this method |
|---|---|---|
| How many unique vulnerabilities exist? | Unique `cve_id` counts, with and without rejected IDs | Establishes the denominator. |
| How are vulnerabilities distributed across severity levels? | Bar chart of `base_severity`, split by CVSS version | Severity labels are categorical and version-dependent. |
| How has publication changed over time? | Yearly and monthly line chart | Shows workload trend. |
| What are the most common weakness categories? | Bar chart of unique CVEs by CWE, placeholders separate | CWE is categorical and multi-label. |

### B. Exploitation risk

| Question | Method | Why this method |
|---|---|---|
| What percentage of vulnerabilities appear in CISA KEV? | Official KEV join, then rate | Local `cisa_kev` cannot answer this. |
| How are EPSS scores distributed? | Histogram plus median/mean | EPSS is continuous and heavily skewed. |
| How do EPSS scores differ for KEV vs non-KEV CVEs? | Boxplot and median comparison | Compares a confirmed-exploitation group with the rest of the catalog. |
| Are high-severity vulnerabilities always high-EPSS? | Cross-tab of severity band and EPSS band | Tests the assumption behind CVSS-only triage. |

Absence from KEV will be described as "not in the CISA catalog", never as "never exploited".

### C. Severity vs exploitability

| Question | Method | Why this method |
|---|---|---|
| How are CVSS and EPSS related? | Pearson and Spearman correlations, scatter plot | Pearson captures linear association; Spearman captures rank association on a skewed score. |
| Which lower-severity CVEs have high EPSS? | Filter table | Finds cases a severity queue would miss. |
| Which Critical CVEs have low EPSS? | Filter table | Finds cases a likelihood queue would miss. |

Scatter plots will use a sample or transparency if 400,000 points overplot. The correlation will still be computed on the full non-missing population.

### D. Product and vendor analysis

Count unique CVEs per vendor and product after CPE parsing. Do not count exploded CPE rows as CVEs. State that counts reflect catalog mapping, not vendor quality.

KEV-by-vendor analysis waits for the official KEV join.

### E. Preliminary prioritization

Compare three transparent queues of the same size where possible:

1. Highest CVSS Base Score
2. Highest EPSS score
3. Combined rule: official KEV first, then High/Critical or severe v2, then EPSS

Report overlap and disagreement. Do not multiply CVSS by EPSS. Do not introduce weights.

## Validation checks

- Row counts before and after every join
- Unique `cve_id` after every CVE-level filter
- Missing EPSS kept as missing
- CPE explosion counts reconciled back to unique CVEs
- CVSS version split before severity charts
- No KEV chart from the local `cisa_kev` flag

## KEV source used in the EDA

The official CISA KEV catalog, version 2026.12.28, was added as `data/raw/cisa_known_exploited_vulnerabilities.json`. The Kaggle CSVs were left unchanged. All KEV metrics in the notebook use this official join.
