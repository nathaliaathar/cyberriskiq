# Local data snapshot

Raw Kaggle files currently live in this folder and must stay unchanged.

| File | Role | Rows | Download timestamp |
|---|---|---:|---|
| `cve_cisa_epss_enriched_dataset.csv` | CVE-level CVSS, EPSS, publication date, intended KEV flag | 416,489 | 2026-12-28 19:11 |
| `cve_corpus.csv` | CVE-level description, CWE list, CPE list | 454,724 | 2026-12-28 19:15 |
| `raw/cisa_known_exploited_vulnerabilities.json` | Official CISA KEV catalog, version 2026.12.28 | 1,870 | Downloaded 2026-12-29 for analysis |

Source: https://www.kaggle.com/datasets/francescomanzoni/vulnerability-management-datasets  
Kaggle version inspected: 329

The Kaggle `cisa_kev` column is unusable in this snapshot. Official KEV membership is taken from the CISA JSON file.

`data/processed/` is reserved for derived tables created by the analysis.
