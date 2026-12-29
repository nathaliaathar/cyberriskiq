# Feature dictionary

This dictionary records the Phase 2 feature decisions for Experiment A. The analysis population is the scored CVE table. The corpus is joined only for CWE labels and description text used in leakage checks.

There is no explicit CVSS version column. Missing `privileges_required` is treated as an inferred version marker, not as proof of version.

| Feature | Source | Role | Missingness | Leakage note | Decision |
|---|---|---|---|---|---|
| `cve_id` | Enriched file | Identifier, join key, ranking tie-break | 0% | Can leak catalog timing if used as a model feature | Keep for joins and tie-breaks. Exclude from model features. |
| `cisa_kev_official` | Official CISA catalog | Target | 0% after join | Direct target | Target only. |
| `cisa_kev` | Enriched file | Unusable local flag | 0%, all `False` | Broken target copy | Exclude. |
| `base_score` | Enriched file | CVSS severity number | 0% | Current score may have been revised after exploitation | Include. |
| `base_severity` | Enriched file | CVSS label | 0% | Same snapshot limitation. CVSS v2 has no Critical label. | Include as a categorical feature. |
| `exploitability_score` | Enriched file | Technical ease of attack | 0% | Scale differs by version | Use for the exploitability baseline with within-version ranking. Hold out of the first compact model if redundant with `base_score`. |
| `impact_score` | Enriched file | Technical consequence | 0% | Scale differs by version | Same rule as exploitability. |
| `attack_vector` | Enriched file | Remote versus local reach | 0% | Low | Include. |
| `attack_complexity` | Enriched file | Attack difficulty | 0% | `MEDIUM` appears on inferred v2 rows | Include. |
| `privileges_required` | Enriched file | Privileges needed | 17.38%, structural | Missingness marks inferred v2 | Include with a `MISSING` category. |
| `user_interaction` | Enriched file | User action needed | 17.38%, structural | Same | Include with a `MISSING` category. |
| `scope` | Enriched file | Scope change | 17.38%, structural | Same | Include with a `MISSING` category. |
| `confidentiality_impact` | Enriched file | Confidentiality consequence | 0% | v2 and v3 labels differ | Include. Do not remap labels across versions. |
| `integrity_impact` | Enriched file | Integrity consequence | 0% | Same | Include. |
| `availability_impact` | Enriched file | Availability consequence | 0% | Same | Include. |
| `cvss_version_group` | Derived | `inferred_v2` if `privileges_required` is missing, otherwise `v3_or_later` | 0% after derivation | Inference, not an official version field | Include. |
| `published_year` | Derived from `published_date` | Catalog timing | 0% | Low for Experiment A | Include. |
| `vulnerability_age_days` | Derived | Days from publication to 2026-12-28 | 0% | Must use the snapshot date | Include for Experiment A. |
| `cwe_count` | Corpus `cwe_data` | Number of weakness labels | Empty list on 4,167 scored CVEs | Current CWE may have been updated later | Include. |
| Top CWE flags | Corpus `cwe_data` | Common official weakness types | Depends on the CVE | Same snapshot limitation | Include flags for the most common official CWEs in the training set. Do not one-hot all labels. |
| `has_cwe_placeholder` | Corpus `cwe_data` | NVD placeholder present | Same as CWE | Placeholder is not a weakness type | Include. |
| `epss_score` | Enriched file | Current EPSS probability | 282 missing | Current EPSS can reflect later exploitation | Exclude from model features. Use only as a descriptive comparator. |
| `epss_perc` | Enriched file | Current EPSS percentile | 282 missing | Same | Exclude from model features. |
| `description_text` | Corpus | Narrative | 0% after join | Some descriptions mention exploitation in the wild | Exclude from the first structured model. |
| CPE vendor and product | Corpus | Affected software names | Empty CPE list on 84,676 scored CVEs | High cardinality and not company exposure | Exclude from the first model. |
| Authentication | Not present | CVSS v2 metric | Column absent | Cannot be reconstructed | Exclude. |
| KEV `dateAdded` and other KEV metadata | Official CISA catalog | Catalog timing and required action | Only on KEV rows | Direct target leakage | Exclude. |

## Derived fields created for Experiment A

| Field | Rule |
|---|---|
| `published_datetime` | Parse `published_date` with mixed formats. |
| `cvss_version_group` | `inferred_v2` when `privileges_required` is missing; otherwise `v3_or_later`. |
| `vulnerability_age_days` | Calendar days from the publication date to 2026-12-28. A CVE published on the snapshot date has age 0. |
| `published_year` | Year of `published_datetime`. |
| `privileges_required_model` | Original value, or `MISSING` when null. |
| `user_interaction_model` | Original value, or `MISSING` when null. |
| `scope_model` | Original value, or `MISSING` when null. |
| `has_cwe_placeholder` | True when the CWE list contains `NVD-CWE-noinfo` or `NVD-CWE-Other`. |
| Top CWE flags | True when the training-defined CWE ID is present on the CVE. |
