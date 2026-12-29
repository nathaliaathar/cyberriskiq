# Final project audit

Audit date: 29 December 2026. Baseline: public repository, commit `88f2bd3`. Every issue below was checked against the files before any correction.

No model was retrained. No validated result, notebook output, or saved report was changed.

## What was confirmed as correct

These values were recomputed from the snapshot, not copied from the README.

| Result | Recomputed value |
|---|---:|
| Scored CVEs, one row per `cve_id` | 416,489 |
| High or Critical | 208,186 (49.99%) |
| Official KEV CVEs | 1,870 (0.45%) |
| KEV CVEs labelled Medium or Low | 235 (224 Medium, 11 Low) |
| Median EPSS | 0.00628 |
| CVEs with EPSS of at least 10%, excluding 282 missing | 4.30% |
| Pearson / Spearman, CVSS and EPSS | 0.157 / 0.255 |
| Investigation List | 18,335 |
| Watchlist | 14,303 |
| Screening Queue | 18,176 |

Queue overlap: the Watchlist sits fully inside both other queues. The Investigation List and the Screening Queue share 14,997 CVEs. 3,338 appear only in the Investigation List and 3,179 only in the Screening Queue.

The saved models reproduce every historical test value already reported. The technical model result, Average Precision 0.05495 with 90 KEV CVEs in the top 1,000, was confirmed by scoring `models/robust_selected_model.joblib`.

## Issues

Priority: High changes what a reader would conclude. Medium weakens trust or usability. Low is housekeeping.

### Analytical correctness and model evaluation

| # | Issue | Affected file | Impact | Priority | Correction | Validation |
|---|---|---|---|---|---|---|
| 1 | The technical model's historical test result existed only as printed notebook output. | `reports/` | The retained model was missing from the main comparison. | High | Score the saved model with `scripts/export_historical_test.py` and save two reports. | The script stops if any earlier value changes. |
| 2 | The dashboard test table omitted the technical model. | `dashboard/template.html` | Readers saw a better model than the one retained. | High | Show all five strategies on one population. | Browser test compares the page with the CSV. |
| 3 | The constant-prevalence ranking showed 0 KEV CVEs in the top 1,000. | `README.md`, methodology | Tied scores were ordered by CVE ID, which is not a random queue. | High | Report capture as not applicable and add the expected random value, 4.49. | Test: K × prevalence. |
| 4 | The capacity table used development data beside a historical test table. | `dashboard/template.html` | 262 and 136 KEV CVEs could be read as the same measure. | High | Add a population selector. Historical test is the default. | Browser test on both populations. |
| 5 | The full and technical models were trained on different row counts and settings. | Methodology | 249,893 rows against 333,191 rows. The test gap is not a clean ablation. | Medium | State it beside the result. Use cross-validation for ablation claims. | Row counts saved in the report. |

### Leakage, limitations, and interpretation

| # | Issue | Affected file | Impact | Priority | Correction | Validation |
|---|---|---|---|---|---|---|
| 6 | The full-to-technical gap was attributed to CVE age and year alone. | `README.md`, dashboard, robustness document | The technical set also adds two CVSS subscores, so the gap is not purely temporal. | High | Say the result depends heavily on temporal context and name both differences. | Feature lists in `notebooks/src/robustness.py`. |
| 7 | The explainability page said "retained model" but showed the full model. | `dashboard/template.html` | The explanation described the wrong model. | High | Retitle the page and state model, sample, method, and metric. | Browser test on the title. |
| 8 | The project conclusion was not stated in one consistent form. | README, dashboard, status | A reader could infer an operational gain over EPSS. | High | Use one conclusion text in every required place. | Test compares the text across files. |
| 9 | The Screening Queue multiplies an EPSS band by a severity band. | `notebooks/04-Risk-Management.ipynb` | The glossary warns against EPSS × CVSS. The product could be read as a risk score. | Medium | Present it as a zone rule only. Do not show or rank by the product. | Policy text and queue definitions. |

The CVSS-only and CVSS-with-CWE sets were checked. They share folds and settings and differ only in the 17 weakness fields, so that gain can be attributed to CWE.

### KPI consistency

| # | Issue | Affected file | Impact | Priority | Correction | Validation |
|---|---|---|---|---|---|---|
| 10 | Three queue definitions were used without one shared reference. | README, dashboard, policies | 18,335 and 18,176 look like a contradiction. | High | Name them Investigation List, Watchlist, and Screening Queue everywhere. | Counts recomputed in tests. |
| 11 | KEV additions over 90 days: 141 on the dashboard, 142 in notebook 04. | `dashboard/template.html` | The notebook window includes one extra day. | Low | Take the filter start from the daily series. Document the difference. | Test: filter equals the KPI. |
| 12 | Critical residual and above appetite were always the same number. | `dashboard/template.html` | A duplicated KPI looks like two findings. | Medium | Make the appetite threshold selectable. Default stays 15. | Browser test at 15 and 10. |

### Risk register logic

| # | Issue | Affected file | Impact | Priority | Correction | Validation |
|---|---|---|---|---|---|---|
| 13 | Overdue and review used the data snapshot date. | `dashboard/template.html` | A risk would never become overdue after the snapshot. | High | Use an operational date. Today is the default. | Browser test with two dates. |
| 14 | "Upcoming deadlines" included past dates. | `dashboard/template.html` | Late work was shown as upcoming. | High | List upcoming and overdue separately. | Browser test. |
| 15 | Copied residual scores counted as confirmed residual risk. | `dashboard/template.html` | Unassessed scores inflated critical risk. | High | Exclude them and add Residual Assessment Pending with its denominator. | Browser test. |
| 16 | Any edit marked the residual score as assessed. | `dashboard/template.html` | Changing an owner created a false assessment. | High | Add an explicit assessment checkbox. | Browser test: edit the owner only. |
| 17 | Closed divided by all was called completion. | Dashboard, KPI document | Closure is not the same as remediation. | Medium | Rename to risk closure and define completed remediation separately. | Browser test. |
| 18 | The last review date could not be entered. The live score was never shown. | `dashboard/template.html` | Incomplete records and a blind form. | Medium | Add both. | Browser test. |

### Dashboard, security, and front end

| # | Issue | Affected file | Impact | Priority | Correction | Validation |
|---|---|---|---|---|---|---|
| 19 | CSV exports did not neutralize spreadsheet formulas. | `dashboard/template.html` | A typed or feed value starting with `=` could run in a spreadsheet. | High | Prefix risky text with an apostrophe. | Test exports a hostile value. |
| 20 | The register export omitted controls, acceptance, and completion fields. | `dashboard/template.html` | The CSV was described as a backup but lost data. | Medium | Export every field. | Browser test on columns. |
| 21 | An unreadable saved register would be replaced on the next save. | `dashboard/template.html` | User records could be lost. | Medium | Keep a copy under a second storage key. | Browser test. |
| 22 | An unknown page address showed a blank page. Bars failed when every value was zero. | `dashboard/template.html` | Looks broken. | Low | Fall back to the overview. Guard the division. | Browser test. |
| 23 | Unused tracker styles remained. | `dashboard/template.html` | Harder to maintain. | Low | Remove them. | Visual check. |

### Documentation, reproducibility, and repository

| # | Issue | Affected file | Impact | Priority | Correction | Validation |
|---|---|---|---|---|---|---|
| 24 | The README read as an execution log. | `README.md` | A hiring manager could not find the answer quickly. | High | Rewrite around the decision, evidence, and recommendation. | Link and image test. |
| 25 | `environment.yml` was empty and `requirements.txt` had only minimum versions. | Root | Results could not be reproduced exactly. | Medium | Record the installed versions that produced the results. | Compared with the environment. |
| 26 | `LICENSE` is empty. | Root | Reuse terms are undefined. | Medium | Owner decision. No license was assigned. | Flagged in README and status. |
| 27 | `index.html` was copied by hand. | Root, builder | The live page could differ from the canonical build. | High | The builder writes both. The old root address redirects. | Byte comparison test. |
| 28 | The dashboard backup and a pointer notebook were kept. Status and plan were stale. | `dashboard/`, `notebooks/02-model.ipynb`, root | Clutter and mixed signals. | Low | Remove the two files. Git history keeps them. Update both documents. | Repository listing. |
| 29 | `reports/images/` holds eight older chart copies that nothing references. | `reports/images/` | Duplicate figures. | Low | Kept and listed for the owner to decide. | Reference search. |
| 30 | Notebook outputs contain local folder paths. | `notebooks/` | Shows a local user name. No secret is exposed. | Low | Kept, because validated outputs are preserved. | Secret scan. |

## Security scan

No API key, password, token, or private key pattern was found in code, documents, notebooks, or generated pages. `.env.example` contains comments only.

## Outcome

| Status | Issues |
|---|---|
| Corrected and tested | 1-8, 10-22, 24, 25, 27 |
| Corrected, checked by reading | 9, 23, 28 |
| Waiting for the owner | 26 (license), 29 (duplicate images) |
| Accepted as is | 30 (local paths in notebook outputs) |

Final test run: 45 executed, 45 passed, 0 failed, 0 skipped. Browser tests ran in Google Chrome at 390, 768, and 1440 pixels.

Not tested: Safari and Firefox, creating the environment from `environment.yml` with conda, and a full rerun of the notebooks.

After publication, repeat one check on the live site: open each page and confirm that saved register records are still there.
