# Changelog

## Portfolio release, 29 December 2026

No model was retrained. Notebooks and earlier reports are unchanged.

### Added

- Verified historical test reports that include the technical model, with a script that reproduces them
- Five executive charts and a script that builds them from the reports
- Real dashboard screenshots and a script that captures them
- Automated tests for data, model results, the dashboard, and documentation
- Screening Queue filter, evaluation population selector, operational date, and appetite threshold
- Residual Assessment Pending KPI
- Twelve synthetic demo risks and a restore button that keeps user records
- Audit report and decision record
- License notice: all rights reserved, chosen by the owner

### Changed

- README rewritten around the business decision
- One project conclusion in the README, status, and three dashboard pages
- Explainability page now names the full model it describes
- Robustness text no longer attributes the full model's advantage to age and year alone
- Completion rate renamed to risk closure. Completed remediation has its own definition
- Exact package versions recorded
- The builder writes `index.html`. The old root address redirects to it

### Fixed

- Overdue and review checks used the data snapshot date
- Upcoming deadlines included past dates
- Copied residual scores counted as confirmed
- Any edit marked a residual score as assessed
- CSV exports did not neutralize spreadsheet formulas
- Unknown page addresses showed a blank page
- The recent KEV filter used a different first day from the KPI

### Removed

- Dashboard backup and the empty pointer notebook `02-model.ipynb`. Both remain in Git history
