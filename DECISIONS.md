# Decisions

| Decision | Why | Rejected alternative |
|---|---|---|
| Use the official CISA catalog for KEV | The Kaggle flag is false on every row | Report the flag as it is |
| Keep KEV and EPSS as the operational signals | Current EPSS ranked KEV CVEs better than both custom models | Deploy the Random Forest score |
| Keep the technical model for research only | It answers whether technical fields carry signal | Keep the full model, whose score depends heavily on CVE age |
| Never combine KEV, EPSS, CVSS, and model scores into one number | They measure different things, and no weighting was validated | A weighted risk score |
| Rank by Average Precision, not accuracy | Only 0.45% of CVEs are in KEV | Accuracy or ROC-AUC alone |
| Use an EPSS threshold of 10% | It is a common starting point and keeps the queue reviewable. It is an assumption | Present it as a standard |
| Use an operational date for the risk register | A snapshot date would freeze every deadline | Compare due dates with the data snapshot |
| Leave unassessed residual scores out of residual KPIs | A copied score is not an assessment | Count them as confirmed |
| Deliver one offline HTML file | It opens anywhere and needs no server | A web framework and a database |

## Waiting for the project owner

- **Software license.** `LICENSE` is empty. Without a license, others have no clear permission to reuse the code. The dataset license does not cover the code.
- **`reports/images/`.** Eight older chart copies that nothing references. They can be deleted.
