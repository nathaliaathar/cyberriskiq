# Cybersecurity glossary

Beginner-friendly definitions for the terms used in this project. Official sources are named where a standard exists.

## Vulnerability management

**Vulnerability**  
A weakness that could be exploited. In this project, a vulnerability is usually one CVE record.

**Vulnerability management**  
The process of finding, prioritizing, remediating, and verifying vulnerabilities over time.

**Remediation**  
An action that removes or reduces a vulnerability, such as applying a vendor patch.

**Mitigation**  
A compensating action that reduces risk when a full fix is not available, such as disabling a service or restricting network access.

**Patch compliance**  
The share of required patches that have been applied. This project cannot measure it, because there is no asset or patch data.

## Identifiers and catalogs

**CVE (Common Vulnerabilities and Exposures)**  
A public ID for one disclosed vulnerability. Example: `CVE-2021-44228`. A CVE ID is a name, not a severity score.

**NVD (National Vulnerability Database)**  
The U.S. NIST database that enriches CVE records with descriptions, CVSS scores, CWE mappings, CPE matches, and dates.

**Rejected CVE**  
A CVE ID that should not be used. NVD descriptions for these records usually start with a rejected reason. Rejected IDs should be excluded from vulnerability counts.

**CWE (Common Weakness Enumeration)**  
A catalog of weakness types. `CWE-79` is cross-site scripting. `CWE-89` is SQL injection. CWE answers "what kind of flaw is this?", not "how severe is this CVE?".

**NVD-CWE-Other / NVD-CWE-noinfo**  
NVD placeholders used when a specific CWE was not assigned or not available. They are not official CWE weakness types.

**CPE (Common Platform Enumeration)**  
A structured software or hardware name. Example: `cpe:2.3:a:microsoft:exchange_server:2016:*:*:*:*:*:*:*`.  
The third field is the part: `a` = application, `o` = operating system, `h` = hardware. The next fields are vendor and product.

## Scoring and exploitation signals

**CVSS (Common Vulnerability Scoring System)**  
An open standard owned by FIRST for communicating vulnerability severity. This project uses Base Score fields from the local files.

**CVSS Base Score**  
A 0.0 to 10.0 score for intrinsic severity. It is designed to stay constant over time and across environments. It is not a risk score.

**CVSS v2 vs CVSS v3.x**  
Two versions of the standard appear in this dataset. CVSS v2 uses Low / Medium / High and has no Critical band. CVSS v3.x adds Critical and uses different metric names and scales. Mixing the two versions without labeling them will distort severity analysis.

**CVSS v3.x qualitative ratings (official)**  

| Rating | Score range |
|---|---|
| None | 0.0 |
| Low | 0.1 to 3.9 |
| Medium | 4.0 to 6.9 |
| High | 7.0 to 8.9 |
| Critical | 9.0 to 10.0 |

**CVSS v2 qualitative ratings (official NVD)**  

| Rating | Score range |
|---|---|
| Low | 0.0 to 3.9 |
| Medium | 4.0 to 6.9 |
| High | 7.0 to 10.0 |

**Exploitability score**  
A CVSS subscore for how the vulnerability can be attacked. In this dataset, CVSS v2 exploitability scores go up to 10.0, while CVSS v3.x exploitability scores go up to 3.9. The two scales are not comparable.

**Impact score**  
A CVSS subscore for the consequence of successful exploitation. CVSS v2 impact scores go up to 10.0. CVSS v3.x impact scores go up to 6.0.

**EPSS (Exploit Prediction Scoring System)**  
A FIRST model that estimates the probability that exploitation activity for a CVE will be observed in the next 30 days. The score is a probability from 0 to 1. EPSS is not a severity score and not a complete risk score.

**EPSS percentile**  
The share of scored CVEs with the same or lower EPSS score. A high percentile means the CVE ranks high relative to other CVEs. It does not mean the absolute probability is high.

**CISA KEV (Known Exploited Vulnerabilities)**  
CISA's catalog of CVEs with reliable evidence of exploitation in the wild. Presence on KEV is confirmed historical exploitation. Absence from KEV does not prove that a CVE has never been exploited.

**In the wild**  
Observed in real attacks, outside a lab or isolated research setting.

## Risk language

**Severity**  
How serious a vulnerability is based on its technical characteristics.

**Likelihood**  
How probable exploitation is. EPSS is a likelihood signal. KEV is evidence that exploitation has already happened.

**Exposure**  
Whether a vulnerable asset is present and reachable. Public CVE files do not contain this.

**Risk**  
A contextual judgment that combines likelihood, exposure, and business impact. This project can support vulnerability intelligence inputs to risk discussions. It cannot compute organizational risk.

**False sense of safety from a low EPSS score**  
Most CVEs have low EPSS scores because most CVEs are not exploited in a given 30-day window. A small probability is not a guarantee of safety, especially across a large set of CVEs.

## Prioritization

**CVSS-only prioritization**  
Ranking or filtering CVEs by severity score or severity label.

**EPSS-only prioritization**  
Ranking or filtering CVEs by exploitation probability.

**KEV-first prioritization**  
Treating CISA KEV membership as a confirmed-exploitation signal that deserves review regardless of EPSS.

**Weighted risk score**  
A custom formula that combines several inputs into one number. This phase will not invent one. FIRST also warns against multiplying EPSS by CVSS, because a calibrated probability and an ordinal severity score do not produce an interpretable product.
