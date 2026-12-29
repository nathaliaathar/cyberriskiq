# Business understanding

This document defines the cybersecurity problem, the stakeholders, and the decisions this first phase is meant to support. The analysis uses public vulnerability intelligence only. It does not measure a specific company's exposure.

## What vulnerability management is

Vulnerability management is the ongoing process of finding weaknesses in software and systems, judging which ones matter, and getting them fixed or otherwise contained.

A typical cycle looks like this:

1. Discover assets and the software running on them.
2. Identify known vulnerabilities that affect that software.
3. Prioritize which vulnerabilities to handle first.
4. Remediate, mitigate, or formally accept the remaining risk.
5. Verify that the action worked, then repeat.

Public catalogs such as NVD, CISA KEV, and EPSS help with steps 2 and 3. They do not replace an asset inventory, a patch process, or a business impact assessment.

## What a security analyst faces daily

A security analyst rarely has time to patch every new CVE. A realistic day includes:

- A large inbound queue of newly published vulnerabilities.
- Incomplete or delayed vendor information.
- Pressure to patch "Critical" items first, even when those items are not the ones attackers are using.
- Limited maintenance windows, especially in production, OT, and IoT environments.
- The need to explain priority decisions to IT, product owners, and leadership in plain language.

The practical question is usually: **given limited time, which vulnerabilities should we investigate or remediate first, and why?**

## Vulnerability, threat, exploit, and incident

These four words are often mixed together. They describe different things.

| Term | Meaning | Example |
|---|---|---|
| Vulnerability | A weakness in software, hardware, or configuration that could be abused. | A web application fails to sanitize input, allowing SQL injection. |
| Threat | A potential cause of harm, such as an attacker, malware family, or campaign. | A ransomware group that targets internet-facing file-transfer servers. |
| Exploit | A method or piece of code that takes advantage of a vulnerability. | A working proof-of-concept or weaponized payload for that SQL injection. |
| Security incident | An event that actually harms confidentiality, integrity, or availability. | Attackers used the SQL injection to steal customer records. |

A vulnerability can exist with no known exploit. An exploit can exist with no confirmed incident in a given company. An incident is evidence that harm already happened.

## Core terms used in this project

| Term | Plain meaning |
|---|---|
| CVE | A public identifier for one disclosed vulnerability, such as `CVE-2021-44228`. |
| CVSS | A standardized severity score for the intrinsic seriousness of a vulnerability, from 0.0 to 10.0. |
| EPSS | A daily probability estimate that a CVE will be exploited in the wild in the next 30 days. |
| CISA KEV | The U.S. CISA catalog of vulnerabilities with reliable evidence of exploitation in the wild. |
| CWE | A category of weakness type, such as `CWE-79` for cross-site scripting. |
| CPE | A structured name for a vendor, product, and version, used to say which software a CVE affects. |

Longer definitions are in `docs/cybersecurity_glossary.md`.

## Severity is not the same as risk

**Severity** describes how bad a vulnerability could be if it were exploited, based on technical characteristics such as attack vector and impact.

**Risk** combines more than severity:

- How likely exploitation is.
- Whether the vulnerable product is actually present.
- Whether an attacker can reach it.
- What the affected system does for the business.
- Whether compensating controls already reduce the chance or impact.

CVSS Base Score is a severity measure. FIRST, the owner of CVSS, states that the Base Score should not be used alone to assess risk. EPSS estimates exploitation likelihood at a global population level. Neither score knows whether a given hospital, factory, or bank actually runs the affected product.

## Why CVSS-only prioritization is insufficient

CVSS is useful because it is standard, comparable, and widely reported. It is not enough on its own for three reasons:

1. **Many vulnerabilities receive High or Critical scores.** If a large share of the catalog looks urgent, the label stops helping a team choose.
2. **Severity does not measure attacker interest.** A Critical CVE with no observed exploitation can be less urgent than a Medium CVE that is already being used in attacks.
3. **CVSS Base Score ignores local context.** The same CVE can be remotely reachable in one company and isolated in another.

CISA KEV and EPSS exist because defenders needed signals closer to real exploitation. They still do not replace asset and exposure data.

## How vulnerability intelligence supports decisions

### Enterprise IT

In enterprise environments, intelligence helps a vulnerability management team:

- Separate the daily CVE flood into a smaller investigation queue.
- Escalate confirmed exploited vulnerabilities even when other scores look moderate.
- Brief leadership with counts, trends, and the limits of public data.
- Prepare for later matching against scanners and asset inventories.

### OT and IoT

OT and IoT environments add constraints that public scores do not capture:

- Patch windows may be rare because downtime affects safety or production.
- Some devices cannot be patched and must be isolated or monitored instead.
- Asset inventories are often incomplete.
- A Medium vulnerability on an internet-exposed controller can matter more than a Critical vulnerability on a lab workstation.

This project can still help OT and IoT teams by ranking public vulnerabilities and explaining why a score is high or low. It cannot decide plant-floor priority without asset, exposure, and safety context.

## Stakeholders

| Stakeholder | Objective | Decision this project should support |
|---|---|---|
| Security analyst | Reduce the chance of exploitation with limited time. | Which CVEs to investigate first this week. |
| Vulnerability management lead | Run a consistent, explainable prioritization process. | Which ranking rule to use, and where it fails. |
| IT / platform owners | Patch without unnecessary disruption. | Which products and weakness types create the largest public vulnerability load. |
| CISO / security leadership | Understand residual cyber risk and reporting quality. | Whether severity-only reporting is hiding exploited or high-likelihood CVEs. |
| OT / IoT operators | Protect safety and uptime. | Which public CVEs deserve local exposure review, without treating CVSS as a plant-floor order. |

## Business problem statement

Security teams receive more public vulnerability records than they can remediate immediately. Severity scores alone do not show which vulnerabilities are being exploited or are likely to be exploited soon. Without a clear, evidence-based way to combine severity, exploitation likelihood, and confirmed exploitation, teams can spend scarce remediation effort on vulnerabilities that look severe on paper while missing vulnerabilities that attackers are actually using.

## Project objectives for this phase

1. Explain the vulnerability intelligence problem in business language.
2. Inspect the actual local dataset, including missing fields and join risks.
3. Define KPIs that public CVE data can support, and name the operational KPIs this dataset cannot support.
4. Prepare an EDA plan organized around analyst questions.
5. After approval, execute that EDA and report only computed findings.

Machine learning, dashboards, and an AI security analyst are later phases. They are out of scope until the descriptive analysis is validated.

## Analytical success criteria

This phase is successful if:

- Every important column is defined, including known gaps.
- Data quality issues are measured on the local files, not assumed from the Kaggle description.
- KPIs distinguish public vulnerability intelligence from operational vulnerability management.
- Proposed charts answer a business question and state a limitation.
- Prioritization comparisons use transparent rules, with no unexplained weighted risk score.
- Recommendations for the next phase follow from the inspected data.

## What this phase will not claim

This project will not claim to measure:

- Asset exposure
- Patch compliance
- Remediation SLA performance
- Mean time to remediation
- Organizational risk

Those metrics need an asset inventory, scanner findings, ticket history, and business impact data. None of those sources are in the current files.
