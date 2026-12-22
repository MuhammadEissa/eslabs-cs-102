# Session 09 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O9.1 — Conduct a qualitative risk assessment on a scenario asset register** (Apply).
- **O9.2 — Map technical findings to NIST CSF 2.0 subcategories and to CBUAE ISR / ADHICS / UAE PDPL requirements** (Analyse).
- **O9.3 — Write a one-page executive risk and incident report with metrics (MTTD, MTTR)** (Create).

**Alignment.** NICE Framework Work Role OG-WRL-012 Security Control Assessment · CompTIA CySA+ CS0-004 Domains 2.0 Vulnerability Management and 4.0 Reporting and Communication, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST CSF 2.0 Govern and Identify functions: GV.RM-06 (a standardised method for calculating and prioritising cybersecurity risks), ID.RA-04, ID.RA-05 and ID.RA-06 (likelihood, impact, risk and risk response), ID.AM-05 (assets prioritised by classification and criticality) and GV.OC-03 (legal and regulatory requirements understood and managed) (NIST, 2024) · Regulatory lens: the Central Bank of the UAE's information security requirements (called CBUAE ISR in this course), ADHICS, the UAE Information Assurance Standard, the UAE Personal Data Protection Law and PCI DSS v4.0.1.

**Where this session sits.** The first eight sessions produced technical findings: baseline drift in Session 03, brute force and suspicious processes in Session 04, beaconing in Session 05, scan results in Session 06, an incident timeline in Session 07, and an identity compromise in Session 08. A bank's board cannot act on forty findings written in analysts' language. This session teaches the work that turns them into decisions: scoring each finding as a risk with a stated method, mapping it to the frameworks and regulations the bank answers to, measuring how fast the SOC detects and resolves incidents, and writing one page that a chief executive can read in three minutes. It is the session where a SOC analyst starts to think like a GRC analyst.

## 1. From findings to risk

A **finding** is a fact: "the portal runs a web framework with a known remote code execution flaw". A **risk** is a judgement about consequences: "an attacker could take over the online banking portal and reach customer data, and that is likely because the flaw is internet-facing and being exploited elsewhere". The difference matters because the same finding can be a small risk in one place and a large one in another. An unpatched flaw on an isolated lobby kiosk and the same flaw on the internet banking portal have the same CVSS score and very different risks.

The vocabulary of risk assessment is short, and the course uses it consistently:

| Term | Meaning | Example |
|---|---|---|
| Asset | Something of value that must be protected: a system, a service, data, people | The core banking system |
| Threat | A potential cause of harm: an actor or an event | A ransomware group |
| Vulnerability | A weakness a threat could exploit | Backups never restore-tested |
| Likelihood | How probable it is that the threat exploits the vulnerability in the period considered | "Likely" or 4 on a 1–5 scale |
| Impact | How bad the consequence would be for the organisation | "Severe" or 5 on a 1–5 scale |
| Risk | The combination of likelihood and impact | 4 × 5 = 20 |
| Inherent risk | The risk before the controls you are relying on | — |
| Residual risk | The risk that remains with those controls in place | — |
| Risk appetite | The amount and type of risk the organisation is willing to pursue or retain | "No Critical risks open longer than 7 days" |

NIST CSF 2.0 expresses the same ideas as outcomes. ID.RA-04 asks that "potential impacts and likelihoods of threats exploiting vulnerabilities are identified and recorded"; ID.RA-05 that "threats, vulnerabilities, likelihoods, and impacts are used to understand inherent risk and inform risk response prioritization"; and GV.RM-06 that "a standardized method for calculating, documenting, categorizing, and prioritizing cybersecurity risks is established and communicated" (NIST, 2024). The last one is the reason this session spends time on method: two analysts scoring the same finding must reach the same score, or the ranking means nothing.

**Qualitative or quantitative?** A quantitative assessment expresses risk in money or probability, for example an expected annual loss. It needs loss data that most banks do not have for cyber events. A qualitative assessment uses ordered scales (1–5, or Low to Very High) with written definitions for each level. It is faster, easier to explain to a board, and good enough to rank findings and drive decisions, provided the scales are defined in writing and applied the same way every time. This session, like most bank risk registers, uses a qualitative method.

## 2. A qualitative risk method that two analysts can repeat

A repeatable method has four parts: an asset register, a likelihood scale, an impact scale and a matrix that turns the two into a band.

**The asset register.** Impact belongs to the asset, not to the finding. A register records, for each asset, its owner, the business service it supports, the classification of the data it holds and how quickly it must be restored after an outage (its **recovery time objective**, RTO). CSF 2.0 ID.AM-05 asks that "assets are prioritized based on classification, criticality, resources, and impact on the mission" (NIST, 2024). An asset register without owners is a list; with owners, it tells you who must accept or treat each risk.

**Likelihood rules.** Likelihood should come from facts you can check, not from instinct. Useful facts are:

- **Exposure.** Can an attacker reach the weakness from the internet, only from inside the network, or only from a restricted segment?
- **Exploit status.** Is the weakness being exploited by real attackers (for example, it is in CISA's Known Exploited Vulnerabilities catalogue, or it was exploited in your own incident), is exploit code public, or is no exploit known?
- **Compensating controls.** Is there a documented control that makes exploitation harder, such as an isolated network, a jump host, or a mail filter?

A method states how each fact moves the score, for example a base value for exposure, plus one for known exploitation, minus one for a compensating control, kept between 1 and 5.

**Impact rules.** Impact comes from the asset: how sensitive is its data (its classification), and how quickly must it be back (its RTO)? A common rule takes the worse of the two, because a system can matter for confidentiality, for availability or for both. Many banks add a rule for personal data: if the asset holds it, impact cannot be rated below a set level, because a breach brings regulatory, notification and customer consequences on top of the technical damage.

**The matrix.** Multiplying likelihood by impact gives a score from 1 to 25, and the score falls into a band. A typical five-by-five matrix looks like this:

| Likelihood ↓ / Impact → | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| **5** | 5 | 10 | 15 | 20 | 25 |
| **4** | 4 | 8 | 12 | 16 | 20 |
| **3** | 3 | 6 | 9 | 12 | 15 |
| **2** | 2 | 4 | 6 | 8 | 10 |
| **1** | 1 | 2 | 3 | 4 | 5 |

The bands are a policy decision written into the method (Lab 09 gives you the bank's). What matters is that they are written down before anyone scores a finding.

**A worked example (not from the lab pack).** A hospital's appointment-booking site (classification Confidential, RTO 24 hours, holds patient names and phone numbers) runs a booking plug-in with a published exploit. The site is on the internet; there is no compensating control. With a method that scores internet exposure 4, a public exploit +0, Confidential 4, an RTO of 24 hours 4, and personal data at least 4: likelihood 4, impact 4, score 16. If the same plug-in ran on an internal staff rota system (Internal, RTO 72 hours, no personal data), likelihood would be 3 and impact 3, score 9: same flaw, a different risk.

**Pitfalls that break a risk register.**

| Pitfall | What goes wrong | Fix |
|---|---|---|
| Scoring the vulnerability, not the risk | CVSS goes into the register as if it were risk; every critical CVE becomes a critical risk | Use CVSS and exploit data as inputs to likelihood; take impact from the asset |
| Double counting | The same fact raises both likelihood and impact | Decide which scale each fact belongs to, and write it into the method |
| Ignoring compensating controls | Isolated systems look as risky as exposed ones | Credit only documented, verified controls |
| Crediting undocumented controls | "The firewall probably blocks it" lowers the score | No evidence, no credit |
| Anchoring | The first score someone says becomes the answer | Score from the rules, then discuss |
| Never re-scoring | A risk scored last year keeps its old band after the exploit goes public | Re-score on new facts and at a fixed interval |

## 3. Treating risk

Every scored risk needs a decision. The four classic **risk responses** are:

| Response | What it means | Example |
|---|---|---|
| Mitigate (treat) | Reduce likelihood or impact with a control | Patch the portal; add MFA to the console |
| Transfer (share) | Move some of the financial impact to a third party | Cyber insurance; a contract clause with a provider |
| Avoid | Stop the activity that creates the risk | Retire the unsupported kiosks |
| Accept | Keep the risk knowingly, within appetite | A Low risk on the marketing site, reviewed in 12 months |

CSF 2.0 ID.RA-06 asks that "risk responses are chosen, prioritized, planned, tracked, and communicated", and ID.RA-07 that "changes and exceptions are managed, assessed for risk impact, recorded, and tracked" (NIST, 2024). In practice that means a **risk register** row for each risk, with at least: the finding, the asset and its owner, likelihood, impact, score and band, the chosen response, the action and its due date, and the status.

**Owners and appetite.** A risk can only be accepted by someone with the authority to accept it, usually the asset's business owner, and only within the appetite the board has set. A SOC analyst never accepts a risk on the bank's behalf. Appetite is usually written as rules per band: which bands must be treated, by when, and who must be told. Lab 09 gives you Gulf Meridian Bank's rules.

**Exceptions.** When a fix is not possible in time (a vendor has no patch, a system cannot be restarted until a holiday), the owner can request an exception. A good exception names a compensating control, has an expiry date, and is re-assessed when it expires. An exception without an expiry date is an acceptance by the back door.

## 4. NIST CSF 2.0 as the common language

NIST's Cybersecurity Framework 2.0 organises cybersecurity outcomes into six **functions**: Govern (GV), Identify (ID), Protect (PR), Detect (DE), Respond (RS) and Recover (RC). Each function has **categories** and each category has **subcategories**, written as outcomes rather than as controls (NIST, 2024). Because it says *what* should be achieved rather than *how*, it works as a translation layer between technical findings and the many control frameworks and regulations a bank answers to.

The categories you will use most when mapping SOC findings are:

| Function | Category | Typical findings |
|---|---|---|
| Govern | GV.RM Risk Management Strategy; GV.OC Organizational Context | No risk method; regulatory requirements not tracked |
| Identify | ID.AM Asset Management; ID.RA Risk Assessment | Unknown assets; vulnerabilities not recorded or prioritised |
| Protect | PR.AA Identity Management, Authentication, and Access Control | Missing MFA, over-privileged roles, shared accounts |
| Protect | PR.DS Data Security | Unencrypted data, untested backups |
| Protect | PR.PS Platform Security | Unpatched software, configuration drift, logging switched off |
| Protect | PR.IR Technology Infrastructure Resilience | Flat networks, no segmentation |
| Detect | DE.CM Continuous Monitoring; DE.AE Adverse Event Analysis | Log sources missing from the SIEM; alerts not analysed |
| Respond | RS.MA Incident Management; RS.AN Incident Analysis; RS.MI Incident Mitigation | Slow containment; root cause not found |
| Recover | RC.RP Incident Recovery Plan Execution | Restores fail or are slow |

**Mapping a finding to subcategories.** Read the finding, ask which outcome failed, and pick the subcategory whose wording describes that outcome. Usually one or two fit; listing six dilutes the message. Some examples with their exact wording (NIST, 2024):

| Finding (example) | Subcategory | Why |
|---|---|---|
| Critical patch not applied for 60 days | PR.PS-02: Software is maintained, replaced, and removed commensurate with risk | The software was not maintained in line with its risk |
| Server baseline has drifted from the approved configuration | PR.PS-01: Configuration management practices are established and applied | The configuration practice was not applied |
| Audit logging off on servers | PR.PS-04: Log records are generated and made available for continuous monitoring | Logs are not generated |
| Administrator accounts without MFA | PR.AA-03: Users, services, and hardware are authenticated | Authentication is weaker than the risk requires |
| Role with permissions beyond its job | PR.AA-05: Access permissions … incorporate the principles of least privilege and separation of duties | Least privilege is not applied |
| Backups never restore-tested | PR.DS-11: Backups of data are created, protected, maintained, and tested | The "tested" part fails |
| SIEM missing a log source | DE.CM-01: Networks and network services are monitored to find potentially adverse events | Part of the network is not monitored |
| An incident was contained | RS.MI-01: Incidents are contained | The response outcome to evidence |

**Profiles and tiers.** CSF 2.0 lets an organisation describe its **Current Profile** (the outcomes it achieves today) and its **Target Profile** (the outcomes it aims for), and plan the gap between them. It also describes four **Tiers** that characterise how rigorous its risk governance and management are: Partial, Risk Informed, Repeatable and Adaptive (NIST, 2024). A mapped risk register is the raw material for a Current Profile: each open finding is evidence that a subcategory is not yet fully achieved.

## 5. The UAE regulatory lens

A bank or hospital in the UAE answers to more than one framework. Mapping a finding to the right requirement turns "we should fix this" into "we are required to fix this", which changes the conversation with the business. The frameworks in this course's lens are:

| Framework | Who issues it and who it covers | Where to read the current text |
|---|---|---|
| CBUAE information security requirements (CBUAE ISR in this course) | The Central Bank of the UAE, for the financial institutions it licenses | The CBUAE Rulebook, https://rulebook.centralbank.ae |
| ADHICS (Abu Dhabi Healthcare Information and Cyber Security Standard) | The Department of Health – Abu Dhabi, for healthcare entities in Abu Dhabi that handle health information | The Department of Health website, https://www.doh.gov.ae |
| UAE Information Assurance Standard | The UAE's national information assurance baseline, referenced for government and critical-sector entities | The issuing authority's published text (your instructor provides the current version) |
| UAE PDPL: Federal Decree-Law No. 45 of 2021 on the Protection of Personal Data | The UAE federal government; personal data processing, with stated exclusions | The official UAE legislation portal, https://uaelegislation.gov.ae |
| PCI DSS v4.0.1 | The PCI Security Standards Council, for entities that store, process or transmit payment card data | https://www.pcisecuritystandards.org |

Three rules keep regulatory mapping honest:

1. **Cite from the text, never from memory.** Regulations are revised, renumbered and reissued. A clause number quoted from an old slide deck or a vendor blog can be wrong, and a wrong citation in a report to a regulator is worse than none. Open the current official text, find the requirement, and quote its identifier and title as the text gives them. If you cannot find a requirement that fits, say so.
2. **Map the outcome, not the keyword.** A finding about untested backups maps to the regulation's requirement on backup and recovery testing, not to every requirement that mentions the word "backup". Use the CSF 2.0 subcategory you chose as the bridge: find the requirement that asks for the same outcome.
3. **Check scope before you claim an obligation.** Each instrument applies to defined entities and data. ADHICS applies to healthcare entities in Abu Dhabi, not to a Dubai bank; PCI DSS applies to the cardholder data environment, not to the marketing website. The PDPL's scope article lists categories of data and entities it does not apply to, and personal data governed by its own sector legislation may fall outside it, so read that article before you write "PDPL applies".

**Personal data changes the stakes.** When a finding involves personal data (customer statements, patient records, staff files), the consequences include legal obligations to protect the data and, after a breach, possible notification duties under the applicable law and the sector regulator's rules. That is why many risk methods, including Lab 09's, raise the impact floor for assets that hold personal data, and why a one-page report must say plainly whether personal data was involved.

**Banking and healthcare side by side.** Charter decision 6 lets each cohort run its GRC work as a bank (Gulf Meridian Bank: CBUAE ISR and PCI DSS) or as a hospital group (Al Noor Health: ADHICS). The method is identical: a CSF 2.0 subcategory first, then the sector requirement that asks for the same outcome, then the personal-data question. Lab 09 gives both columns so you can compare how the two sectors express the same control.

## 6. Security metrics: MTTD, MTTR and friends

Executives and regulators ask two questions about security operations: how quickly do we notice an attack, and how quickly do we deal with it? The two metrics most SOCs report for them are:

| Metric | Usual definition | Start and stop |
|---|---|---|
| MTTD (mean time to detect) | Average time from the start of malicious activity to its detection | First malicious activity → alert or report that started the response |
| MTTR (mean time to respond, or to resolve, or to recover) | Average time from detection to the end of the response | Detection → resolution (or containment, or recovery) |

Neither metric has one universal definition. "R" can mean respond, remediate, resolve or recover, and the stop point changes the value by days. The rule is therefore the same as for risk scoring: **write the definition down, use it every time, and print it next to the number.** Lab 09 defines MTTD as first activity to detection and MTTR as detection to resolution.

Computing the mean is simple: subtract the two timestamps for each incident, convert to hours, add them, and divide by the number of incidents. Reading it well takes more care:

- **Means hide outliers.** With four incidents detected after 2, 3, 6 and 61 hours, the mean is 18 hours, though three of the four were detected within 6 hours. Report the median, or the slowest case, next to the mean, and explain the outlier: it is usually the most useful lesson in the report.
- **Small samples swing.** A quarter with four incidents can double or halve its MTTD because of one case. Show the number of incidents with the metric, and prefer trends over several periods.
- **The start time is often an estimate.** First malicious activity is found during the investigation, sometimes weeks later. A metric built on it is only as good as the investigations behind it.
- **Detected by whom?** An incident reported by a customer, a researcher or a regulator was not detected by the SOC. Many teams report the share of incidents detected internally as a separate metric.

Other metrics that belong in an executive report are those that track risk treatment and control coverage: the number of open Critical and High risks and how many are past their due date, the share of systems sending logs to the SIEM, the share of privileged accounts with MFA, and the share of critical patches applied within their SLA. A good metric has an owner, a definition and a target, and it leads to a decision when it moves.

## 7. Writing the one-page executive report

A board member or chief executive has minutes, not hours. The one-page report exists to get a decision, so it is built backwards from the decisions you need.

**Structure.** A dependable layout, top to bottom:

1. **Bottom line first (two or three sentences).** The overall position and the one thing you need: "Two Critical risks remain open, one of them the online banking portal. We ask the committee to approve an emergency change window this week."
2. **What happened** (for an incident report): one short paragraph in business terms: what was affected, whether customer or personal data was involved, whether it is contained.
3. **Risk position:** the number of risks per band, and the top risks in one line each, in business language, with owner and due date.
4. **Metrics:** MTTD and MTTR with their definitions, the number of incidents, the comparison with the previous period or the target, and one sentence of interpretation.
5. **Decisions and support requested:** numbered, each with a cost or effort, an owner and a date.
6. **Regulatory and notification position:** which obligations are engaged and what has been done or is due.

**Language.** Write for a reader who is intelligent and not technical. Translate every finding into its consequence: not "RCE in ESL-VULN-999 on WEB-07" but "a flaw that lets an attacker take over the online banking portal, which serves our retail customers". Use numbers, not adjectives ("five Critical risks", not "several serious issues"). Name owners and dates. Avoid colour-only signals: a red cell means nothing on a black-and-white printout or to a colour-blind reader, so write the band in words.

**What to leave out.** Raw logs, tool names, IP addresses, CVE lists and ATT&CK IDs belong in the technical appendix, not on the page. The page must stay true to them, and every number on it must be traceable to the register and the incident records.

**Check before sending.** Read the page as the recipient: can they say, after one reading, what the position is, what you need from them and by when? If not, rewrite the first paragraph.

## Case study

**Capital One: a cloud data breach and a regulatory penalty for risk management (2019–2020).** Capital One reported that on 19 July 2019 it determined that an outside individual had gained unauthorised access to its systems; the access had occurred on 22 and 23 March 2019. The issue was reported to the bank by an external security researcher through its Responsible Disclosure Program on 17 July 2019. Capital One described the cause as a configuration vulnerability, and stated that the incident affected approximately 100 million individuals in the United States and approximately 6 million in Canada. The data included credit card application data, about 140,000 US Social Security numbers, about 80,000 linked bank account numbers and about 1 million Canadian Social Insurance Numbers; the bank stated that no credit card account numbers or log-in credentials were compromised (Capital One, n.d.).

On 6 August 2020 the US Office of the Comptroller of the Currency (OCC) assessed an $80 million civil money penalty against the bank. The OCC cited the bank's failure to establish effective risk assessment processes before migrating significant information technology operations to the public cloud, and its failure to correct the deficiencies in a timely manner; it found these to be unsafe or unsound practices and violations of the interagency information security standards. The OCC gave positive weight to the bank's customer notification and remediation efforts (OCC, 2020).

**Lessons for GRC practice:**

1. **Regulators judge the process, not only the breach.** The penalty was for failing to assess and manage risk before a major change. A documented, repeatable risk method (GV.RM-06, ID.RA-05) is evidence a regulator will ask for.
2. **Detection time is a board-level number.** About four months passed between the unauthorised access (March 2019) and the bank determining it had happened (July 2019), and the trigger was an outside researcher, not the bank's own monitoring. As an MTTD case, it would be both long and "not detected internally": the two numbers Section 6 says to report.
3. **Change is when risk assessments matter most.** A cloud migration changes the assets, the exposure and the controls at the same time. Re-scoring risks on change, not only once a year, is what the OCC found missing.
4. **Notification and remediation count.** The regulator credited the bank's notification and remediation. Reporting clearly and quickly, the subject of Lab 09's executive page, is part of the response, not an afterthought.

**Discussion.** If Gulf Meridian Bank's board asked, "Could we receive a penalty like this?", which three items from your Lab 09 risk register and metrics would you show to answer, and what would you say about each in one sentence?

## Key terms

| Term | Definition |
|---|---|
| Asset register | The list of assets with owner, business service, data classification, RTO and whether they hold personal data |
| Likelihood / impact | How probable it is that a threat exploits a weakness / how severe the consequence would be |
| Risk score and band | Likelihood × impact on a 1–25 scale, and the named band (Low to Critical) it falls in |
| Inherent / residual risk | Risk before / after the controls you rely on |
| Compensating control | A documented control that reduces the risk when the primary fix is not in place |
| Risk appetite | The level and type of risk the board is willing to accept, usually written as rules per band |
| Risk response | Mitigate, transfer, avoid or accept |
| Risk register | The record of each risk, its score, owner, response, due date and status |
| Exception | A time-limited, owner-approved acceptance with a compensating control and an expiry date |
| CSF 2.0 subcategory | A specific outcome, such as PR.AA-05, used to map findings to a common language |
| Current / Target Profile | The CSF outcomes an organisation achieves today / aims to achieve |
| RTO | Recovery time objective: how quickly a service must be restored |
| MTTD / MTTR | Mean time to detect / mean time to respond (or resolve), with a stated definition |
| Bottom line up front | Opening a report with the conclusion and the decision needed |

## Summary

- A finding is a fact; a risk is a judgement of likelihood and impact for a specific asset. The same flaw can be a Low risk on one asset and a Critical risk on another.
- A risk method must be written and repeatable: likelihood from checkable facts (exposure, exploitation, compensating controls), impact from the asset (classification, RTO, personal data), a matrix and bands fixed in advance.
- Every risk gets an owner and a response (mitigate, transfer, avoid, accept) within the board's appetite; exceptions need compensating controls and expiry dates.
- NIST CSF 2.0 subcategories are the common language for mapping findings; pick the one or two whose wording describes the failed outcome.
- Map to CBUAE ISR, ADHICS, the UAE IA Standard, the PDPL or PCI DSS from the current official text, after checking scope; never quote a clause number from memory.
- MTTD and MTTR need written definitions; report the number of incidents, look for outliers, and say how incidents were detected.
- The executive page leads with the bottom line and the decisions needed, uses business language and numbers, and keeps technical detail in an appendix that every number can be traced to.

## References

Capital One. (n.d.). *Information on the Capital One cyber incident*. Retrieved October 13, 2026, from https://www.capitalone.com/digital/facts2019/

Central Bank of the UAE. (n.d.). *CBUAE Rulebook*. Retrieved October 13, 2026, from https://rulebook.centralbank.ae

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Department of Health – Abu Dhabi. (n.d.). *Department of Health – Abu Dhabi*. Retrieved October 13, 2026, from https://www.doh.gov.ae

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

Office of the Comptroller of the Currency. (2020, August 6). *OCC assesses $80 million civil money penalty against Capital One* (News Release 2020-101). Retrieved October 13, 2026, from https://www.occ.gov/news-issuances/news-releases/2020/nr-occ-2020-101.html

PCI Security Standards Council. (n.d.). *PCI Security Standards Council*. Retrieved October 13, 2026, from https://www.pcisecuritystandards.org

United Arab Emirates. (2021). *Federal Decree-Law No. 45 of 2021 on the Protection of Personal Data*. UAE Legislation. Retrieved October 13, 2026, from https://uaelegislation.gov.ae
