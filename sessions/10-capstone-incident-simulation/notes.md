# Session 10 notes: capstone briefing

## Learning objectives

By the end of the session, the learner will be able to:

- **O10.1 — Respond end-to-end to a simulated multi-stage intrusion: detect, investigate, contain, report** (Create).
- **O10.2 — Justify containment, eradication and recovery decisions to a mock CISO panel** (Evaluate).

**Alignment.** NICE Framework Work Roles PD-WRL-001 Defensive Cybersecurity and PD-WRL-003 Incident Response · CompTIA CySA+ CS0-004 Domain 3.0 Incident Response and Management and Domain 4.0 Reporting and Communication, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST SP 800-61 Rev. 3 and the NIST Cybersecurity Framework (CSF) 2.0 Respond (RS) and Recover (RC) functions · the UAE regulatory lens from Session 09.

**Where this session sits.** Sessions 04 to 09 each trained one part of the job: hunting in a SIEM, reading network evidence, prioritising weaknesses, preserving evidence and building a timeline, investigating cloud and identity logs, and reporting risk to executives. The capstone puts them together under time pressure, in a team, on one incident. These notes are your capstone briefing: read them before Session 10, because the simulation starts on time. This is the one scheduled part of the course: when you have finished Session 09, ask for a date under **Lesson questions** on the Capstone lesson, and your instructor puts you in a team.

## 1. The capstone briefing

The capstone is a live team simulation of a multi-stage intrusion at a fictional organisation: Gulf Meridian Bank for a banking team, or Al Noor Health for a healthcare team. Your instructor tells you which one at the start of the simulation. You work in a team as the organisation's incident response team, from the first alert to a briefing for the Chief Information Security Officer (CISO).

The capstone has three parts:

| Part | Who | What you produce | Where it is assessed |
|---|---|---|---|
| Team simulation | Your team | Triage decisions, a shared investigation log, a timeline and a containment plan | Evidence for your report |
| CISO panel | Your team, each member answering | A short briefing, then answers to the panel's questions | Panel score sheet, part of the capstone mark |
| Capstone report | You, individually | An incident report written from the template in the **Capstone report** practical | The capstone rubric |

The evidence comes in the formats you already know. Your instructor releases it in stages during the simulation:

| Evidence format | You learned to read it in |
|---|---|
| Windows Security, Sysmon, DNS and firewall events | Session 04 (Splunk searches or jq on JSON) |
| Network connection, DNS and HTTP logs in Zeek format | Session 05 |
| Host artefact exports (processes, logons, files, network connections) and evidence files to hash | Session 07 |
| Cloud audit logs and identity sign-in logs | Session 08 |

The first release is a short first-alert brief: what fired, where and when. Everything after that, you must find, connect and explain. Expect several stages, from the way the attacker got in to what they did once inside, and expect some of the evidence to be noise: real logs always contain ordinary activity that looks odd until you check it.

**What is new in the capstone.** In the session labs you answered numbered questions about a prepared dataset. In the capstone nobody tells you which question to ask next. You decide what to look at, in what order, and when you know enough to act. That is the skill O10.1 describes.

## 2. How the day runs

The simulation day runs for four hours. About three and a half hours are the simulation itself, which the charter allocates as the session's lab time. A typical plan:

| Time | What happens |
|---|---|
| First 10 minutes | Safety reminder, team assignments, role cards |
| About 3 hours 30 minutes | The simulation: first-alert brief, investigation, staged evidence releases (injects), containment planning, then the CISO panel |
| Last 20 minutes | Debrief: what the evidence showed, and how to write the report |

An **inject** is a planned event that changes the situation: a second alert, a new evidence file, a question from the business, a request from communications. Injects arrive on a schedule whether or not your team is ready, which is how real incidents behave. When one arrives, the incident lead decides whether it changes your priorities.

The **CISO panel** is the last part of the simulation. Your team gives a two-minute briefing (what happened, what you did, what you recommend), then each member answers exactly two questions: one about the team's containment, eradication and recovery decisions, and one about communication. The panel plays senior people from the business, IT and compliance. They will push back: "Why did you take the payment server offline during business hours?" "How do you know the attacker has gone?" "Do we have to tell the regulator?"

The **individual report** is written after the simulation, by the deadline your instructor sets. You may use your team's shared notes and the evidence, but the report, its analysis and its wording must be your own.

The **final exam** (the post-test) comes last. Take it in one sitting of 60 minutes when you have finished the course.

## 3. Roles in an incident team

An incident team that does not assign roles ends up with five people reading the same log. Assign roles in the first minutes and write them at the top of your investigation log. In a team of three to five, one person may hold two roles; rotate the scribe role if the team agrees.

| Role | Responsibilities | Session skills it draws on |
|---|---|---|
| Incident lead | Sets priorities, decides when to escalate and act, keeps the team to time, speaks first at the panel | Session 07 (declaring and managing incidents) |
| Triage and detection analyst | Validates alerts, writes and runs searches, decides what is noise | Sessions 04 and 05 |
| Investigator | Builds the timeline across hosts, network and cloud evidence; looks for scope and persistence | Sessions 05, 07 and 08 |
| Containment and recovery planner | Turns findings into actions, weighs business impact, plans verification before return to service | Sessions 03, 06 and 07 |
| Communications and scribe | Keeps the investigation log, drafts the holding statement, tracks notification questions | Sessions 07 and 09 |

Three rules make the roles work:

1. **One log, one clock.** The scribe keeps a single investigation log: every action, who did it, when (in UTC) and what it showed. Session 07 called this recording actions with their integrity and provenance preserved (CSF 2.0 RS.AN-06). It is also your evidence when you write the report.
2. **Decisions have owners.** The incident lead decides; everyone else recommends with evidence. When the lead decides, the scribe records the decision and its reason.
3. **Say what you do not know.** "We have not yet checked the other servers" is useful. Silence about it is not.

## 4. The incident lifecycle: NIST SP 800-61 Rev. 3 and CSF 2.0

Session 07 introduced NIST SP 800-61 Rev. 3, which describes incident response through the six functions of CSF 2.0 (Nelson et al., 2025). Govern, Identify and Protect are preparation. Detect, Respond and Recover are the incident response, and lessons learned feed the Improvement category (ID.IM) at any point. The capstone exercises the response functions, in the order an incident usually needs them:

| Function and category | Outcome (CSF 2.0 wording where quoted) | What your team does in the capstone |
|---|---|---|
| Detect: Adverse Event Analysis (DE.AE) | DE.AE-08: "Incidents are declared when adverse events meet the defined incident criteria" | Validate the first alert and decide, against stated criteria, whether it is an incident |
| Respond: Incident Management (RS.MA) | RS.MA-02: "Incident reports are triaged and validated" | Triage, categorise, prioritise and escalate |
| Respond: Incident Analysis (RS.AN) | RS.AN-03 establishes "what has taken place during an incident and the root cause"; RS.AN-08: "An incident's magnitude is estimated and validated" | Build the timeline, find the first affected host, look for persistence and other affected assets |
| Respond: Incident Response Reporting and Communication (RS.CO) | Stakeholders are notified and information is shared as the plan requires | Brief the CISO; decide who else must be told |
| Respond: Incident Mitigation (RS.MI) | RS.MI-01: "Incidents are contained"; RS.MI-02: "Incidents are eradicated" | Contain the spread; remove persistence and entry points |
| Recover: Incident Recovery Plan Execution (RC.RP) | Restoration is carried out and its integrity is checked | Restore from known-good state and verify before return to service |
| Recover: Incident Recovery Communication (RC.CO) | Recovery progress is communicated | Tell stakeholders when service is back and what was done |

Two points from Session 07 matter most under time pressure.

**Containment, eradication and recovery are different decisions.** Containment prevents the incident from expanding: disabling an account, isolating a host, blocking an address. Eradication removes what the attacker left behind: persistence, implants, the entry point. Recovery restores systems and services and verifies them. Each has a cost to the business, and each can destroy evidence if you do it too early. Preserve the evidence first (hash it, record it), then act.

**Keep scoping.** The first host you find is rarely the only one. Before you declare the incident contained, check every identifier you have found (accounts, addresses, file names, scheduled tasks) against the rest of the evidence.

## 5. Writing an executive incident report

Your capstone report has two readers. The CISO and the board read the first section and decide. Analysts, auditors and, if needed, the regulator read the rest and check. Write the first section last, once you know what the rest says.

The template in the **Capstone report** practical has six sections:

1. **Executive summary.** At most 200 words. Bottom line first: what happened, whether it is contained, whether customer or patient data was involved, and the decisions you need, each with an owner and a date. No tool names, addresses or technique IDs here; Session 09's one-page rules apply.
2. **Detection and triage.** The first alert, how you validated it, the severity, the criterion that made it an incident, and who you escalated to.
3. **Investigation and timeline.** The scope, the first affected host and how you know, and one timeline line per stage in UTC order: time, host or account, evidence item, what happened, and the MITRE ATT&CK v19 technique. Then what you could not determine, and why.
4. **Containment, eradication and recovery.** Each action with the evidence it rests on, the business impact, and how you verify it. Name one decision you would defend and the alternative you rejected.
5. **Executive communication.** Who must be told, by whom and when; a two-sentence holding statement for staff; time to detect and time to respond for this incident, each with its definition (Session 09 showed why the definition must sit next to the number).
6. **Control and regulatory mapping.** Three to five control gaps, each mapped to a NIST CSF 2.0 subcategory and to the sector requirement: the CBUAE information security requirements (CBUAE ISR in this course) for the bank, or ADHICS for the hospital, plus the UAE PDPL question where personal data is involved. Take identifiers only from the current text your instructor supplies; if you cannot find a matching requirement, say so.

**Facts, inferences and unknowns.** A strong incident report separates three kinds of statement. A fact is something an evidence item shows ("an outbound transfer of a stated size left the host at a stated time"). An inference is what you conclude from facts, and you label it ("this is likely the archive created ten minutes earlier"). An unknown is a gap you name ("we could not determine the entry point"). Executives can make good decisions from honest uncertainty; they cannot from false certainty.

**Writing the timeline.** Use UTC for every line and say so at the top. Copy each timestamp from the evidence, not from memory. One line per event; combine repeated events into one line with a count and a time range. Every line must name its evidence item, so that a reader can find it.

## 6. How the report is graded

Your instructor grades the capstone with one 100-point rubric, shown on the **Capstone report** practical page. The criteria and weights come from the course charter:

| Criterion | Weight | What earns the points |
|---|---|---|
| Detection and triage | 25 | The first alert validated with evidence; a justified verdict, severity and incident declaration; escalation stated |
| Investigation and timeline | 25 | Scope, the first affected host, every stage in UTC order with its evidence item and ATT&CK v19 technique, the exfiltration destination and volume, stated limits |
| Containment, eradication and recovery | 20 | Actions tied to evidence, evidence preserved first, business impact weighed, recovery verified; defended at the panel |
| Executive communication | 20 | A summary a non-technical reader can act on, a notification and stakeholder plan, metrics with definitions; clear, evidence-based panel answers |
| Control and regulatory mapping | 10 | Gaps mapped to CSF 2.0 and to the sector text, with identifiers from the current text |

Four rules apply to every criterion:

- **Your own evidence.** Findings are judged against the evidence you cite. If your team took a different but valid path through the evidence, the marks follow your evidence, not a fixed wording.
- **Show the working.** A correct finding without the evidence item, search or command that produced it earns half the points for that criterion.
- **The panel counts.** Your instructor scores your two panel answers on a score sheet: your containment answer gives 6 of the 20 points in the containment, eradication and recovery criterion, and your communication answer gives 6 of the 20 points in the executive communication criterion.
- **The pass mark.** You need at least 70 points on the capstone. The course also requires at least 70% overall, with the capstone worth 35% of your course grade.

## Case study

**Reading a published incident review as an incident report: the British Library, 2023.** Session 07 used the British Library's review of its October 2023 ransomware attack to teach evidence and timelines. Read it again now as a model of incident reporting to stakeholders (British Library, 2024).

The review states what happened in plain terms: the attack was claimed by the Rhysida ransomware gang, which "exfiltrated data, encrypted or destroyed substantial portions of our server estate, and forcibly locked out all users from our network". It gives a timeline with exact times: evidence of "an external presence on the Library network at 23:29 on Wednesday 25 October 2023"; suspicious activity blocked at 00:21 on 26 October; an unusually high volume of data traffic (440GB) leaving the estate at 1.30am on 28 October; and the incident identified as major at 07:35 that morning. It is honest about what is not known: the exact point of entry cannot be determined, "due to both the severe damage caused to our server estate by the attack and anti-forensic measures taken by the attackers". It names the most likely cause, "the compromise of privileged account credentials", and a control gap: a Terminal Services server that "was not subject to Multi-Factor Authentication (MFA)". And it draws lessons, including that "an in-depth security review should be commissioned after even the smallest signs of network intrusion" (British Library, 2024).

**Lessons for your capstone report:**

1. **Times anchor credibility.** Every key event has a date and time. Your timeline should too, in one stated time zone.
2. **Say what you could not find out, and why.** The review states that the entry point cannot be determined and gives the reason. That statement is more useful to a reader than a guess.
3. **Separate the likely cause from the proven one.** "Most likely" is a labelled inference, not a fact; label yours the same way.
4. **Turn findings into control gaps.** A server without MFA is a gap a reader can act on and map to a framework, which is what section 6 of your report asks for.

**Discussion.** The review describes suspicious activity that was blocked two days before the main attack. If you were briefing a CISO panel at that moment, what would you recommend, what evidence would you cite, and what would you say you did not yet know?

## Key terms

| Term | Definition |
|---|---|
| Capstone simulation | A timed team exercise on one multi-stage incident, from first alert to CISO briefing |
| Inject | A planned event released during a simulation that changes the situation: new evidence, an alert or a business request |
| First-alert brief | The short description of the alert that starts the incident response |
| Incident lead | The team member who sets priorities and owns response decisions |
| Investigation log | The single record of every action, its owner, its time (UTC) and its result |
| Patient zero | The first affected host or account in an intrusion |
| Containment | Actions that prevent an incident from expanding (RS.MI-01) |
| Eradication | Actions that remove persistence and entry points (RS.MI-02) |
| Recovery | Restoring systems and services, and verifying them, before return to service (RC.RP) |
| Holding statement | A short, accurate message to staff or customers while the facts are still being established |
| CISO panel | A mock panel of senior stakeholders who question the team's decisions |

## Summary

- The capstone is a team simulation, a CISO panel and an individual report; it is worth 35% of the course grade and needs at least 70 points to pass.
- Evidence arrives in the formats of Labs 04, 05, 07 and 08, released in stages as injects; the first release is a short first-alert brief.
- Assign roles in the first minutes: incident lead, triage analyst, investigator, containment planner, communications and scribe. Keep one log in UTC.
- Work through the CSF 2.0 response outcomes: declare (DE.AE-08), triage and manage (RS.MA), analyse and scope (RS.AN), communicate (RS.CO), contain and eradicate (RS.MI), recover and communicate recovery (RC.RP, RC.CO).
- Preserve evidence before disruptive actions, and keep scoping until every identifier you found has been checked.
- Write the executive summary last, for a non-technical reader, with decisions, owners and dates; separate facts, inferences and unknowns.
- Every finding must cite its evidence: findings without their working earn half the points, and the marks follow your own evidence.

## References

British Library. (2024, March 8). *Learning lessons from the cyber-attack: British Library cyber incident review*. Retrieved October 13, 2026, from https://www.bl.uk/home/british-library-cyber-incident-review-8-march-2024.pdf

Central Bank of the UAE. (n.d.). *CBUAE Rulebook*. Retrieved October 13, 2026, from https://rulebook.centralbank.ae

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Department of Health – Abu Dhabi. (n.d.). *Department of Health – Abu Dhabi*. Retrieved October 13, 2026, from https://www.doh.gov.ae

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

Nelson, A., Rekhi, S., Souppaya, M., & Scarfone, K. (2025). *Incident response recommendations and considerations for cybersecurity risk management: A CSF 2.0 community profile* (NIST Special Publication 800-61 Rev. 3). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-61r3

United Arab Emirates. (2021). *Federal Decree-Law No. 45 of 2021 on the Protection of Personal Data*. UAE Legislation. Retrieved October 13, 2026, from https://uaelegislation.gov.ae
