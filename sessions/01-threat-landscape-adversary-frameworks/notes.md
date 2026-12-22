# Session 01 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O1.1 — Classify adversary behaviours in a published breach report into ATT&CK v19 tactics and techniques** (Understand).
- **O1.2 — Differentiate the Cyber Kill Chain, Diamond Model and ATT&CK by the analytic question each answers** (Analyse).
- **O1.3 — Build a sector threat profile (UAE bank or hospital) in ATT&CK Navigator with ≥ 10 prioritised techniques** (Apply).

**Alignment.** NICE Framework Work Roles PD-WRL-006 Threat Analysis and PD-WRL-001 Defensive Cybersecurity · CompTIA CySA+ CS0-004 Domains 1.0 Security Operations and 3.0 Incident Response and Management, used as the reference blueprint (this course is not CySA+ exam preparation) · MITRE ATT&CK v19 (Enterprise).

**Where this session sits.** Cybersecurity 101 introduced threat actors, attack vectors and malware types: the vocabulary of attacks. Cybersecurity 102 starts one level up. Before you hunt in a SIEM (Session 04), read a packet capture (Session 05) or rank vulnerabilities (Session 06), you need to know which adversaries matter to your organisation and what they actually do once they are inside. This session gives you three models for describing an intrusion and a method for turning published threat reports into a prioritised list of behaviours to defend against. The session opens with the course pre-test; it measures your starting point and does not count towards your grade.

## 1. The threat picture for GCC banks and hospitals

A threat picture answers three questions for one organisation: who is likely to attack us, why, and how. It is not a list of every attack in the news. A UAE bank and a UAE hospital share much of their technology (Windows estates, Microsoft 365, VPNs, cloud services, third-party suppliers), so they share many techniques, but they attract different adversaries for different reasons.

The adversary groups below are documented in MITRE ATT&CK's group pages, which summarise public reporting and cite their sources. They are examples of the kinds of actors a GCC defender reads about, not a ranking.

| Adversary type | Example documented in ATT&CK | What the reporting says | What it means for a bank or hospital |
|---|---|---|---|
| State-aligned espionage | OilRig (G0049) | A suspected Iranian group that has targeted Middle Eastern and international victims since at least 2014, across the financial, government, energy, chemical and telecommunications sectors (MITRE, n.d.-b) | Long, quiet intrusions aimed at credentials and data; defenders must detect activity after initial access, not only block it |
| State-aligned, destructive or disruptive | Shamoon wiper (S0140), first used in 2012 (see the case study) | Wiper malware first used in 2012 by a group calling itself the "Cutting Sword of Justice", with later versions in 2016 and 2018 (MITRE, n.d.-d) | Recovery planning and offline backups matter as much as detection |
| State-aligned, sector-focused | APT33 (G0064) | A suspected Iranian group active since at least 2013 that has targeted organisations in the United States, Saudi Arabia and South Korea, with a focus on aviation and energy (MITRE, n.d.-a) | Sector matters: a profile built for an airline is not a profile for a bank |
| Financially motivated crime | Ransomware and business email compromise operators (many groups) | Data theft, extortion and payment fraud | Banks hold money and payment systems; hospitals hold time-critical systems and sensitive records, which raises the pressure to pay |
| Insiders and suppliers | Not a single group | Misuse of legitimate access, or an attacker riding a supplier's access | Third-party remote access and privileged accounts need the same scrutiny as the internet edge |

In October 2024, six agencies including CISA and the FBI described Iranian actors using password spraying and MFA push bombing against organisations in healthcare, government, IT, engineering and energy, with the aim of obtaining credentials and network information that could be sold to enable access for cybercriminals (CISA et al., 2024). Session 04 returns to that advisory's detection lessons; here it is a reminder that "nation-state" does not always mean exotic malware. Many intrusions start with stolen or guessed credentials and ordinary administration tools.

Three habits keep a threat picture honest:

1. **Use sources you can cite.** Government advisories (CISA, the UAE Cybersecurity Council, national CERTs), vendor research with technical detail, and the ATT&CK group pages, which link to their reporting. A headline is not a source.
2. **Separate the actor from the behaviour.** Attribution is hard and often contested. Behaviours (how the adversary got in, moved and stole data) are observable, and they are what your controls and detections act on.
3. **Date everything.** Adversaries change tools and infrastructure. A profile built from reporting older than a few years needs a "last reviewed" date and a reason why it still applies.

## 2. Threat intelligence that a defender can act on

Threat intelligence is information about adversaries that has been analysed so that someone can make a decision with it. The same report can feed three audiences:

| Level | Audience | Typical question | Typical product |
|---|---|---|---|
| Strategic | Board, CISO, risk committee | Which threats should change our investment and risk appetite this year? | A short briefing on actor types, motives and trends for our sector |
| Operational | SOC lead, incident response, threat hunting | Which campaigns and behaviours should we hunt for and prepare to respond to now? | A threat profile: prioritised techniques with detection and mitigation status |
| Tactical | Analysts, detection engineers, firewall and email teams | Which indicators and patterns should we block or alert on today? | Indicator lists, detection rules, blocklists |

Indicators of compromise (IOCs) such as IP addresses, domains and file hashes are cheap for an adversary to change: a new domain costs little and a recompiled file has a new hash. Behaviours are expensive to change: an adversary who relies on stealing credentials from memory, or on Remote Desktop for lateral movement, keeps doing so across campaigns. That is why this course describes adversaries in tactics, techniques and procedures (TTPs) and uses IOCs as supporting evidence. CISA's guidance on ATT&CK mapping makes the same point: searching for adversary behaviour is "a paradigm shift" from searching for IOCs (CISA, 2023).

**Procedures** are the concrete way one adversary performs a technique: the exact command, tool or sequence. Two groups can share a technique and differ completely in procedure. Your detections should target the technique where possible and use known procedures as test cases.

## 3. MITRE ATT&CK v19: structure

MITRE ATT&CK is a publicly available knowledge base of adversary tactics and techniques based on real-world observations. It is organised into matrices for three technology domains: Enterprise (Windows, Linux, macOS, cloud, network devices, containers and more), Mobile and ICS (industrial control systems). This course uses the Enterprise matrix. Version 19 was released on 28 April 2026; at release, Enterprise ATT&CK held 222 techniques and 475 sub-techniques (MITRE, 2026a). In August 2026 MITRE published v19.2, which added new groups and software without changing the tactics (MITRE, 2026b).

The building blocks:

| Object | What it is | Example (ID format) |
|---|---|---|
| Tactic | The adversary's goal for an action: the "why" | TA0001 Initial Access |
| Technique | How the adversary achieves the tactic: the "how" | T1190 Exploit Public-Facing Application |
| Sub-technique | A more specific way of performing a technique | T1561.002 Disk Wipe: Disk Structure Wipe |
| Procedure | The specific implementation one adversary used | "Shamoon overwrites disk structures such as the MBR" |
| Group | A tracked set of related intrusion activity, often under several names | G0049 OilRig |
| Software | Malware or tools used by adversaries | S0140 Shamoon |
| Campaign | Intrusion activity over a defined period with common targets and objectives | C-numbered pages |
| Mitigation | A security concept or technology that prevents a technique from succeeding | M-numbered pages |
| Detection strategy | A documented approach to detecting a technique, built from data components | DET-numbered pages |

Technique IDs have the form T plus four digits; sub-technique IDs add a dot and three digits. The ID, not the name, is the stable reference: names are sometimes reworded between versions. Always cite the version you used, because techniques are added, revised, revoked and deprecated in every release.

### The fifteen Enterprise tactics in v19

| ID | Tactic | The adversary is trying to… |
|---|---|---|
| TA0043 | Reconnaissance | gather information to plan the operation |
| TA0042 | Resource Development | establish resources (infrastructure, accounts, capabilities) to support the operation |
| TA0001 | Initial Access | get into your network |
| TA0002 | Execution | run malicious code |
| TA0003 | Persistence | keep their foothold across restarts and credential changes |
| TA0004 | Privilege Escalation | gain higher-level permissions |
| TA0005 | Stealth | hide and conceal their actions, appearing as normal behaviour |
| TA0112 | Defense Impairment | degrade, disable or undermine your defences |
| TA0006 | Credential Access | steal account names and passwords |
| TA0007 | Discovery | figure out your environment |
| TA0008 | Lateral Movement | move through your environment |
| TA0009 | Collection | gather data of interest to their goal |
| TA0011 | Command and Control | communicate with compromised systems to control them |
| TA0010 | Exfiltration | steal data |
| TA0040 | Impact | manipulate, interrupt or destroy your systems and data |

The order is roughly the order of an intrusion, but ATT&CK is a matrix, not a sequence. An adversary can skip tactics, repeat them, or go back to Discovery after every lateral movement. Some techniques sit under several tactics because one action can serve several goals: T1053.005 Scheduled Task/Job: Scheduled Task is listed under Execution, Persistence and Privilege Escalation, and T1078 Valid Accounts under Initial Access, Persistence, Privilege Escalation and Stealth (MITRE, n.d.-f; MITRE, n.d.-g). When you map a behaviour, choose the tactic that matches **why the adversary did it in that paragraph**, not the first tactic on the technique's page.

## 4. What changed in v19: Stealth and Defense Impairment

For more than a decade the largest ATT&CK tactic was Defense Evasion (TA0005). It mixed two very different kinds of behaviour: hiding (renaming a binary to look legitimate, deleting files, obfuscating a command) and attacking the defences themselves (stopping an antivirus service, clearing logs, disabling a firewall). MITRE's April 2026 release split it in two, which the release notes call one of the biggest changes in v19 (MITRE, 2026a):

| Tactic (v19) | ID | The adversary is trying to… | Character |
|---|---|---|---|
| Stealth | TA0005 (the old Defense Evasion ID) | hide and conceal their actions, appearing as normal behaviour | Blends in; the defences still work but do not notice |
| Defense Impairment | TA0112 (new) | degrade, disable or undermine the effectiveness and trustworthiness of defences | Interferes directly with defensive systems |

The tactic pages state the distinction: Stealth techniques "reduce the likelihood of detection by blending in with legitimate activity", while Defense Impairment techniques are "characterized by direct interference with defensive systems" (MITRE, n.d.-h; MITRE, n.d.-i).

Consequences for analysts:

- **Old reports use old labels.** A 2024 report that says "Defense Evasion" means one of the two new tactics; decide which from the behaviour. Deleting your own files to hide is Stealth (T1070.004 Indicator Removal: File Deletion is now listed under Stealth); stopping the defender's tools is Defense Impairment.
- **Some techniques were revoked.** Impair Defenses (T1562) was revoked in v19 and its content moved into a new technique under Defense Impairment; the release also added techniques such as Disable or Modify System Firewall and Safe Mode Boot, and moved the clearing of Windows and Linux logs out of Indicator Removal (MITRE, 2026a). An ID you remember from an older version may now redirect, so **check every ID on attack.mitre.org for the current version** before you put it in a report or a Navigator layer.
- **Detections and metrics change.** If your SOC reports "coverage of Defense Evasion", that number must be recalculated against the two new tactics.

## 5. Mapping a report to ATT&CK (O1.1)

Mapping is the skill of reading a narrative ("the attacker used the support engineer's account to log on to the payments server") and recording the behaviour as a tactic and technique, with the sentence that justifies it. CISA's best-practice guide, first published in June 2021 and updated in January 2023 with the MITRE-operated Homeland Security Systems Engineering and Development Institute (HSSEDI), sets out a repeatable process (CISA, 2023):

1. **Find the behaviour.** Read for what the adversary did on systems and applications, not for indicators. Look for how they got in and what they did afterwards, including living-off-the-land use of legitimate tools.
2. **Research the behaviour.** Go back to the original reporting for detail; search the ATT&CK website for the key verbs ("creating a scheduled task", "establishing a connection").
3. **Translate the behaviour into a tactic.** Ask why the adversary did it: to steal data, destroy it, escalate privileges?
4. **Identify the technique.** Read the technique descriptions under that tactic and pick the one that matches what happened.
5. **Identify the sub-technique.** Map to the parent technique only when the report does not give enough detail for a sub-technique.
6. **Compare your results with other analysts.** Peer review exposes bias and missed mappings.

The guide groups common mistakes into three kinds (CISA, 2023), and each has a habit that prevents it:

| Mistake | Example | Habit that prevents it |
|---|---|---|
| Leaping to conclusions | Choosing a technique from one word ("port 443") without confirming the behaviour (was it really HTTPS?) | Quote the sentence that proves the mapping; if no sentence proves it, write "insufficient detail" |
| Missed opportunities | Mapping access through an external VPN to External Remote Services (T1133) but missing Valid Accounts (T1078) when the report says legitimate credentials were used | Ask "what else had to be true for this to happen?" |
| Miscategorisation | Mapping malware that deletes arbitrary files to Data Destruction (T1485, Impact) when it was deleting its own traces, which is Indicator Removal: File Deletion (T1070.004) | Decide the tactic from the purpose before choosing the technique |

Two more pitfalls are specific to intermediate analysts:

- **Mapping the tool, not the behaviour.** "The adversary used PsExec" is not a mapping. PsExec can create a service, execute remotely and move laterally; the report's sentence tells you which of those it did.
- **Over-mapping.** A paragraph that mentions a process name is not evidence of every technique that process can perform. One well-supported technique per behaviour beats five speculative ones.

The guide also warns about biases in the reporting you map from: novelty bias (new techniques get written up more), visibility bias (each vendor sees only part of the picture), producer bias (some organisations publish far more than others), victim bias (some victims report more) and availability bias (well-known techniques are named more often) (CISA, 2023). A sector profile built from five vendor blogs inherits all five.

**Recording a mapping.** A defensible mapping has four parts: the evidence (quoted or paraphrased), the tactic, the technique or sub-technique with its ID and name as shown on the current ATT&CK page, and a confidence note when the evidence is thin. For example, from a fictional report: *"The operator scheduled a task named UpdateCheck to run the loader every hour"* → Persistence · T1053.005 Scheduled Task/Job: Scheduled Task · high confidence (the report names the scheduled task).

## 6. The Cyber Kill Chain

In 2011 Hutchins, Cloppert and Amin of Lockheed Martin published *Intelligence-Driven Computer Network Defense Informed by Analysis of Adversary Campaigns and Intrusion Kill Chains*. They borrowed the military idea of a kill chain (a sequence of steps, each of which must succeed) and defined seven phases for an intrusion (Hutchins et al., 2011):

| Phase | Definition (paraphrased from the paper) |
|---|---|
| 1. Reconnaissance | Research, identification and selection of targets |
| 2. Weaponization | Coupling a remote access trojan with an exploit into a deliverable payload, often a document |
| 3. Delivery | Transmission of the weapon to the target, for example as an email attachment, through a website or on USB media |
| 4. Exploitation | Triggering the intruder's code, through a vulnerability, the user, or an auto-execute feature |
| 5. Installation | Installing a backdoor that gives persistence |
| 6. Command and Control (C2) | An outbound channel that gives the intruder "hands on the keyboard" access |
| 7. Actions on Objectives | What the intruder came for: usually exfiltration; also integrity or availability attacks, or a hop point for further compromise |

The model's real contribution is the **course of action matrix**: for each phase, what can the defender do to detect, deny, disrupt, degrade, deceive or destroy (Hutchins et al., 2011)? An intrusion stopped at Delivery costs far less than one stopped at Actions on Objectives. The authors also argued that analysing intrusions that were stopped early still pays off, because the indicators and behaviours from the early phases link one intrusion to the next in the same campaign.

Limitations are well known. The model is centred on malware delivered from outside, so it fits insider misuse, credential abuse and cloud-only attacks poorly. Most of what happens inside the network after the first foothold (discovery, credential theft, lateral movement) is compressed into the last phase. And Reconnaissance and Weaponization usually happen outside the defender's view.

Use the Kill Chain for the question **"Where in the intrusion could we have stopped it, and with which action?"** It is the natural model for a lessons-learned review and for explaining an incident to management.

## 7. The Diamond Model of Intrusion Analysis

In 2013 Caltagirone, Pendergast and Betz published *The Diamond Model of Intrusion Analysis*, a model built around a single unit: the **event**. Every intrusion event has four core features, drawn as the corners of a diamond (Caltagirone et al., 2013):

```text
                 Adversary
                /         \
       Capability ------- Infrastructure
                \         /
                  Victim
```

| Feature | Meaning | Example from an intrusion |
|---|---|---|
| Adversary | Who is behind the event (often unknown, or tracked under a cluster name) | "Activity cluster tracked by the SOC as cluster 7" |
| Capability | The tools and techniques used | A malicious attachment, a credential-dumping tool |
| Infrastructure | The physical or logical channels used to deliver the capability and maintain control | A lookalike domain, a command-and-control server, a compromised email account |
| Victim | The target: a person, an account, a host, an organisation | An HR officer, her workstation, the bank |

The model's strength is **pivoting**. Each edge says that two features are related in this event, so a fact about one corner leads to the others. If you know an infrastructure address used against your bank, you can look for other victims that contacted it (infrastructure → victims) and other tools delivered from it (infrastructure → capabilities). Threat intelligence teams use it to link events into **activity threads** and to group threads into campaigns. Each event also carries meta-features, such as its timestamp, that help order and compare events.

Use the Diamond Model for the question **"What is connected to what, and where can I pivot next?"** It is the natural model for intelligence analysis and for clustering activity before anyone names the actor.

## 8. Choosing the model by the question (O1.2)

None of the three models is "the best". Each answers a different analytic question, and mature teams use them together:

| Model | Unit of analysis | Analytic question it answers | Typical user and product |
|---|---|---|---|
| Cyber Kill Chain (2011) | A whole intrusion as seven sequential phases | Where could we have broken the chain, and with what course of action? | Incident review, management briefing, control investment |
| Diamond Model (2013) | One event with four related features | How are adversary, capability, infrastructure and victim connected, and where can I pivot? | Threat intelligence, clustering, campaign tracking |
| MITRE ATT&CK (v19) | Individual behaviours (techniques) grouped by goal (tactics) | Exactly how did the adversary operate, and which behaviours can we detect or mitigate? | Detection engineering, threat profiles, coverage and gap analysis, red and purple teaming |

A practical way to combine them on one incident:

1. Map every behaviour to **ATT&CK** (what happened, precisely).
2. Group the ATT&CK techniques by **Kill Chain** phase to see where the intrusion could have been stopped earliest.
3. Draw a **Diamond** for the key events (initial access, command and control, exfiltration) and pivot on infrastructure and capability to look for other victims.

The models disagree in places, and that is useful. ATT&CK has no "Weaponization" (it happens on the adversary's side, partly covered by Resource Development), and the Kill Chain has no separate phase for credential theft or lateral movement. When a behaviour does not fit a Kill Chain phase cleanly, say so rather than forcing it.

## 9. Building a sector threat profile (O1.3)

A **threat profile** is a short, prioritised list of the techniques most likely to be used against one organisation or sector, with the reason each matters and the current state of defences. It turns intelligence into a work plan: what to detect first, what to test, what to mitigate.

**Step 1 — Scope.** Name the sector and organisation type (for example, "UAE retail bank with internet and mobile banking, outsourced ATM support and a cloud analytics tenant"), the assets that matter most and the time window of reporting you will use.

**Step 2 — Gather reporting.** Select three to six sources relevant to the sector and region: ATT&CK group pages that list the sector or region, government advisories, and incident reports from organisations like yours. Record each source with its date.

**Step 3 — Map and merge.** Map each source's behaviours to ATT&CK, then merge them. A technique that appears in several independent sources is more likely to matter than one that appears once.

**Step 4 — Prioritise.** Give each technique a score, and write down the scoring rule so someone else can reproduce it. A simple rule used in this course:

| Factor | Question | Points |
|---|---|---|
| Prevalence | In how many of your sources does the technique appear? | 1 per source, up to 3 |
| Relevance | Does it apply to your environment (platforms, services, suppliers)? | 0 none · 1 partly · 2 fully |
| Impact | What happens to your critical assets if it succeeds? | 1 low · 2 medium · 3 high |
| Detection gap | Can you detect it today? | 0 yes, tested · 1 partly · 2 no or unknown |

The total (0–10) orders the work: a high score means the technique is common, relevant, damaging and not yet covered. The rule is a starting point; the important thing is that the score is explained.

**Step 5 — Record it in ATT&CK Navigator.** ATT&CK Navigator is MITRE's free web application for viewing and annotating the ATT&CK matrices, hosted at https://mitre-attack.github.io/attack-navigator/. A **layer** is your annotated view of the matrix. Navigator's documentation describes the features this course uses (MITRE, n.d.-j):

- Select techniques by searching by name, ID or description, or by choosing a group or software item, which selects every technique it is mapped to.
- Give each technique a **score** (its meaning is yours to define) and a **comment** (your evidence and source), and colour the layer with a scoring gradient between a low and a high value.
- Save the layer as a JSON file ("download single layer as json"), export it to Excel, or render it as an SVG image.
- Combine layers with a score expression, for example to compare a threat profile layer with a detection-coverage layer.

The JSON layer file is text: it records the ATT&CK version, the domain and each annotated technique's ID, score and comment, which makes it easy to review, version-control and paste into a report. Navigator's documentation notes that uploaded layer files are not stored on the server, and recommends running your own instance when a layer holds sensitive content (MITRE, n.d.-j). A real bank's coverage map is sensitive: it tells an attacker where you are blind.

**Step 6 — Turn the profile into actions.** For the top techniques, record the data source you would need, whether a detection exists, and one mitigation. A profile that never changes a detection or a control has not done its job. Review it at least when a major ATT&CK version is released or a relevant advisory is published.

## Case study

**Shamoon and Saudi Aramco (2012, with later waves in 2016 and 2018).** On 15 August 2012, Saudi Aramco, the Saudi state oil company, was hit by malware that the company later said had affected about 30,000 workstations. In a statement reported on 27 August 2012, Aramco said the workstations had been cleaned and restored, and that its primary systems for hydrocarbon exploration and production were unaffected because they ran on isolated networks (Fisher, 2012). Aramco did not name the malware. Security researchers linked the attack to Shamoon (also called Disttrack), wiper malware that a group calling itself the "Cutting Sword of Justice" had claimed to use (Fisher, 2012; MITRE, n.d.-d).

Shamoon returned in November 2016. Palo Alto Networks' Unit 42 analysed new samples used against at least one organisation in Saudi Arabia: the malware had three parts (a dropper, a communications component and a wiper), carried internal domain names and administrator credentials stolen in advance, and was set to begin wiping on 17 November 2016 at 20:45 local time, the end of the Saudi working week, which "had potentially the entire weekend to spread" (Falcone, 2016). A third version was reported in December 2018 (MITRE, n.d.-d).

ATT&CK's Shamoon page lists the behaviours researchers documented across the versions. A few of them, mapped to v19 tactics, show how one piece of malware spans the matrix:

| Behaviour (from the ATT&CK Shamoon page) | Tactic | Technique |
|---|---|---|
| Uses hard-coded domain credentials when its own privileges cannot reach network shares | Persistence, Privilege Escalation, Initial Access or Stealth, depending on purpose | T1078.002 Valid Accounts: Domain Accounts |
| Scans the local subnet for other systems | Discovery | T1018 Remote System Discovery |
| Copies itself to remote machines | Lateral Movement | T1570 Lateral Tool Transfer |
| Creates a Windows service to run its payload | Persistence | T1543.003 Create or Modify System Process: Windows Service |
| Schedules a task to run the malware on targets | Execution | T1053.005 Scheduled Task/Job: Scheduled Task |
| Activates only after a preset date and time | Discovery | T1124 System Time Discovery |
| Overwrites files and disk structures such as the MBR, then reboots | Impact | T1485 Data Destruction; T1561.002 Disk Structure Wipe; T1529 System Shutdown/Reboot |

**Lessons for defenders:**

1. **Segmentation limited the damage.** By Aramco's own account, the networks that ran production were isolated and unaffected (Fisher, 2012). Session 02 returns to this: architecture is a security control.
2. **Destructive attacks are timed for you to be slow.** The 2016 trigger was set for the start of the weekend (Falcone, 2016). Detection and response plans must work outside office hours.
3. **The behaviours before the impact are detectable.** Credential use against many shares, a new service created on many hosts at once and a scheduled detonation all happen before the wipe. A threat profile that lists only the Impact techniques misses the chance to act.
4. **Models answer different questions.** The Kill Chain shows that by Actions on Objectives it was too late; the Diamond's infrastructure and capability corners (stolen credentials, internal hostnames embedded in the malware) show the adversary had prior access to plan the attack; ATT&CK lists the exact behaviours to detect.

**Discussion.** You are building a threat profile for a UAE hospital. Would you include destructive techniques such as T1485 Data Destruction among your top ten? Argue for or against using the scoring factors in section 9, and name one technique from earlier in the intrusion that you would prioritise to stop a wiper before it runs.

## Key terms

| Term | Definition |
|---|---|
| Threat picture | Which adversaries are likely to attack an organisation, why, and how |
| Strategic / operational / tactical intelligence | Intelligence for leadership decisions / for hunting and response planning / for blocking and alerting today |
| Indicator of compromise (IOC) | An artefact such as an IP address, domain or file hash that suggests a compromise; easy for an adversary to change |
| TTPs | Tactics, techniques and procedures: how an adversary operates; harder to change than IOCs |
| Tactic | In ATT&CK, the adversary's goal for an action (the "why") |
| Technique / sub-technique | In ATT&CK, how a tactic is achieved / a more specific way of doing it |
| Procedure | One adversary's concrete implementation of a technique |
| Stealth / Defense Impairment | The two v19 tactics that replaced Defense Evasion: blending in / interfering with defences |
| Revoked technique | An ATT&CK object replaced by another; its page redirects to the replacement |
| Cyber Kill Chain | Lockheed Martin's seven-phase model of an intrusion, paired with a course of action matrix |
| Diamond Model | A model of each intrusion event as adversary, capability, infrastructure and victim, used for pivoting |
| Threat profile | A prioritised list of the techniques most relevant to one organisation or sector, with reasons and defensive status |
| ATT&CK Navigator layer | An annotated view of the ATT&CK matrix (scores, colours, comments), saved as a JSON file |

## Summary

- A threat picture names likely adversaries, their motives and their behaviours for one organisation; build it from cited, dated sources and separate actors from behaviours.
- Behaviours (TTPs) are harder for an adversary to change than indicators, so profiles, detections and controls are organised around them.
- ATT&CK v19 Enterprise has fifteen tactics. Defense Evasion was split into Stealth (blending in) and Defense Impairment (interfering with defences); some techniques were revoked or moved, so check every ID on attack.mitre.org.
- Map reports with a method: find the behaviour, research it, decide the tactic from its purpose, choose the most specific technique the evidence supports, and record the evidence. Avoid leaping to conclusions, missed opportunities and miscategorisation.
- The Cyber Kill Chain asks where an intrusion could have been stopped; the Diamond Model asks what is connected and where to pivot; ATT&CK asks exactly how the adversary operated and what to detect.
- A sector threat profile prioritises techniques with an explained scoring rule and is recorded as an ATT&CK Navigator layer, then turned into detection and mitigation work.

## References

Caltagirone, S., Pendergast, A., & Betz, C. (2013). *The diamond model of intrusion analysis* (Technical Report ADA586960). Center for Cyber Intelligence Analysis and Threat Research. Retrieved October 13, 2026, from https://apps.dtic.mil/sti/pdfs/ADA586960.pdf

CISA. (2023, January 17). *Best practices for MITRE ATT&CK mapping*. Cybersecurity and Infrastructure Security Agency. Retrieved October 13, 2026, from https://www.cisa.gov/news-events/news/best-practices-mitre-attckr-mapping

CISA, FBI, NSA, Communications Security Establishment Canada, Australian Federal Police, & Australian Signals Directorate's Australian Cyber Security Centre. (2024, October 16). *Iranian cyber actors' brute force and credential access activity compromises critical infrastructure organizations* (Cybersecurity Advisory AA24-290A). Cybersecurity and Infrastructure Security Agency. Retrieved October 13, 2026, from https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-290a

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Falcone, R. (2016, November 30). *Shamoon 2: Return of the Disttrack wiper*. Palo Alto Networks Unit 42. Retrieved October 13, 2026, from https://unit42.paloaltonetworks.com/unit42-shamoon-2-return-disttrack-wiper/

Fisher, D. (2012, August 27). *Saudi Aramco confirms scope of malware attack*. Threatpost. Retrieved October 13, 2026, from https://threatpost.com/saudi-aramco-confirms-scope-malware-attack-082712

Hutchins, E. M., Cloppert, M. J., & Amin, R. M. (2011). *Intelligence-driven computer network defense informed by analysis of adversary campaigns and intrusion kill chains*. Lockheed Martin Corporation. Retrieved October 13, 2026, from https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf

MITRE. (2026a, April 28). *Updates – April 2026* (ATT&CK v19 release notes). MITRE ATT&CK. Retrieved October 13, 2026, from https://attack.mitre.org/resources/updates/updates-april-2026/

MITRE. (2026b). *Updates* (ATT&CK v19.2). MITRE ATT&CK. Retrieved October 13, 2026, from https://attack.mitre.org/resources/updates/

MITRE. (n.d.-a). *APT33 (G0064)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/groups/G0064/

MITRE. (n.d.-b). *OilRig (G0049)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/groups/G0049/

MITRE. (n.d.-c). *Enterprise tactics*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/tactics/enterprise/

MITRE. (n.d.-d). *Shamoon (S0140)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/software/S0140/

MITRE. (n.d.-e). *Indicator removal: File deletion (T1070.004)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1070/004/

MITRE. (n.d.-f). *Scheduled task/job: Scheduled task (T1053.005)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1053/005/

MITRE. (n.d.-g). *Valid accounts (T1078)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1078/

MITRE. (n.d.-h). *Stealth (TA0005)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/tactics/TA0005/

MITRE. (n.d.-i). *Defense impairment (TA0112)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/tactics/TA0112/

MITRE. (n.d.-j). *ATT&CK Navigator* [Computer software and documentation]. GitHub. Retrieved October 13, 2026, from https://github.com/mitre-attack/attack-navigator
