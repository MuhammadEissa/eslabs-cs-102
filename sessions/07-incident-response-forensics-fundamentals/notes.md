# Session 07 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O7.1 — Summarise how NIST SP 800-61r3 maps incident response activities to the CSF 2.0 functions** (Understand).
- **O7.2 — Acquire and hash volatile and disk evidence with chain-of-custody records** (Apply).
- **O7.3 — Construct an incident timeline from host and log artefacts** (Analyse).

**Alignment.** NICE Framework Work Role PD-WRL-003 Incident Response · CompTIA CySA+ CS0-004 Domain 3.0 Incident Response and Management, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST SP 800-61 Rev. 3 and the NIST Cybersecurity Framework (CSF) 2.0 Respond (RS) and Recover (RC) functions · RFC 3227 on evidence collection · NIST SP 800-86 on forensic techniques · MITRE ATT&CK v19 for describing attacker behaviour.

**Where this session sits.** Session 04 taught you to find suspicious activity in a SIEM and to triage an alert. Session 06 dealt with the weaknesses attackers use to get in. This session starts at the moment an alert becomes an incident: someone must decide what happened, preserve the evidence before it disappears, prove that the evidence has not changed, and reconstruct the attacker's actions in order. The lab has two routes: simulate a small intrusion on your own Ubuntu VM, then acquire, hash and investigate it; or work from a synthetic evidence pack from the fictional Gulf Meridian Bank, with four artefact exports and one evidence file to hash.

## 1. Incident response in NIST SP 800-61 Rev. 3

For more than a decade, many incident response teams learned the four-phase life cycle of NIST SP 800-61 Rev. 2: preparation; detection and analysis; containment, eradication and recovery; and post-incident activity. In April 2025 NIST replaced it with SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile* (Nelson et al., 2025).

The revision explains why the old model no longer fits. When Rev. 2 was written, "incidents were relatively rare, the scope of most incidents was narrow and well-defined, and incident response and recovery was usually completed within a day or two." Today, "incidents occur frequently and cause far more damage", recovery "often takes weeks or months", and incident response "is now considered a critical part of cybersecurity risk management that should be integrated across organizational operations" (Nelson et al., 2025).

Rev. 3 therefore describes incident response through the six functions of CSF 2.0:

| CSF 2.0 function | Rev. 3 definition (abridged) | Role in incident response |
|---|---|---|
| Govern (GV) | Risk management strategy, expectations and policy are established, communicated and monitored | Preparation: policies, roles, authority to act |
| Identify (ID) | Current cybersecurity risks are understood | Preparation: asset and risk knowledge; the **Improvement** category (ID.IM) receives lessons learned from every function |
| Protect (PR) | Safeguards are used | Preparation: controls that prevent incidents or limit their impact |
| Detect (DE) | Possible attacks and compromises are found and analysed | Incident response: detection, analysis, declaring an incident |
| Respond (RS) | Actions regarding a detected incident are taken | Incident response: management, analysis, reporting, containment and eradication |
| Recover (RC) | Assets and operations affected by an incident are restored | Incident response: restoration and recovery communication |

The model has three levels. Govern, Identify and Protect are "preparation activities" that "are not part of the incident response itself" but support it. Detect, Respond and Recover are the incident response. Between them, continuous improvement runs through the Improvement category (ID.IM): "Lessons learned from performing all activities in all Functions are fed into Improvement, and those lessons are analyzed, prioritized, and used to inform all of the Functions" (Nelson et al., 2025).

Rev. 3 also maps the old phases to the new functions, which helps when your organisation's playbooks still use the old names:

| Rev. 2 phase | CSF 2.0 functions in Rev. 3 |
|---|---|
| Preparation | Govern; Identify (all categories); Protect |
| Detection and analysis | Detect; Identify (Improvement) |
| Containment, eradication and recovery | Respond; Recover; Identify (Improvement) |
| Post-incident activity | Identify (Improvement) |

Notice the last row. Post-incident activity is no longer a phase at the end; improvement happens whenever a lesson is learned, including in the middle of an incident. NIST also says organisations "should use the incident response life cycle framework or model that suits them best" (Nelson et al., 2025). Rev. 3 is a profile of recommendations, not a mandatory procedure.

Rev. 3 lists recommendations against CSF 2.0 subcategories. The ones this session's lab exercises are in the Respond function:

| Subcategory | Outcome (CSF 2.0 wording) | What you do in Lab 07 |
|---|---|---|
| RS.MA-02 | Incident reports are triaged and validated | Confirm the alert describes a real incident |
| RS.AN-03 | Analysis is performed to establish what has taken place during an incident and the root cause of the incident | Build the timeline; Rev. 3's first recommendation is to "determine the sequence of events" |
| RS.AN-06 | Actions performed during an investigation are recorded, and the records' integrity and provenance are preserved | Keep an investigation log and a chain-of-custody record |
| RS.AN-07 | Incident data and metadata are collected, and their integrity and provenance are preserved | Acquire evidence and hash it |
| RS.AN-08 | An incident's magnitude is estimated and validated | Look for persistence and other affected assets |
| RS.MI-01, RS.MI-02 | Incidents are contained; incidents are eradicated | Recommend containment and eradication from the timeline |

## 2. From alert to incident: triage and scoping

Not every alert is an incident. CSF 2.0 places the decision in Detect: DE.AE-08, "Incidents are declared when adverse events meet the defined incident criteria." The criteria belong in the incident response plan, written in advance, so that the decision is not improvised at 2 a.m. Typical criteria include confirmed unauthorised access, confirmed data leaving the organisation, malware on a server, or any event affecting a regulated service.

Once an incident is declared, Respond starts with management (RS.MA): triage and validate the report (RS.MA-02), categorise and prioritise it (RS.MA-03), and escalate when needed (RS.MA-04). Triage at this stage answers four questions quickly:

1. **What is affected?** Hosts, accounts, data and business services named so far.
2. **Is it still happening?** An active attacker changes every other decision: evidence collection and containment become urgent.
3. **How bad could it be?** The data involved (customer, card, health), the regulatory consequences and the business impact.
4. **Who must know?** The incident lead, the system owner, legal and compliance, and, where the incident criteria say so, regulators and law enforcement.

**Scope expands.** The first host is rarely the only one. Rev. 3's recommendation under RS.AN-08 is to "look for indicators of compromise, evidence of persistence, and other signs of an incident on both the assets known to be targeted and other potential targets", and it warns that skipping this step can let an incident "continue indefinitely on other targets" (Nelson et al., 2025). Your timeline is the main tool for scoping: every account, address and file the attacker touched is a lead to search for elsewhere.

**Containment versus evidence.** Pulling the network cable stops an attacker but also destroys volatile evidence and may tip off an attacker on other hosts. RFC 3227 is blunt about one action: "Don't shutdown until you've completed evidence collection" (Brezinski & Killalea, 2002). The incident lead balances business harm against investigative value; the analyst's job is to tell the lead what will be lost by each option.

## 3. Evidence and the order of volatility

Rev. 3 notes that formal evidence handling with chain of custody "might not be performed for every incident", but that "collected incident data is still considered evidence" (Nelson et al., 2025). Treat everything you collect as if it might end up in front of a regulator, an insurer or a court: you rarely know at the start.

Evidence fades at different speeds. RFC 3227, *Guidelines for Evidence Collection and Archiving* (BCP 55), tells collectors to "proceed from the volatile to the less volatile" and gives an example order (Brezinski & Killalea, 2002):

| Order | Evidence (RFC 3227 example) | Why it disappears |
|---|---|---|
| 1 | Registers, cache | Change every instruction |
| 2 | Routing table, ARP cache, process table, kernel statistics, memory | Change constantly; lost at power-off |
| 3 | Temporary file systems | Cleared on reboot or by the system |
| 4 | Disk | Persistent, but overwritten as the system runs |
| 5 | Remote logging and monitoring data relevant to the system | Kept elsewhere, subject to retention |
| 6 | Physical configuration, network topology | Changes slowly |
| 7 | Archival media | Most stable |

In practice, analysts rarely capture CPU registers. The working sequence on a live Windows or Linux server is: record the time and the system clock; capture memory if your tools and policy allow; capture **volatile system state** (running processes with their paths and parents, network connections with owning processes, logged-on users, scheduled tasks and services); then acquire disk evidence; then collect logs from central systems. Each step changes the system a little, because running a command creates a process and uses memory. Use trusted tools from your own media, write output to external media rather than the suspect disk, and record every command you ran and when.

**Remote logs are evidence too, and attackers know it.** The case study below and the lab both include an attacker clearing logs on the host. Logs forwarded to a SIEM as they are written survive that; logs that exist only on the host do not. Central log collection is therefore an incident response control, not just a monitoring one.

## 4. Acquisition: live data, memory and disks

NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response*, describes a four-phase forensic process: "data collection, examination, analysis, and reporting" (Kent et al., 2006). Collection is where most avoidable mistakes happen, because a mistake there cannot be undone.

**Live response (volatile data).** On a running system, built-in or trusted tools capture the volatile state as text: process lists, network connections, logged-on users, scheduled tasks. The output is small, quick to collect and easy to hash. It is also the only record of what was running at that moment. The Lab 07 evidence file is an example of such a capture.

**Memory acquisition.** A full memory image captures everything in RAM, including processes hidden from ordinary tools, decrypted data and network artefacts. It needs a dedicated acquisition tool approved by your organisation, enough external storage for the whole of RAM, and care: the tool itself occupies memory. This course does not require a memory image; your instructor may demonstrate one.

**Disk acquisition.** SP 800-86 distinguishes two techniques (Kent et al., 2006):

| Technique | What it copies | Trade-off |
|---|---|---|
| Logical backup | "The directories and files of a logical volume" | Quick and small, but "does not capture other data that may be present on the media, such as deleted files or residual data stored in slack space" |
| Bit stream imaging (disk imaging) | "A bit-for-bit copy of the original media, including free space and slack space" | Complete, but needs more storage and time |

SP 800-86 advises that where "evidence may be needed for prosecution or disciplinary actions, the analyst should get a bit stream image of the original media, label the original media, and store it securely as evidence", and that all later analysis should use the copy (Kent et al., 2006). When imaging media taken out of a system, a **write-blocker** ("a hardware or software-based tool that prevents a computer from writing to computer storage media connected to it") protects the original from accidental change.

**Cloud and virtual machines.** For a virtual machine, a hypervisor snapshot or an exported disk can serve as the disk evidence, and the provider's logs as the remote evidence. Record exactly how each was produced: a snapshot taken by an administrator through a console is evidence only if you can say who took it, when and how.

## 5. Hashing: proving the evidence has not changed

A **cryptographic hash function** turns any input into a short, fixed-length value. Change one byte of the input and the hash changes completely; for a secure hash, it is infeasible to find two different inputs with the same value. That makes a hash a fingerprint for evidence: record it at acquisition, and anyone can later check that the file they hold is identical.

SP 800-86 describes integrity verification as "using tools to compute the message digest of the original and copied data, then comparing the digests to make sure that they are the same", and, for imaging, computing the digest of the original before imaging, of the copy afterwards, and of the original again, documenting all results (Kent et al., 2006).

Which algorithm? Use **SHA-256** unless your organisation's procedure says otherwise. Microsoft's documentation for PowerShell's `Get-FileHash`, which uses SHA-256 by default, notes that "MD5 and SHA1 … are no longer considered secure" and should be used only "for simple change validation" (Microsoft, n.d.-a). Older tools and guides often use MD5; if a procedure requires it, compute SHA-256 as well.

Common tools:

| Platform | Command | Output |
|---|---|---|
| Linux | `sha256sum <file>` | `<64 hex characters>  <file name>` |
| macOS | `shasum -a 256 <file>` | Same format |
| Windows PowerShell | `Get-FileHash <file>` (SHA-256 by default) | A table with the algorithm, the hash in upper-case hex and the path |

Hash values are case-insensitive hexadecimal: `AB12…` and `ab12…` are the same value. When you compare hashes, compare all 64 characters, not just the first few.

**Hashes protect bytes, not meaning.** If anything changes the bytes of a file, even invisibly, the hash changes. Opening a text file in an editor and saving it, converting line endings between Windows (CRLF) and Unix (LF), adding or removing a final newline, or letting a tool "fix" the encoding all produce a different hash. That is why you hash the evidence exactly as acquired, work on a copy, and never open the original in a program that can write to it.

## 6. Chain of custody and the investigation record

**Chain of custody** is the documented history of an item of evidence: who collected it, where and when, and every person who has held it since. RFC 3227 lists what must be documented (Brezinski & Killalea, 2002):

- "Where, when, and by whom was the evidence discovered and collected."
- "Where, when and by whom was the evidence handled or examined."
- "Who had custody of the evidence, during what period. How was it stored."
- "When the evidence changed custody, when and how did the transfer occur."

A practical chain-of-custody record for a digital item has these fields:

| Field | Example of the format |
|---|---|
| Case reference | `<case ID>` |
| Item number and description | `<item number>`, `<what it is: file, image, device>` |
| Source | `<host name and address>`, `<path or device>` |
| Collected by, date and time (UTC) | `<name, role>`, `<YYYY-MM-DDThh:mm:ssZ>` |
| Collection method and tool | `<command or tool and version>` |
| Hash algorithm and value | `SHA-256`, `<64 hex characters>` |
| Storage location | `<evidence store, path or locker>` |
| Transfers | One line per transfer: `<date/time UTC> <from> → <to> <purpose> <hash re-verified: yes/no>` |

Every transfer line should include a re-verification of the hash. If the hash ever differs, stop, record it, and report it: a changed hash does not prove tampering, but it ends the item's value as proof of what was collected.

Alongside chain of custody, keep an **investigation log**: a time-stamped record of every action you take (commands run, queries made, decisions and who approved them). Rev. 3's recommendation under RS.AN-06 covers exactly this, noting that facts and actions "can be recorded by many means, including a paper logbook, audio/video recordings, or automatic session monitoring and logging", and that the records themselves must be protected because they contain sensitive information (Nelson et al., 2025).

## 7. Time: the analyst's most common trap

A timeline is only as good as its clocks. RFC 3227 gives two instructions that every responder should follow: "Note the difference between the system clock and UTC", and "For each timestamp provided, indicate whether UTC or local time is used" (Brezinski & Killalea, 2002). It also asks you to record the extent of the system's clock drift.

Three problems recur:

1. **Mixed time zones.** Windows event records carry their time in UTC (the `SystemTime` value in the event XML ends in `Z`), but consoles, exports and spreadsheets often display local time. A file event shown as 13:40 in Gulf Standard Time (UTC+4; the UAE does not use daylight saving time) happened at 09:40 UTC. If you merge it with UTC events without converting, it lands four hours late in your timeline, after events it actually preceded.
2. **Clock drift.** A host whose clock is 40 seconds fast records every event 40 seconds late relative to a correctly synchronised system. For events seconds apart on different systems, that can reverse their order. Measure drift at collection time (compare the host clock with a trusted reference and record both) and note it in the timeline.
3. **Ambiguous formats.** `04/03/2026 08:15` could be local or UTC, and `09/10` could be September or October. Convert everything to one unambiguous format, ISO 8601 with an explicit offset (`2026-03-04T08:15:00Z`), before you sort.

The rule is simple: **normalise every timestamp to UTC, keep the original value and its source zone beside it, and record any drift correction you applied.**

## 8. Building an incident timeline

A timeline puts the attacker's actions in order, from first contact to the last thing they did, with each line traced to evidence. CSF 2.0 RS.AN-03 asks for analysis "to establish what has taken place during an incident and the root cause", and Rev. 3's first recommendation for it is to "determine the sequence of events that have occurred during the incident and which assets and resources were involved in each of those events" (Nelson et al., 2025).

**Sources.** A typical intrusion leaves traces in several places, each with its own clock and its own identifiers:

| Source | What it shows | Key fields for joining |
|---|---|---|
| Authentication logs (VPN, Windows 4624/4625/4634) | Who logged on, from where, how, and the session | Account, source address, Logon ID |
| Process creation (Sysmon, EDR, Windows 4688) | What ran, with what command line, started by what | Process ID, parent process ID, Logon ID, user |
| File-system events (EDR, file-system metadata) | What was created, changed, deleted | Path, process ID, time |
| Network connections (EDR, firewall, NetFlow) | What talked to what, and how much data moved | Process ID, addresses, ports, bytes |
| Volatile capture | What was running and connected at collection time | Process ID, path, connections |

**Pivots.** You build the timeline by following identifiers from one source to the next. A typical sequence:

1. **Start from the alert.** For example, a large outbound transfer: the network record gives a time, a host, a destination and a process ID.
2. **Process ID → process.** The process record gives the program, its command line, its parent and the logon session it belongs to. Process IDs are reused by the operating system, so always match on host **and** time as well as the number.
3. **Logon session → logon event.** On Windows, the Logon ID in a 4624 event is, in Microsoft's words, a "hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID" (Microsoft, n.d.-b). Every process started in that session carries it. The 4624 event also gives the logon type (10 for Remote Desktop) and the source address.
4. **Source address → how they got there.** If the source address belongs to a VPN pool, the VPN logs say which external address and which account received it, and what failed attempts came first.
5. **Session processes → everything they did.** All processes with that Logon ID, their file events and their network connections.
6. **Files the session created → what ran later.** A program dropped during the session and started afterwards by a scheduled task or service runs in a different session (often as SYSTEM), so the Logon ID pivot alone misses it. Pivot on the file path.

**Writing the timeline.** One line per event, in UTC, with the source and the evidence reference. Add the ATT&CK technique where one applies, checked on attack.mitre.org. For example:

```text
<time UTC>  · <source file / log>  · <host>  · <what happened, with the identifier you pivoted on>  · <ATT&CK ID and name>
```

Some techniques you are likely to meet in an intrusion of this kind (ATT&CK v19 names): T1133 External Remote Services and T1078 Valid Accounts for access through a VPN with a stolen password; T1021.001 Remote Services: Remote Desktop Protocol; T1087.002 Account Discovery: Domain Account; T1560.001 Archive Collected Data: Archive via Utility; T1053.005 Scheduled Task/Job: Scheduled Task; T1036.005 Masquerading: Match Legitimate Resource Name or Location; and T1070.004 Indicator Removal: File Deletion. ATT&CK v19 moved log clearing out of Indicator Removal: clearing Windows event logs is now **T1685.005 Disable or Modify Tools: Clear Windows Event Logs**, under the new Defense Impairment tactic (MITRE, n.d.). If an older report or tool calls it T1070.001, that is the pre-v19 ID.

**Anti-forensics leaves traces too.** Clearing the Windows Security log generates event 1102, which Microsoft describes as generated "every time Windows Security audit log was cleared", with the account and Logon ID that cleared it (Microsoft, n.d.-c). Deleting a file leaves a file-system event or metadata. An attacker's attempt to hide is itself a timeline entry, and it often confirms intent.

**Common timeline mistakes:**

- Sorting events from different sources without converting them to one time zone.
- Pivoting on process ID alone and pulling in an unrelated process that reused the number.
- Stopping at the session's logoff and missing persistence that runs later under another account.
- Including the same user's legitimate activity from a different session (same account, different Logon ID).
- Writing conclusions ("the attacker stole the finance files") where the evidence supports only a fact ("an archive of the Q3 folder was created and a transfer of a similar size left the host").

## 9. From timeline to containment, eradication and recovery

The timeline is not the end product; it is the basis for decisions. Rev. 3 describes containment as "preventing the expansion of an incident" (RS.MI-01) and eradication as mitigating its effects, which may require eliminating "persistence mechanisms and entry points" (RS.MI-02) (Nelson et al., 2025). Each line of a good timeline points to an action:

| Timeline finding | Containment or eradication action |
|---|---|
| VPN logon with a valid account after failed attempts from an unfamiliar address | Disable the account, reset credentials, revoke VPN sessions, check MFA enrolment on the VPN |
| Remote Desktop session from the VPN pool to a server | Block RDP from the VPN pool except from approved jump hosts |
| Tools dropped in a user-writable folder | Hunt for the same paths and hashes on other hosts |
| Scheduled task that starts the implant | Remove the task and the implant after evidence is preserved; hunt for the task name elsewhere |
| Outbound transfer to an external address | Block the address; estimate what was transferred; start the data-breach assessment |
| Security log cleared | Confirm central logs are complete; alert on 1102 in future |

Recovery (RC) then restores systems and services and checks the integrity of backups and restored assets (RC.RP, executing the recovery plan), and communicates recovery progress to stakeholders (RC.CO). Lessons learned go to Improvement (ID.IM), not to a report that nobody reads.

For a UAE bank, an incident involving customer data also triggers regulatory and legal obligations. Session 09 covers how incidents map to CBUAE requirements and the UAE PDPL; for now, record in your timeline the facts those assessments will need: what data, how much, when it left, and to where.

## Case study

**The British Library, 2023: anti-forensics, exfiltration and a long recovery.** On 8 March 2024 the British Library published *Learning Lessons from the Cyber-Attack*, its own review of the ransomware attack it suffered in October 2023 (British Library, 2024).

According to the review, the attack was claimed by the Rhysida ransomware gang, which "exfiltrated data, encrypted or destroyed substantial portions of our server estate, and forcibly locked out all users from our network". The intrusion was identified as a major incident at 07:35 on 28 October 2023, when a member of the Technology Team could not access the network. Forensic analysis later found evidence of "an external presence on the Library network at 23:29 on Wednesday 25 October 2023". The Library's monitoring system had in fact blocked suspicious activity at 00:21 on 26 October and alerted the IT Security Manager, but further investigation "did not identify any obviously malicious activity", and the account was unblocked after a password reset. In hindsight the Library and its advisers believe this was "hostile reconnaissance" before the main attack. The Library's internet provider, Jisc, identified an unusually high volume of data traffic (440GB) leaving the Library's estate at 1.30am on 28 October; in total the attackers copied some 600GB of files (British Library, 2024).

The review states that the exact point of entry cannot be determined, "due to both the severe damage caused to our server estate by the attack and anti-forensic measures taken by the attackers". The first detected unauthorised access was at a Terminal Services server used by external partners and internal IT administrators, which "was not subject to Multi-Factor Authentication (MFA)", and the most likely source was "the compromise of privileged account credentials". The review describes the gang's methods as including "defence evasion and anti-forensics (e.g. they 'clean up after themselves' and delete log files etc., in order to make it hard to trace their activities)" and "destruction of servers to inhibit system recovery". Among other methods, the attackers "hijacked native utilities" to create backup copies of 22 databases, which were then exfiltrated (British Library, 2024).

**Lessons for incident response and forensics:**

1. **Evidence you do not preserve may never come back.** Because servers were destroyed and logs deleted, the Library cannot say with certainty how the attackers got in. Central logging and early evidence capture are what make a timeline possible.
2. **Small signs deserve a full investigation.** The review's own lesson 4 says "an in-depth security review should be commissioned after even the smallest signs of network intrusion", because an attacker can establish persistence and then "evade routine security precautions". The blocked activity on 26 October was the start of the timeline, not a closed alert.
3. **Data volumes are evidence.** A provider's record of 440GB leaving at 1.30am anchors the exfiltration in time and scale, just as a network log's byte count does in Lab 07.

**Discussion.** The Library's monitoring blocked suspicious activity two days before the main attack, and the account was unblocked after a password reset. Using RFC 3227 and the Rev. 3 recommendations in this session, list what you would have collected and preserved at that point, and what would have had to be true for the incident to be declared then rather than two days later.

## Key terms

| Term | Definition |
|---|---|
| NIST SP 800-61 Rev. 3 | NIST's 2025 incident response guidance, written as a CSF 2.0 Community Profile |
| CSF 2.0 functions | Govern, Identify, Protect (preparation); Detect, Respond, Recover (incident response); Improvement (ID.IM) links them |
| Incident declaration | The decision, against criteria set in advance, that adverse events are an incident (DE.AE-08) |
| Order of volatility | Collecting the most short-lived evidence first (RFC 3227) |
| Live response | Collecting volatile state (processes, connections, users, tasks) from a running system |
| Logical backup / bit stream image | A copy of files and folders / a bit-for-bit copy of the whole medium, including free and slack space |
| Write-blocker | A hardware or software tool that prevents writes to connected storage |
| Hash (SHA-256) | A fixed-length fingerprint of exact bytes, used to prove that evidence has not changed |
| Chain of custody | The documented history of who collected, held, examined and transferred an item of evidence |
| Clock drift | The difference between a system's clock and true time (UTC) |
| Logon ID | A Windows session identifier linking a logon event to the processes and actions in that session |
| Timeline | Events in UTC order, each traced to a source, showing what happened during an incident |
| Anti-forensics | Attacker actions that destroy or hide evidence, such as clearing logs or deleting files |

## Summary

- NIST SP 800-61 Rev. 3 (April 2025) replaces the four-phase life cycle with the six CSF 2.0 functions: Govern, Identify and Protect prepare; Detect, Respond and Recover are the incident response; Improvement (ID.IM) feeds lessons to all of them.
- Declare incidents against criteria written in advance (DE.AE-08); triage, categorise and escalate (RS.MA); and keep scoping, because the first host is rarely the only one (RS.AN-08).
- Collect from the most volatile to the least (RFC 3227); do not shut down before collection; record every command you run.
- Choose logical backups or bit stream images deliberately (SP 800-86), use write-blockers for removed media, and work on copies.
- Hash evidence with SHA-256 at collection and at every transfer; any change to the bytes, even a line ending, changes the hash.
- Chain of custody records who, where, when and how for every collection and transfer; the investigation log records every action.
- Normalise every timestamp to UTC, keep the original, and record clock drift.
- Build timelines by pivoting on identifiers (process ID with host and time, Logon ID, source address, dropped file paths), and include anti-forensic actions such as event 1102.
- Turn each timeline finding into a containment, eradication or recovery action.

## References

Brezinski, D., & Killalea, T. (2002). *Guidelines for evidence collection and archiving* (RFC 3227, BCP 55). Internet Engineering Task Force. Retrieved October 13, 2026, from https://www.rfc-editor.org/rfc/rfc3227

British Library. (2024, March 8). *Learning lessons from the cyber-attack: British Library cyber incident review*. Retrieved October 13, 2026, from https://www.bl.uk/home/british-library-cyber-incident-review-8-march-2024.pdf

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Kent, K., Chevalier, S., Grance, T., & Dang, H. (2006). *Guide to integrating forensic techniques into incident response* (NIST Special Publication 800-86). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-86

Microsoft. (n.d.-a). *Get-FileHash* (PowerShell 7.6). Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash

Microsoft. (n.d.-b). *4624(S): An account was successfully logged on*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624

Microsoft. (n.d.-c). *1102(S): The audit log was cleared*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102

MITRE. (n.d.). *Disable or modify tools: Clear Windows event logs (T1685.005)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1685/005/

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

Nelson, A., Rekhi, S., Souppaya, M., & Scarfone, K. (2025). *Incident response recommendations and considerations for cybersecurity risk management: A CSF 2.0 community profile* (NIST Special Publication 800-61 Rev. 3). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-61r3
