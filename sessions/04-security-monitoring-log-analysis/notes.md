# Session 04 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O4.1 — Write SPL searches that detect brute-force logons and suspicious process creation in BOTSv3** (Apply).
- **O4.2 — Correlate Windows Security, Sysmon and firewall events to reconstruct an attacker's actions** (Analyse).
- **O4.3 — Triage SIEM alerts as true or false positive with a written justification** (Evaluate).

**Alignment.** NICE Framework Work Role PD-WRL-001 Defensive Cybersecurity · CompTIA CySA+ CS0-004 Domain 1.0 Security Operations, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST CSF 2.0 Detect function: DE.CM Continuous Monitoring and DE.AE Adverse Event Analysis (NIST, 2024) · MITRE ATT&CK v19: T1110 Brute Force and T1059.001 Command and Scripting Interpreter: PowerShell.

**Where this session sits.** In Cybersecurity 101 you met the SIEM pipeline, a handful of Windows event IDs and your first SPL searches on a single Linux log. This session moves from "can I find the failed logons?" to the questions a working analyst is paid to answer: which failures matter, what ran on the host afterwards, how the host and network evidence fit together, and whether the alert in front of you deserves escalation. The lab uses Splunk with the BOTSv3 dataset, or a synthetic evidence pack with the same field names if you have no Splunk.

## 1. From log sources to detections

A detection is only as good as the data under it. Before writing a single search, a defender needs to know which sources exist, what each one can and cannot say, and where the gaps are. The table below lists the sources this session uses and the question each one answers best.

| Source | Where it is written | Answers | Blind spots |
|---|---|---|---|
| Windows Security log (4624, 4625, 4688) | The computer where the logon or process happened; for a network logon, the server that was logged on **to** | Who authenticated, how (logon type), from which address; which processes started | Command lines only if a policy enables them; no parent command line |
| Sysmon (Event IDs 1, 3, 22) | Each endpoint where the Sysmon service is installed | Process creation with full command lines and hashes; network connections per process; DNS queries per process | Only on hosts where it is deployed and configured; network events are off by default |
| Network sensors (Splunk Stream, Zeek, firewalls) | Sensor or firewall that saw the traffic | Which internal address talked to which destination, and which names it looked up | Encrypted payloads; traffic that never crosses the sensor |

Three habits follow from this table.

1. **Discover before you hunt.** List what the index actually holds (sourcetypes, event codes, field names) before trusting any result. A search that returns nothing may mean "no attack" or may mean "no data", and only discovery tells them apart. Lab 4 makes this Steps 1 and 2.
2. **Know where an event is logged.** A failed network logon from a workstation to a file server is recorded on the file server, with the workstation's address in the event. If you search only the workstation's own logs, you will not find it.
3. **Write coverage down.** In the lab pack, Sysmon runs on workstations only, while servers rely on the Windows Security log. That is common in real estates, and it shapes what you can prove on each host.

## 2. Windows Security events that matter for this session

Windows writes thousands of event types. Three carry most of the weight in authentication and execution hunts.

**4624 — An account was successfully logged on. 4625 — An account failed to log on.** Both events describe two accounts: the **subject**, the account that reported or requested the logon (often the computer itself, or a null value for network logons), and the **target**, the account being logged on to. Microsoft's documentation for 4625 lists them under "Subject" and "Account For Which Logon Failed" (Microsoft, 2026a). The Splunk Windows add-on extracts both names into the one field `Account_Name`, so the field holds two values, subject first and target second (field extraction varies by add-on version, which is why Lab 4 checks fields on your build in Step 2). That is why the lab uses `mvindex(Account_Name, -1)`: index −1 is the last value, the target. Counting the first value would count the computer or the null subject, not the user under attack.

The logon type tells you **how** the logon was attempted (Microsoft, 2026a):

| Logon type | Name | Typical meaning |
|---|---|---|
| 2 | Interactive | Someone at the keyboard of this computer |
| 3 | Network | Access from the network, for example a file share |
| 4 | Batch | Scheduled task |
| 5 | Service | A service started by the Service Control Manager |
| 7 | Unlock | The workstation was unlocked |
| 10 | RemoteInteractive | Remote Desktop |
| 11 | CachedInteractive | Logon with cached domain credentials |

The status and sub-status codes on a 4625 say **why** it failed. Microsoft singles out 0xC000006A ("misspelled or bad password") and 0xC0000064 ("misspelled or bad user account"), noting that several of the latter in a row can be a sign of user enumeration (Microsoft, 2026a). The difference matters: a run of bad passwords against an account that exists is a guessing attack on a real target; a run of unknown user names means the attacker is still discovering which accounts exist.

The source address field (`Source_Network_Address` in the add-on) holds the IP address the attempt came from. Microsoft notes that `::1` or `127.0.0.1` mean the local machine, which is what you see for a user typing at their own keyboard (Microsoft, 2026a).

**4688 — A new process has been created.** This event records the new process, the creating process and, from Windows 10, the creator process name. The **Process Command Line** field is empty by default: it is filled only when the Group Policy setting "Include command line in process creation events" is enabled (Microsoft, 2022). Many estates never enable it, which is one reason defenders deploy Sysmon.

## 3. Sysmon: richer endpoint telemetry

System Monitor (Sysmon) is a free Microsoft Sysinternals service and driver that logs selected system activity to the Windows event log under `Applications and Services Logs/Microsoft/Windows/Sysmon/Operational` (Russinovich & Garnier, 2026). It does not analyse anything; it records. Its value is in the detail of what it records:

| Sysmon Event ID | Records | Fields you will use |
|---|---|---|
| 1 — Process creation | Every new process, with its full command line and the parent's command line | `Image`, `CommandLine`, `ParentImage`, `User`, hashes, `ProcessGuid` |
| 3 — Network connection | TCP/UDP connections, each linked to the process that made it (disabled by default) | `Image`, `SourceIp`, `DestinationIp`, `DestinationPort` |
| 22 — DNS query | DNS lookups by process, successful or not | Queried name, process |

Sysmon's documentation highlights three properties that matter to a hunter (Russinovich & Garnier, 2026):

- It logs process creation "with full command line for both current and parent processes", so one event tells you both what ran and what started it.
- Process events carry a `ProcessGuid` that stays unique even when Windows reuses process IDs, which makes it the safest key for joining process and network events.
- Event timestamps are in UTC. When you merge Sysmon with other sources, convert everything to one time zone before you build a timeline. Analysts in the UAE work at UTC+4, so a 06:15 UTC event happened at 10:15 local time.

Sysmon is driven by a configuration file with include and exclude rules for each event type. A noisy default configuration buries analysts; an over-tuned one silently drops the event you need. Treat the Sysmon configuration as detection content: version it, review it, and know what it excludes.

## 4. Network evidence: DNS and firewall logs

Almost every malicious download or command-and-control channel starts with a name lookup. DNS records are small, cheap to keep and easy to search, which makes them the first network source most SOCs reach for. In BOTSv3, Splunk Stream records DNS traffic under the sourcetype `stream:dns`, with the client address in `src_ip` and the requested name in `query` (on some builds `query{}`).

Two patterns are worth remembering:

- **Rare beats frequent.** A name looked up by every workstation every hour is almost certainly infrastructure. A name looked up once, by one host, seconds after a suspicious process started, is a lead. Sort by count ascending as often as descending.
- **Pivot on the address, then on time.** Find the host's IP address (in this lab, from the `SourceIp` of its Sysmon EventCode 3 events), then list every DNS query from that address in a short window around the suspicious process.

**Firewall logs** add a view from outside the host, which an attacker on that host cannot easily alter. A firewall records each connection it allowed or blocked, with the interfaces (zones) it crossed, the source and destination addresses and ports, and often the translated address used on the internet. Three questions make firewall logs valuable in a hunt:

| Question | Why the endpoint cannot answer it alone |
|---|---|
| Did the connection the endpoint logged actually leave the network, or was it blocked? | The endpoint sees the attempt; only the firewall knows the verdict |
| What did the host do that the endpoint did not record? | Sensor configurations filter events, and a compromised host can stop its own logging |
| Which other internal hosts talked to the same destination? | The firewall sees every host behind it, including those without Sysmon |

BOTSv3 contains Cisco ASA firewall events under the sourcetype `cisco:asa`, parsed by the Splunk Add-on for Cisco ASA (Splunk, n.d.). Lab 4 ends with a firewall pivot on the host's address, and the evidence pack carries ASA-style records with the field names `action`, `src_ip`, `src_port`, `dest_ip` and `dest_port`. Firewalls, proxies and NetFlow all answer the same join: address, port and time.

## 5. Splunk as the analysis engine

Splunk stores events in **indexes** and labels each event with a **sourcetype** that tells it how to parse the data. Technology add-ons (TAs), such as the Splunk Add-on for Microsoft Windows and the Sysmon add-on, turn raw events into named fields and map them to the Common Information Model (CIM), so that different products can be searched with the same field names. The BOTSv3 dataset is distributed as a pre-indexed Splunk app, built on Splunk Enterprise 7.1.7 with specific add-on versions, and searched with `index=botsv3 earliest=0` (Splunk, n.d.). Because field extraction depends on add-on versions, the same search can return different field names on a different build. That is the practical reason for Lab 4's field-discovery step.

SPL reads left to right as a pipeline: the first part selects events, and each `|` passes the result to the next command. The lab relies on a small set of commands:

| Command or function | What it does in Lab 4 |
|---|---|
| `stats count BY a b` | Groups events and counts each group; `dc()` counts distinct values; `values()` lists them; `min()`/`max()` give first and last times |
| `eval` | Creates a field, for example `target_user=mvindex(Account_Name, -1)` |
| `mvindex(field, -1)` | Picks one value from a multi-value field; −1 is the last |
| `where` | Filters on a computed condition, such as `failures >= 5` |
| `sort count` / `sort - count` | Ascending (rarest first) or descending order |
| `timechart span=1h count BY x` | Counts per time bucket, for spotting bursts |
| `convert ctime(x)` | Turns epoch seconds into a readable time |
| `case()`, `like()` | Labels events for a timeline according to their type |

A habit that saves hours: build a search one pipe at a time and look at the result after each step. If `stats` returns nothing, remove it and check that the base search returns events with the fields you expect.

## 6. Hunting brute force (T1110)

ATT&CK v19 describes **T1110 Brute Force** as a Credential Access technique with four sub-techniques: T1110.001 Password Guessing, T1110.002 Password Cracking, T1110.003 Password Spraying and T1110.004 Credential Stuffing (MITRE, n.d.-a). Only guessing, spraying and stuffing produce failed logons on your systems; password cracking happens offline on hashes the attacker has already stolen.

The shapes differ, and the differences decide both the search and the response:

| Pattern | Sources | Accounts | Attempts per account | What it says |
|---|---|---|---|---|
| Guessing (T1110.001) | One or few | One or few | Many, fast | The attacker has chosen a target account |
| Spraying (T1110.003) | One or many | Many | One or a few common passwords | The attacker is avoiding lockout and hoping one user chose a weak password |
| Stuffing (T1110.004) | Many | Many | Few, with real leaked passwords | The attacker holds credentials from another breach |
| User error | The user's own device | One | A few, slow | Forgotten or recently changed password |

MITRE's description of password spraying explains the design choice: spraying tries a few common passwords across many accounts "to avoid account lockouts that would normally occur when brute forcing a single account with many passwords" (MITRE, n.d.-b). The same page warns that spraying over LDAP or Kerberos is less likely to produce event 4625 than attempts over SMB, so the absence of 4625 events does not prove the absence of spraying (MITRE, n.d.-b). On domain controllers, Kerberos pre-authentication failures appear as other event IDs; check which authentication protocols your estate logs before you write the rule.

**Thresholds need a time window.** "Five failures" is meaningless without "in how long". Ten failures in a day for one user is a forgotten password; ten failures in a minute is a tool. Lab 4's alert A1 uses five failures for one account within one hour; the lab's hunt looks for the densest burst. When you set a threshold, test it against the noise you already have: how many accounts would have fired yesterday, and why?

**Failures followed by a success matter most.** MITRE's detection strategy for T1110 calls out repeated authentication failures followed by success from the same address or user (MITRE, n.d.-a). A brute-force run that never succeeds is a hardening finding; one that ends in a successful logon is a probable account compromise that also hands the attacker **T1078 Valid Accounts** (MITRE, n.d.-e). Lab 4's Step 4 finds these accounts, but read its result carefully: it counts every success for the account, including legitimate logons earlier in the day, so you must still show that a success came **after** the failures, from the **same** source.

**Context changes the verdict.** Service accounts rarely log on interactively and should never be locked out; a burst of failures against one is unusual by itself (Microsoft, 2026a). A burst from a workstation that is not an administrator's machine is stranger than a burst from a jump server. A network logon (type 3) from a user workstation to a file server is everyday traffic; dozens of failed ones for a single account within a few minutes are not.

## 7. Hunting suspicious process creation (T1059.001)

Process telemetry answers the question that logon events cannot: once an attacker is in, what did they run? Two hunts in Lab 4 cover most of what a Tier 1 analyst meets.

**Parent → child baselines.** Every process has a parent. On a normal workstation the pairs repeat endlessly: `explorer.exe` starts the browser and Office applications, `services.exe` starts `svchost.exe`, `userinit.exe` starts `explorer.exe`. Counting pairs and sorting rarest first surfaces the exceptions. Some exceptions are a strong signal:

- An Office application, PDF reader or browser starting `cmd.exe`, `powershell.exe`, `wscript.exe` or `mshta.exe`. Documents do not normally need a shell. This is the classic sign of a malicious document executing, ATT&CK **T1204.002 User Execution: Malicious File** (MITRE, n.d.-f).
- Any program running from a user-writable path (a Downloads, Temp or AppData folder) that normally lives under `C:\Program Files`.
- System binaries with the wrong parent, for example `svchost.exe` not started by `services.exe`.

Rare is not the same as malicious. Software updaters, installers and yearly scripts are rare by nature. A rare pair is a lead that you confirm or dismiss with context: the binary's path and signer, the account it ran as, what it did next, and whether IT expected it.

**Encoded PowerShell.** `powershell.exe` accepts a command as a base64 string through the `-EncodedCommand` parameter. Microsoft documents it as a way to "submit commands to PowerShell that require complex quotation marks or curly braces", and specifies that the string must be UTF-16LE text encoded in base64 (Microsoft, 2024). Administrators and management tools do use it, but attackers favour it because it hides the command from casual reading and from naive keyword searches. ATT&CK lists it under **T1059.001 Command and Scripting Interpreter: PowerShell**, and base64 encoding as an example of **T1027.010 Command Obfuscation** (MITRE, n.d.-c; MITRE, n.d.-d). PowerShell 7's documentation lists `-e` and `-ec` as short aliases of `-EncodedCommand` (Microsoft, 2026c), and command lines often show other shortened forms such as `-enc`.

Decoding is a two-step operation, and getting the second step wrong is the most common beginner mistake:

```text
base64 text  --(base64 decode)-->  bytes  --(read as UTF-16LE)-->  readable PowerShell
```

If you decode the bytes as UTF-8 or ASCII you will see the command with a null character between every letter. In CyberChef, use "From Base64" then "Decode text" with UTF-16LE; in PowerShell, `[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('...'))`, because "Unicode" in .NET means UTF-16LE. Never run the decoded text, and decode on your own machine, not in an online tool, because the command may contain internal names or credentials.

Once decoded, read the command for intent. A common pattern is a **download cradle**: PowerShell creates a web client, downloads a script and executes it in memory. ATT&CK's page for **T1105 Ingress Tool Transfer** gives `IEX(New-Object Net.WebClient).downloadString()` as an example of how adversaries download tools with PowerShell (MITRE, n.d.-g). A cradle that reaches out to an unfamiliar external address from an ordinary user workstation is a strong true-positive signal; the same pattern pointing at an internal software repository may be an administrator's deployment script, which you confirm with IT.

**Beware the lazy wildcard.** Lab 4's Step 6 searches `CommandLine="*-enc*"`. That catches `-enc` and `-EncodedCommand`, but it also matches any other parameter that starts with those letters. Every hit must be checked by eye: is there really a long base64 argument after the parameter? A rule that cannot tell the difference will produce false positives, and the fix is to tighten the pattern, not to ignore the alert type.

**Other telemetry for the same question.** When PowerShell Script Block Logging is enabled, PowerShell records the content of every script block it processes as event 4104 in its Operational log (Microsoft, 2026b). That complements the process command line, which for an encoded command shows only base64.

## 8. Correlation: from isolated events to a host timeline

Single events rarely prove anything. An encoded command proves PowerShell ran; a burst of failed logons proves someone guessed passwords. Together, on the same host and within the same half hour, they can tell a story. For example: a spreadsheet application starts `mshta.exe`, the workstation looks up a domain no other host has ever asked for, a new process connects to an external address on an unusual port, and an hour later the same workstation logs on with Remote Desktop to a server its user has never used. Each event alone is ambiguous; the sequence is not.

Correlation needs **join keys**. The useful ones, from strongest to weakest:

| Key | Joins | Watch out for |
|---|---|---|
| `ProcessGuid` | Sysmon process and network events of one process | Only within Sysmon |
| Host name | Events written on the same computer | Network logons are written on the target, not the source |
| IP address | A host's Sysmon network events, its DNS queries, firewall records (`src_ip`, `dest_ip`) and logon events on other servers (`Source_Network_Address`) | DHCP changes, NAT and VPN pools |
| Account | Logons and processes of one user | Shared and service accounts |
| Time | Everything | Time zones and clock drift; always normalise to UTC |

A good timeline is short and sourced. For each line, give the time (one time zone), the evidence source, what happened, and the ATT&CK technique it represents:

```text
<time UTC> · <source>          · <what happened>                          · <ATT&CK ID name>
<time UTC> · Sysmon EventCode 1 · <parent> started <child> with <command> · <technique>
<time UTC> · stream:dns         · <host IP> looked up <rare name>          · <technique>
```

Five well-chosen lines beat fifty raw events. They let a Tier 2 responder understand the incident in a minute and check every claim against the evidence.

## 9. Alert triage: from verdict to action

Triage turns an alert into a decision. A Tier 1 analyst does not need to finish the investigation; they need to decide, with evidence, whether it deserves one. This course uses four outcome classes:

| Class | The rule fired? | What actually happened | Typical action |
|---|---|---|---|
| True positive | Yes | The malicious or unauthorised activity the rule targets | Escalate with evidence, scope and severity |
| Benign true positive | Yes | Real activity matching the rule's logic, but authorised or harmless | Close with justification; consider a documented exception |
| False positive | Yes | Not the activity the rule is meant to detect (bad logic, bad parsing, wrong field) | Close and tune the rule |
| False negative | No | Malicious activity the rule missed | Found by hunting; fix the rule or the data |

The distinction between a benign true positive and a false positive matters for **tuning**. A benign true positive says the rule works but the environment has a known-good case worth an exception (with an owner and a review date). A false positive says the rule logic itself is wrong and must change. Mixing them up leads to the worst kind of tuning: exceptions that hide real attacks, or rules left broken because "it is always that script".

A defensible triage write-up has the same parts every time, and Lab 4's template enforces them:

1. **Classification** with a one-sentence reason.
2. **At least two independent pieces of evidence**, each with the query that produced it. One piece of evidence is an opinion; two that agree is a finding.
3. **Scope**: hosts, accounts and the time window affected.
4. **ATT&CK technique** (checked on attack.mitre.org, not from memory).
5. **Severity and escalation decision**: escalate to Tier 2, close, or tune the rule.
6. **Next action**: what you would do or ask for next (isolate the host, reset the account, ask IT about the updater, rewrite the rule).

Evidence that contradicts your own classification is worse than no evidence. If you call an alert a false positive, your evidence must show why the activity is not what the rule targets; if you call it a true positive, it must show the malicious step, not just the rule match.

## Case study

**Brute force and credential access against critical infrastructure (CISA advisory AA24-290A, 2024).** On 16 October 2024, the FBI, CISA, NSA, the Communications Security Establishment Canada, the Australian Federal Police and the Australian Signals Directorate's Australian Cyber Security Centre published a joint advisory on Iranian cyber actors targeting organisations in healthcare and public health, government, information technology, engineering and energy (CISA et al., 2024).

According to the advisory, since October 2023 the actors "have used brute force, such as password spraying, and multifactor authentication (MFA) 'push bombing'" to compromise user accounts, then modified MFA registrations to keep their access. Once inside, they moved through and explored the networks with ordinary tools: PowerShell queries against Active Directory, an open-source password-spraying script, built-in Windows commands such as `nltest`, and RDP. The advisory records that "in one instance, the actors used Microsoft Word to open PowerShell to launch the RDP binary mstsc.exe". The authoring agencies assess that the actors aim to obtain credentials and network information that can be sold to enable access for cybercriminals (CISA et al., 2024). The advisory maps the activity to ATT&CK techniques including T1110, T1110.003, T1078 and T1059.001.

The advisory's detection guidance reads like a summary of this session. It recommends reviewing authentication logs for failed logons on valid accounts and for "multiple, failed authentication attempts across all accounts"; looking for one IP used for multiple accounts, excluding expected logins; and looking for "impossible travel", while noting that VPN use can make legitimate users look like impossible travellers (CISA et al., 2024).

**Lessons for security operations:**

1. **Failed logons are an early warning, not noise.** Spraying is quiet by design: few attempts per account, spread across many accounts. Only an aggregate view by source and by time reveals it, which is exactly what Lab 4's Step 3 builds.
2. **Living-off-the-land tools need process baselines.** None of the post-compromise tools in the advisory is malware in itself. Word starting PowerShell is visible only to a defender who knows that the pair is abnormal, the hunt in Step 5.
3. **Detection guidance includes its own false positives.** The advisory itself warns that impossible-travel logic misfires on VPN users. A rule is never finished: triage feeds tuning.

**Discussion.** Your SIEM shows twelve accounts with two failed logons each from one external address within twenty minutes, and no successes. Which ATT&CK sub-technique fits, what would make you escalate it, and what evidence would you gather before closing it?

## Key terms

| Term | Definition |
|---|---|
| Sourcetype | Splunk's label for the format of an event, which decides how it is parsed |
| Technology add-on (TA) | A Splunk package that extracts fields from one product's data and maps them to the CIM |
| Multi-value field | A field holding several values in one event, such as subject and target `Account_Name` |
| Logon type | The number in 4624/4625 that says how a logon was attempted (2 interactive, 3 network, 10 Remote Desktop) |
| Sysmon | Microsoft Sysinternals service that logs process, network and other activity to the Windows event log |
| Parent → child pair | The process that started a process, and the process it started; the unit of process baselining |
| Encoded command | A PowerShell command passed as base64 of UTF-16LE text through `-EncodedCommand` |
| Download cradle | A short command that downloads code and runs it, often in memory |
| Brute force / password spraying | Many guesses against one account / a few common guesses against many accounts |
| Correlation | Joining events from different sources on host, address, account, process and time |
| True positive / benign true positive / false positive / false negative | Correct alert on malicious activity / correct alert on authorised activity / alert on activity the rule should not match / missed malicious activity |
| Triage | The first, evidence-based decision on an alert: escalate, close or tune |

## Summary

- Discover the data before you hunt: sourcetypes, event codes and field names change with add-on versions, and "no results" can mean "no data".
- 4624 and 4625 carry a subject and a target account; use the target, read the logon type and the failure codes, and remember that network logons are written on the target server.
- Firewall logs confirm whether connections left the network and record traffic the endpoint did not log; in BOTSv3 they are the `cisco:asa` sourcetype.
- Sysmon adds full command lines, parent processes, per-process network connections and a stable process GUID; its timestamps are UTC.
- Brute force shows as many failures on one account; spraying as few failures on many; the alert that matters most is failures followed by a success from the same source.
- Rare parent → child pairs and encoded PowerShell are leads; decode base64 as UTF-16LE, read the intent, never run it, and check every wildcard hit by eye.
- Correlate on address, host, account, process and time to build a short, sourced timeline mapped to ATT&CK.
- Triage classifies with two pieces of evidence, a next action and a tuning decision; benign true positives and false positives lead to different fixes.

## References

CISA, FBI, NSA, Communications Security Establishment Canada, Australian Federal Police, & Australian Signals Directorate's Australian Cyber Security Centre. (2024, October 16). *Iranian cyber actors' brute force and credential access activity compromises critical infrastructure organizations* (Cybersecurity Advisory AA24-290A). Cybersecurity and Infrastructure Security Agency. Retrieved October 13, 2026, from https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-290a

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Microsoft. (2022). *4688(S): A new process has been created*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688

Microsoft. (2024). *about_PowerShell_exe* (PowerShell 5.1). Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1

Microsoft. (2026a). *4625(F): An account failed to log on*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625

Microsoft. (2026b). *about_Logging_Windows*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows

Microsoft. (2026c). *about_Pwsh* (PowerShell 7.6). Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh

MITRE. (n.d.-a). *Brute force (T1110)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1110/

MITRE. (n.d.-b). *Brute force: Password spraying (T1110.003)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1110/003/

MITRE. (n.d.-c). *Command and scripting interpreter: PowerShell (T1059.001)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1059/001/

MITRE. (n.d.-d). *Obfuscated files or information: Command obfuscation (T1027.010)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1027/010/

MITRE. (n.d.-e). *Valid accounts (T1078)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1078/

MITRE. (n.d.-f). *User execution: Malicious file (T1204.002)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1204/002/

MITRE. (n.d.-g). *Ingress tool transfer (T1105)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1105/

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

Russinovich, M., & Garnier, T. (2026, September 10). *Sysmon* [Computer software documentation]. Microsoft Sysinternals. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

Splunk. (n.d.). *Boss of the SOC (BOTS) dataset version 3* [Data set]. GitHub. Retrieved October 13, 2026, from https://github.com/splunk/botsv3
