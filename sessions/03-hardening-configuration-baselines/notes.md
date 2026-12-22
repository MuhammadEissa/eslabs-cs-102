# Session 03 notes

## Learning objectives

By the end of the session, the learner will be able to:

- **O3.1 — Apply a CIS Benchmark baseline to Windows Server and Ubuntu hosts** (Apply).
- **O3.2 — Investigate configuration drift by comparing assessment output against the approved baseline** (Analyse).
- **O3.3 — Identify the endpoint-hardening requirements in CBUAE ISR and the UAE IA Standard that a baseline must evidence** (Remember).

**Alignment.** NICE Framework Work Role PD-WRL-007 Vulnerability Analysis · CompTIA CySA+ CS0-004 Domain 2.0 Vulnerability Management, used as the reference blueprint (this course is not CySA+ exam preparation) · NIST CSF 2.0 Protect function, PR.PS-01 "Configuration management practices are established and applied" (NIST, 2024) · CIS Benchmarks · UAE IA Standard, CBUAE Information Security Regulation and, for the healthcare variant, ADHICS · MITRE ATT&CK v19: T1210 Exploitation of Remote Services and T1110 Brute Force, two techniques that a hardened configuration makes harder.

**Where this session sits.** In Cybersecurity 101 you learned what hardening is: remove what you do not need, change defaults, patch, and apply least privilege. This session turns that principle into the work a junior vulnerability or compliance analyst actually does. You will take an approved baseline, apply it to a Windows Server and an Ubuntu host, prove with command output that each setting holds, and then read an assessment of a whole server estate to find where it has drifted, which exceptions still count, and what the evidence means for a regulator. The lab runs on your own two virtual machines, or on a synthetic evidence pack from the fictional Gulf Meridian Bank if you have no lab.

## 1. Why defaults are not a security posture

Operating systems ship to work out of the box for as many customers as possible. Their defaults favour compatibility and ease of setup, so many of them are weaker than a bank or a hospital should accept. A few examples you will meet in the lab, each confirmed in the vendor's own documentation:

| Default | Where documented | Why a hardened server changes it |
|---|---|---|
| OpenSSH `PermitRootLogin` is `prohibit-password` | `sshd_config` manual page | Root can still log in with a key; most baselines require `no`, so every administrator logs in as a named user and elevates with `sudo`, which leaves an audit trail |
| OpenSSH `MaxAuthTries` is 6 | `sshd_config` manual page | Each connection allows six guesses; a lower value slows password guessing (ATT&CK T1110) on any host where password logins remain |
| Windows 4688 events carry no command line | Microsoft, 4688 documentation | "Include command line in process creation events" must be enabled, or process hunts like those in Session 04 see only program names |
| SMB version 1 present on older Windows releases | Microsoft security bulletin MS17-010 | The SMBv1 server was the attack surface for the 2017 WannaCry outbreak (case study below) |

The point is not that vendors are careless. A default is a decision made for an unknown customer; a **baseline** is the decision your organisation makes for its own risk. Hardening means writing that decision down, applying it, and proving it stays applied.

Three ideas carry the rest of the session:

1. **Attack surface reduction.** Every enabled service, protocol, account and remote-access path is something an attacker can use. Removing it is cheaper than defending it.
2. **Evidence over intent.** A policy that says "servers are hardened" proves nothing. A command, its output and a date prove one setting on one host at one time.
3. **Configuration decays.** Administrators fix incidents at 3 a.m., vendors install agents, images age and exceptions outlive their reasons. A baseline that is applied once and never checked is a historical document.

## 2. Baselines, benchmarks and where they come from

A **benchmark** is a published set of configuration recommendations for one product. A **baseline** is an organisation's approved configuration for a class of systems, usually derived from one or more benchmarks and tailored to the organisation's needs. You apply and assess baselines; you consult benchmarks to build them.

| Source | Publisher | What it gives you | Notes |
|---|---|---|---|
| CIS Benchmarks | Center for Internet Security | Prescriptive configuration recommendations for operating systems, cloud providers, network devices and server software | Consensus-based; recommendations are grouped into profiles such as Level 1 and Level 2 |
| Microsoft security baselines | Microsoft, in the Security Compliance Toolkit | Recommended Group Policy settings for Windows client and server releases, with tools to compare and apply them | Includes baselines for Windows Server 2016 to 2025 |
| Vendor hardening guides | The product vendor | Product-specific settings and their side effects | Often the only source for appliances and applications |
| DISA STIGs | US Defense Information Systems Agency | Detailed technical checklists | Widely used outside US defence as a strict reference |

CIS describes its Benchmarks as "prescriptive configuration recommendations" that "represent the consensus-based effort of cybersecurity experts globally" (Center for Internet Security, n.d.-a). Its FAQ explains the two common profiles: **Level 1** is a base recommendation that can be implemented fairly promptly with limited performance impact and is meant to lower the attack surface while keeping machines usable; **Level 2** is "defense in depth" for environments where security is paramount, and can have an adverse effect if implemented without care (Center for Internet Security, n.d.-b). A bank usually starts from Level 1 for its whole server estate and adds selected Level 2 items for high-value systems.

Benchmarks are versioned for specific product releases, and recommendation numbers change between versions. When you cite a CIS recommendation in a deliverable, cite the benchmark name, its version and the recommendation number exactly as they appear in the PDF you downloaded. Never quote a number from memory or from another version: an auditor will check it against the document.

**Tailoring.** No organisation applies a benchmark unchanged. A build server needs IP forwarding for containers; a legacy integration may need an old protocol for one more quarter. The baseline records each decision, and anything that cannot meet the baseline goes through an **exception** process with a reason, an owner, an approver, an expiry date and, ideally, a compensating control. A baseline document typically holds:

| Field | Example (illustrative) |
|---|---|
| Control ID and title | `ACC-07 Minimum password length` |
| Platform | Windows Server 2022 |
| Expected value and how to check it | 14 or more; `net accounts` |
| Severity | High / Medium / Low |
| Source | Benchmark name, version and recommendation number |
| Rationale | Why the setting matters here |
| Regulatory mapping | Which requirement area the setting helps evidence |

The lab's evidence pack follows this shape. Its controls are written in the fictional bank's own words, informed by CIS Benchmark topics, and each carries a banking mapping column and a healthcare (ADHICS) mapping column.

## 3. Hardening Windows Server

On Windows, most security settings live in **Group Policy**. In a domain, Group Policy Objects (GPOs) linked to organisational units push settings to every server; on a stand-alone server such as your lab VM, the same settings are set through **Local Group Policy** (`gpedit.msc`) and the **Local Security Policy** console (`secpol.msc`). Domain policy wins over local policy when both set the same item, which is a common source of confusion: a setting you changed locally can be overwritten at the next policy refresh.

The settings in the lab fall into six groups:

| Group | Examples | Where you set it | How you check it |
|---|---|---|---|
| Account policies | Minimum password length, complexity, lockout threshold | `secpol.msc` → Account Policies, or `net accounts` | `net accounts`; `secedit /export /cfg <file>` |
| Audit policy | Audit Logon (success and failure), Audit Process Creation | Advanced Audit Policy Configuration, or `auditpol /set` | `auditpol /get /subcategory:"<name>"` |
| Process command lines | Include command line in process creation events | Administrative Templates → System → Audit Process Creation | Registry value under `...\Policies\System\Audit` |
| Network protocols | SMBv1 server disabled; LAN Manager authentication level | `Set-SmbServerConfiguration`; Security Options | `Get-SmbServerConfiguration`; `secedit` export |
| Remote access | Remote Desktop requires Network Level Authentication; WinRM Basic authentication off | Remote Desktop settings; Administrative Templates → Windows Remote Management | Registry `UserAuthentication`; `winrm get winrm/config/service/auth` |
| Logging capacity and session controls | Security log maximum size; machine inactivity limit | Event log properties or `wevtutil sl`; Security Options | `Get-WinEvent -ListLog Security`; registry |

Some settings deserve a sentence of explanation, because an analyst must be able to say why they matter:

- **Account lockout threshold.** A threshold of 0 means "never lock out", which allows unlimited guessing against an account (T1110). A very low threshold, however, lets an attacker lock out real users on purpose. Baselines therefore set a small, non-zero number, typically with a lockout duration.
- **Audit Logon and Audit Process Creation.** Without them, events 4624, 4625 and 4688 are not written at all, and the hunts in Session 04 return nothing. Logging settings are security controls in their own right: a server that does not log cannot be investigated.
- **LAN Manager authentication level.** This setting controls which challenge-response protocols a server accepts. The strictest level sends NTLMv2 only and refuses LM and NTLM, older protocols that are easier to attack. Raising it can break very old clients, so it is tested before it is enforced.
- **Network Level Authentication (NLA).** With NLA, a Remote Desktop user must authenticate before a full remote session is created, which reduces the server resources and code exposed to unauthenticated connections.
- **SMBv1.** Microsoft's MS17-010 bulletin listed disabling SMBv1 as a workaround for the vulnerabilities WannaCry exploited (Microsoft, 2017). Modern Windows releases no longer need it; when a legacy device does, that is an exception with an expiry date, not a permanent setting.

**Microsoft's own tooling.** The Security Compliance Toolkit contains Microsoft's recommended baselines and tools to work with them. **Policy Analyzer** compares sets of GPOs with each other and with the current local policy and registry, and can capture a baseline and compare it with a later snapshot to identify changes. **LGPO.exe** applies settings from policy files, security templates and audit backups to local policy, which is useful for servers that are not domain-joined (Microsoft, 2025). Both are free downloads; the lab uses built-in commands so that every learner can reproduce the steps without extra software.

**Pitfall: configured is not the same as effective.** `secpol.msc` shows the local policy; a domain GPO may override it; a registry value may have been set directly by an installer. When you collect evidence, prefer commands that report the **effective** value the system is using (`auditpol /get`, `Get-SmbServerConfiguration`, `net accounts`) over the content of a policy file.

## 4. Hardening Ubuntu Server

Linux hardening is mostly configuration files, kernel parameters, services and file permissions. On Ubuntu Server the lab touches six areas.

**SSH server.** The OpenSSH server reads `/etc/ssh/sshd_config`. Two rules in the manual page matter more than any single setting. First, "for each keyword, the first obtained value will be used". Second, an `Include` directive pulls in other files at the point where it appears. Ubuntu's default `sshd_config` includes the files in `/etc/ssh/sshd_config.d/` near the top, so a drop-in file there is read before the main file's own settings. Put together: a drop-in that sets `PasswordAuthentication yes` beats a `PasswordAuthentication no` line further down in the main file, and among drop-ins the one read first wins. Name your baseline drop-in so that it sorts first (for example `01-baseline.conf`), and **always verify with the effective configuration**:

```bash
sudo sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|maxauthtries|x11forwarding) '
```

`sshd -T` prints the configuration the daemon would actually use, after all includes and defaults are resolved. `sudo sshd -t` (lower case) only checks the syntax, and you run it before every restart so that a typing mistake does not lock you out.

**Kernel parameters.** `sysctl` reads and sets kernel parameters. Persistent settings belong in a file under `/etc/sysctl.d/`, loaded with `sudo sysctl --system`. Two parameters appear in the lab: `net.ipv4.ip_forward` (0 means the host does not route packets between interfaces, which a server that is not a router or container host should not do) and `kernel.randomize_va_space` (2 means full address space layout randomisation, which makes memory-corruption exploits less reliable).

**Host firewall.** Ubuntu ships `ufw`, a front end for the kernel firewall. The order of commands matters on a remote server: allow SSH **before** you enable the firewall, or you will cut off your own session.

```bash
sudo ufw allow OpenSSH
sudo ufw enable
sudo ufw status verbose
```

**Audit daemon.** `auditd` records security-relevant kernel events such as changes to sensitive files and use of privileged commands. It is not installed by default on every Ubuntu image; the baseline requires it installed, enabled at boot and running. Check both states, because a service can be running now but disabled at boot, or the reverse:

```bash
systemctl is-enabled auditd
systemctl is-active auditd
```

**File permissions.** Linux permissions are three octal digits for owner, group and others. `/etc/shadow` holds password hashes and must never be readable by ordinary users. A baseline that says "640 or more restrictive" means: no permission bit may be set that 640 does not set. 600 and 640 pass; 644 fails because it adds read for others; 660 fails because it adds write for the group. Comparing modes as numbers ("644 is bigger than 640") is a common analyst mistake; compare them bit by bit.

```bash
stat -c '%a %U %G' /etc/shadow
```

**Updates, password quality and time.** `unattended-upgrades` installs security updates automatically; `apt-config dump` shows whether the periodic job is switched on. The `pam_pwquality` module enforces password length and complexity for local accounts, configured in `/etc/security/pwquality.conf`. Time synchronisation matters for security more than it seems: every log timeline in Sessions 04 and 07 depends on clocks that agree. `timedatectl` reports whether the clock is synchronised.

## 5. Verifying a baseline: what counts as evidence

Applying a setting is half the job. The other half is proving it, in a form someone else can check without logging in to the server. Evidence has levels of strength:

| Level | Example | Strength |
|---|---|---|
| Assertion | "SSH root login is disabled." | None on its own |
| Configuration file | A line `PermitRootLogin no` in `sshd_config` | Weak: another file or a default may override it |
| Effective configuration | `sshd -T` output showing `permitrootlogin no`, with host name and date | Good: shows what the service actually uses |
| Behaviour test | An SSH login as root, from your own lab client, is refused | Strongest, but only where testing is safe and authorised |

For each control, a good evidence record has the host, the control ID, the exact command, its exact output, the date and time, and who ran it. Screenshots are hard to search and easy to misread; paste text. In the lab you will produce a **before** and an **after** record for each control you apply: the before record proves the starting state (and whether the default already met the baseline), and the after record proves the change.

At scale, organisations automate this. Benchmark-aligned scanners and agents run the checks and produce reports; the Security Content Automation Protocol (SCAP), maintained by NIST, defines formats that let tools exchange checklists and results. The lab's evidence pack is the kind of output such a run produces: one record per host and control, with the parsed value and the raw evidence line.

**Read the evidence line, not just the verdict.** A scanner that reports "fail" without the value it saw forces you to rerun the check before you can fix anything. A record that says `maxauthtries 6` tells you immediately that the host still has the OpenSSH default, which points to the image rather than to a person.

## 6. Configuration drift: finding it and explaining it

**Configuration drift** is the difference between a system's current configuration and its approved baseline. Investigating drift (O3.2) is an analysis task, not a counting task: you compare, classify, and then explain.

**Step 1: compare.** For each host and each control that applies to its platform, decide whether the actual value meets the expected value. Read the rule exactly. "5 or fewer, but not 0" fails on 0 even though 0 is fewer than 5. "Success (or Success and Failure)" passes on both. "640 or more restrictive" is a bitwise comparison, as above.

**Step 2: classify each failure.** Not every failure is drift.

| Result | Meaning | Counts as |
|---|---|---|
| Meets the rule | Compliant | Compliant |
| Fails, covered by an approved exception that has not expired | An accepted, documented deviation | Compliant by exception |
| Fails, exception expired | The organisation accepted the risk until a date that has passed | Drift |
| Fails, exception requested but not approved | Nobody has accepted the risk yet | Drift |
| Fails, no exception | Unapproved deviation | Drift |
| No value returned | The check failed or did not run | Not evidenced: neither compliant nor proven drift; fix the check |

An expired exception is one of the most common audit findings in practice. Exceptions are granted for a reason that should end, such as a vendor upgrade or a migration, and the expiry date is the organisation's promise to revisit the risk. Treating an expired exception as still valid hides drift behind paperwork.

**Step 3: look for patterns.** One host missing one setting usually means a person or an installer changed it. The same setting missing on **every** host of a platform means the baseline was never applied through the mechanism that should apply it: the GPO was not linked, or the golden image still carries the default. These **systemic** findings have one root cause and one fix, and they matter more than their count suggests, because every new server built from the same image or policy will inherit them.

**Step 4: prioritise.** Severity in the baseline, the role of the host and its exposure decide the order. A disabled host firewall on an internet-facing web server comes before a short event log on an internal file server, although both are drift. A remote-access weakness on an administrator jump server matters because of what the jump server can reach.

**Step 5: report with numbers that mean something.** A compliance percentage is useful only if its rule is stated: which controls were in scope, how exceptions and missing results were counted, and how the figure was rounded. Two teams that count "not evidenced" differently will report different percentages for the same estate. A worked example, with illustrative values:

```text
Host EXAMPLE-SRV-07 (12 controls in scope)
  meets the rule ............ 9
  compliant by exception .... 1   (exception EX-100, approved, expires after the assessment date)
  drift ..................... 1   (control NET-03, no exception)
  not evidenced ............. 1   (control LOG-02, check returned no output)
  compliance = (9 + 1) / 12 = 83%   (drift and not evidenced both count against it)
```

**Pitfall: drift caused by the fix.** Emergency changes are a major source of drift. An engineer re-enables an old protocol to restore a payment integration at night, the incident closes, and nobody reverts the change. Good change management links each emergency change to a follow-up task to restore the baseline or raise an exception.

## 7. Configuration management as a lifecycle

Hardening is one activity inside **security-focused configuration management** (SecCM). NIST SP 800-128 describes SecCM as managing and monitoring the configurations of information systems "to achieve adequate security and minimize organizational risk while supporting the desired business functionality and services" (Johnson et al., 2011/2019). In practice the lifecycle has four parts:

| Activity | Questions it answers | Artefacts |
|---|---|---|
| Plan | Who owns the baseline? Which benchmark and version? Which systems are in scope? | Baseline policy, scope, roles |
| Identify and implement | What exactly is the approved configuration, and how is it applied? | Baseline document, GPOs, images, configuration scripts |
| Control changes | How are changes approved, tested and recorded? | Change records, exception register |
| Monitor | Does every system still match? What drifted and why? | Assessment results, drift reports, remediation tickets |

NIST CSF 2.0 places this under the Protect function as PR.PS-01, "Configuration management practices are established and applied" (NIST, 2024). The framework's implementation examples for this subcategory include maintaining hardened baselines, reviewing default settings, and monitoring for deviations from approved baselines: the three activities of this session.

**Golden images and configuration as code.** The most reliable way to keep a baseline is to build it in: a hardened server image, a GPO linked to the right organisational unit, or a configuration-management script that sets every value and reports any change. Then a new server starts compliant, and drift is the exception that monitoring catches, not the normal state.

## 8. What a baseline must evidence for regulators

Objective O3.3 asks you to recognise which hardening requirements a UAE bank or hospital must be able to evidence, and in which part of each framework they sit. This course names the frameworks and their control areas; **it does not quote clause numbers**. Clause numbering differs between versions, and the authoritative text is the version your organisation is regulated against. When you write a mapping at work, take every clause ID from the current official document and cite its version.

**UAE Information Assurance Standard.** The UAE IA Standard (also called the UAE IA Regulation) groups its controls into management families M1 to M6 and technical families T1 to T9 (Dionach, 2015). The technical families most relevant to server hardening are:

| Family | Name | Hardening evidence it typically draws on |
|---|---|---|
| T3 | Operations management | Logging and monitoring settings, protection against malicious code, change management |
| T4 | Communications | Network services, protocols and host firewalls |
| T5 | Access control | Password and lockout policy, privileged access, remote access |
| T7 | Information systems acquisition, development and maintenance | Secure configuration of systems (for example memory protections such as ASLR), technical vulnerability and patch management |

**CBUAE Information Security Regulation.** Banks licensed by the Central Bank of the UAE must also meet the CBUAE's information security requirements. For a hardening baseline, examiners look for evidence in the same areas: access control, logging and monitoring, network security, and patch and vulnerability management. Map each baseline control to the CBUAE requirement your bank's compliance team has identified, using the current regulation text.

**ADHICS (healthcare variant).** Healthcare entities in Abu Dhabi follow the Abu Dhabi Healthcare Information and Cyber Security Standard issued by the Department of Health. A hospital's server baseline maps to its access control, operations management, communications and systems acquisition, development and maintenance domains in the same way. The lab's `healthcare_mapping` column lets a healthcare cohort run the exercise as the fictional Al Noor Health.

**PCI DSS v4.0.1.** Where a bank stores, processes or transmits card data, PCI DSS Requirement 2 asks for secure configurations of all system components, including documented configuration standards consistent with industry-accepted hardening standards or vendor recommendations.

Across all four, the evidence an examiner expects is remarkably similar:

1. An **approved baseline** for each platform, with an owner, a version and an approval date.
2. **Proof of application**: assessment results per host, with dates.
3. A **drift process**: how deviations are found, tracked and fixed, with timescales.
4. An **exception register**: reasons, approvers, expiry dates and compensating controls.
5. **Change records** that explain configuration changes.

A baseline without assessment results is a policy, not evidence. An assessment without an exception register cannot distinguish accepted risk from failure.

## Case study

**WannaCry and the NHS in England (National Audit Office, 2017).** On Friday 12 May 2017, the WannaCry ransomware was released worldwide. In its investigation, the UK National Audit Office (NAO) describes it as the largest cyber attack to affect the NHS in England. NHS England identified at least 81 of 236 hospital trusts as affected, plus 603 primary care and other NHS organisations, including 595 GP practices. It recorded 6,912 cancelled appointments and estimated that over 19,000 appointments would have been cancelled in total (National Audit Office, 2017).

WannaCry spread between computers by exploiting a flaw in the Windows SMBv1 server. Microsoft had published security bulletin MS17-010 on 14 March 2017, two months earlier. The bulletin rated the update Critical and explained that the most severe of the vulnerabilities could allow remote code execution if an attacker sent specially crafted messages to an SMBv1 server; among its workarounds it listed disabling SMBv1 (Microsoft, 2017). MITRE ATT&CK records WannaCry under **T1210 Exploitation of Remote Services**: it "uses an exploit in SMBv1 to spread itself to other remote systems on a network" (MITRE, n.d.-b).

The NAO found that the infected organisations had "unpatched, or unsupported Windows operating systems". It also found that managing internet-facing firewalls "would have guarded organisations against infection", whether or not systems had been patched. It noted that the Department of Health had been warned about cyber risks a year before the attack (National Audit Office, 2017).

**Lessons for hardening and configuration management:**

1. **A baseline is layered.** Patching, disabling an unneeded legacy protocol and filtering exposed ports each addressed the same risk. Organisations that had any one of them in place had a defence; those with none did not.
2. **Legacy settings need owners and dates.** SMBv1 survives where some old device or application still needs it. That is a legitimate exception only while it is documented, approved and time-limited, with compensating controls such as network segmentation.
3. **Evidence must exist before the incident.** After an outbreak, every organisation is asked which of its hosts had the patch, the protocol disabled and the firewall rule in place. An estate with current assessment results can answer in hours; one without them must find out the hard way.
4. **Healthcare is a target and a regulated sector.** Abu Dhabi's ADHICS exists because health services depend on IT that must stay available. The same lessons apply to a UAE hospital as to an NHS trust.

**Discussion.** Your assessment shows that one Windows file server still has SMBv1 enabled under an exception that expired last month, and the application owner says the legacy scanner "still needs it". Which documents do you check, who must decide, and what compensating controls would you ask for while a decision is made?

## Key terms

| Term | Definition |
|---|---|
| Benchmark | A published set of configuration recommendations for one product and version, such as a CIS Benchmark |
| Baseline | An organisation's approved configuration for a class of systems, usually derived from benchmarks and tailored |
| Hardening | Reducing attack surface by removing unneeded functions and setting secure values |
| Level 1 / Level 2 profile | CIS profiles: a practical base with limited impact / defence in depth for high-security environments |
| Group Policy Object (GPO) | A set of Windows policy settings applied to computers or users, in a domain or locally |
| Effective configuration | The values a system actually uses after all policies, includes and defaults are resolved |
| Configuration drift | Any difference between a system's current configuration and its approved baseline |
| Systemic drift | Drift of the same control on every host of a platform, pointing to one root cause in the image or policy |
| Exception | A documented, approved and time-limited deviation from the baseline, with an owner and ideally a compensating control |
| Not evidenced | A control whose check returned no value; neither compliant nor proven drift |
| Compensating control | A different control that reduces the same risk while the baseline cannot be met |
| Security-focused configuration management (SecCM) | Planning, implementing, controlling and monitoring configurations to manage security risk (NIST SP 800-128) |

## Summary

- Vendor defaults are chosen for compatibility; a baseline records your organisation's own decision and is applied, verified and monitored.
- CIS Benchmarks and Microsoft security baselines are the main public sources; cite benchmark name, version and recommendation number exactly, never from memory.
- On Windows, set policy with Group Policy or local policy and verify the effective value with `net accounts`, `auditpol`, `Get-SmbServerConfiguration` and registry queries.
- On Ubuntu, remember that `sshd` uses the first value it reads and that drop-ins come first; verify with `sshd -T`, `sysctl`, `ufw status`, `systemctl` and `stat`.
- Evidence is the command, its output, the host and the date; a configuration file alone is weak evidence.
- Drift analysis compares, classifies (exceptions, expired exceptions, missing results), finds patterns (systemic versus single-host) and prioritises by severity and exposure.
- A compliance percentage means nothing without its counting rule.
- UAE IA technical families T3, T4, T5 and T7, CBUAE's information security requirements, ADHICS for healthcare and PCI DSS Requirement 2 all expect the same evidence: an approved baseline, assessment results, a drift process, an exception register and change records.

## References

Center for Internet Security. (n.d.-a). *CIS Benchmarks*. Retrieved October 13, 2026, from https://www.cisecurity.org/cis-benchmarks

Center for Internet Security. (n.d.-b). *CIS Benchmarks FAQ*. Retrieved October 13, 2026, from https://www.cisecurity.org/cis-benchmarks/cis-benchmarks-faq

CompTIA. (n.d.). *CompTIA Cybersecurity Analyst (CySA+) V4*. Retrieved October 13, 2026, from https://www.comptia.org/en-us/certifications/cybersecurity-analyst/v4/

Dionach. (2015, October 18). *NESA UAE Information Assurance Standards*. Retrieved October 13, 2026, from https://dionach.com/nesa-uae-information-assurance-standards/

Johnson, L., Dempsey, K., Ross, R., Gupta, S., & Bailey, D. (2019). *Guide for security-focused configuration management of information systems* (NIST Special Publication 800-128, includes updates as of October 10, 2019). National Institute of Standards and Technology. (Original work published 2011). https://csrc.nist.gov/pubs/sp/800/128/upd1/final

Microsoft. (2017, March 14). *Microsoft security bulletin MS17-010 — Critical: Security update for Microsoft Windows SMB Server (4013389)*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010

Microsoft. (2022). *4688(S): A new process has been created*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688

Microsoft. (2025). *Microsoft Security Compliance Toolkit guide*. Microsoft Learn. Retrieved October 13, 2026, from https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10

MITRE. (n.d.-a). *Brute force (T1110)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1110/

MITRE. (n.d.-b). *Exploitation of remote services (T1210)*. MITRE ATT&CK v19. Retrieved October 13, 2026, from https://attack.mitre.org/techniques/T1210/

National Audit Office. (2017, October 27). *Investigation: WannaCry cyber attack and the NHS* (HC 414, Session 2017–2019). Retrieved October 13, 2026, from https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/

National Institute of Standards and Technology. (2024). *The NIST Cybersecurity Framework (CSF) 2.0* (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29

OpenBSD Project. (n.d.). *sshd_config — OpenSSH daemon configuration file* [Manual page]. Retrieved October 13, 2026, from https://man.openbsd.org/sshd_config
