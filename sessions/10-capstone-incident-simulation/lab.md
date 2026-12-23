# Capstone — incident simulation

## Objectives

In about three and a half hours your team responds to one multi-stage intrusion at the fictional organisation your instructor names (Gulf Meridian Bank or Al Noor Health): you triage the first alert, investigate across host, network and cloud evidence, decide on containment, eradication and recovery, and defend those decisions to a mock CISO panel. Afterwards you write your own incident report and submit it through the **Capstone report** practical.

| ID | Objective | Bloom | Capstone parts |
|---|---|---|---|
| O10.1 | Respond end-to-end to a simulated multi-stage intrusion: detect, investigate, contain, report | Create | Stages 1–4, report sections 1–3 and 6 |
| O10.2 | Justify containment, eradication and recovery decisions to a mock CISO panel | Evaluate | Stage 5 (panel), report sections 4–5 |

The capstone integrates Sessions 04 to 09. Read the Session 10 notes (your capstone briefing) before the simulation. Your instructor schedules the simulation: when you have finished Session 09, ask for a date under **Lesson questions** on the Capstone lesson, and your instructor puts you in a team.

Mapping: NICE Work Roles PD-WRL-001 Defensive Cybersecurity and PD-WRL-003 Incident Response · CySA+ CS0-004 Domains 3.0 Incident Response and Management and 4.0 Reporting and Communication · NIST SP 800-61 Rev. 3 and CSF 2.0 Respond (RS) and Recover (RC).

## Safety

> **Scope and authorisation**
>
> - Work only on your own isolated lab VMs and on the capstone evidence your instructor provides. Do not run these searches or commands against an employer's systems or any real organisation's logs without written authorisation.
> - The scenario, the organisation and the evidence are synthetic. Internal hosts use private (RFC 1918) addresses; external addresses and domains come from ranges and names reserved for documentation. Do **not** look up, resolve, scan or browse to any address or domain you find in the evidence.
> - Do not paste the evidence into online tools, sandboxes or AI assistants. Decode or hash anything on your own machine, and **never run** a command, script or file you find in the evidence.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. Your lab VMs and the provided files are your only authorised scope in this course.

## Tool procedure

**Time:** about 210 minutes, including the CISO panel. The timings below are a guide; your instructor runs the clock and releases the injects.

### Stage 0 — Form the team (first 15 minutes)

1. Agree roles from the notes (section 3): incident lead, triage and detection analyst, investigator, containment and recovery planner, communications and scribe. In a team of three, combine roles.
2. Open one shared investigation log. At the top write the team, the roles, the sector variant and "All times UTC". Use one line per action in this format:

```text
<time UTC> | <who> | <action, search or command> | <result or evidence item> | <decision, if any>
```

3. Read the first-alert brief together. Write down what it claims and what you need to check.

### Stage 1 — Detect and triage

4. Load the evidence released so far with the method you used in the matching lab: Splunk (upload as in the Lab 04 evidence-pack route, or the instructor's lab Splunk), jq, Zeek logs, or a spreadsheet.
5. Validate the first alert: find the evidence items behind it and decide whether it is a true positive, a benign true positive or a false positive (Session 04).
6. If it is real, decide whether it meets the incident criteria (DE.AE-08), set a severity and record whom you would escalate to. Record the decision and its reason in the log.

### Stage 2 — Investigate and scope

7. Pivot on every identifier you find (account, host, address, file name, process, scheduled task, access key) across all the evidence types released so far.
8. Build a working timeline in UTC, one line per stage, in this format:

```text
<time UTC> · <host or account> · <evidence source and item> · <what happened> · <ATT&CK v19 technique ID>
```

9. Identify the first affected host (patient zero) and the evidence that shows it. When a new inject arrives, the incident lead decides whether it changes the team's priorities.
10. Look for persistence and for other affected assets before you call the scope complete (RS.AN-08).

### Stage 3 — Contain, eradicate, recover

11. For each timeline finding, list the containment or eradication action it calls for, the evidence it rests on, its business impact and what evidence must be preserved before you act.
12. Plan recovery: what is restored, from what, and how you verify it before return to service.
13. Decide what must be communicated, to whom and when; draft a two-sentence holding statement for staff.

### Stage 4 — Prepare the briefing

14. Agree a two-minute briefing: what happened, what you did and recommend, what you do not yet know. Every member must be able to explain the team's decisions.

### Stage 5 — The CISO panel

15. Give the briefing and answer the panel's questions. Each member answers exactly two questions: one about the team's containment, eradication and recovery decisions and one about communication (what to tell whom, and what is known or not). Back every answer with evidence; say plainly when you do not know.

## No tools? Use the evidence pack

The capstone evidence pack is the same for every route: your instructor sends it to your team in stages during the simulation, starting with the first-alert brief. Each file uses a format from an earlier lab, so you can analyse it with the methods from that lab's evidence-pack route:

| Evidence format | Method |
|---|---|
| Windows Security, Sysmon, DNS and firewall events (JSON) | jq filters or a spreadsheet, as in Lab 04 |
| Zeek connection, DNS and HTTP logs | The column-cutting and sorting commands from Lab 05, or a spreadsheet |
| Host artefact exports (CSV) and evidence files to hash | Spreadsheet sorting and filtering and local hashing, as in Lab 07 |
| Cloud audit and sign-in logs (JSON) | jq filters or a spreadsheet, as in Lab 08 |

Whichever route you use, the stages, the log format and the timeline format above are the same, and the report asks the same questions.

## Checkpoint questions

Discuss these in your team during the simulation; answer them in your report where the template asks.

1. What exactly did the first alert claim, and which evidence items confirmed or contradicted it?
2. Which incident criterion did the evidence meet, and at what time (UTC) did your team declare the incident?
3. How do you know which host was affected first? What evidence would change your answer?
4. Which identifiers did you pivot on, and which one led to the most new evidence?
5. Which containment action carries the highest business cost, and why is it still the right call (or not)?
6. What evidence did you preserve before each disruptive action, and how did you show it had not changed?
7. What did you not manage to determine, and what would you need to determine it?
8. Which two control gaps would most have shortened this incident, and which CSF 2.0 subcategories do they map to?

## Deliverable checklist

Submit the **Capstone report** practical, written by you alone (paste text only; no screenshots or file uploads), with:

- All six template sections: executive summary; detection and triage; investigation and timeline; containment, eradication and recovery; executive communication; control and regulatory mapping.
- Every finding with the evidence item, search or command that produced it, pasted as text.
- A UTC timeline with one line per stage, each with its evidence item and an ATT&CK v19 technique checked on attack.mitre.org.
- The sector mapping your team uses: CBUAE ISR (and PCI DSS v4.0.1 where card data is involved) for the bank, or ADHICS for the hospital, plus the UAE PDPL question, with identifiers taken from the current text your instructor supplies.
- The safety confirmation at the end of the template.
