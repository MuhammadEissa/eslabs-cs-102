# Lab 01 — Sector threat profile in ATT&CK Navigator

## Objectives

In one hour you build a prioritised threat profile for a UAE bank or hospital in ATT&CK Navigator, the main work product of this lab. Before it, you map seven paragraphs of a breach report to ATT&CK v19 as a warm-up that feeds the profile; after it, you place the same intrusion in the Cyber Kill Chain and the Diamond Model. Everyone works from the same input: the fictional Gulf Meridian Bank post-incident report `lab01_breach_report.txt`, attached to this lesson. The routes differ only in where you record your work: in ATT&CK Navigator (the tool route) or in worksheet tables using the ATT&CK website (the evidence-pack route). Both routes answer Parts A–C and are submitted through the **Lab 01 deliverable**.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O1.1 | Classify adversary behaviours in a published breach report into ATT&CK v19 tactics and techniques | Understand | Part A (seven graded paragraphs) |
| O1.2 | Differentiate the Cyber Kill Chain, Diamond Model and ATT&CK by the analytic question each answers | Analyse | Part C |
| O1.3 | Build a sector threat profile (UAE bank or hospital) in ATT&CK Navigator with ≥ 10 prioritised techniques | Apply | Part B |

Mapping: NICE Work Roles PD-WRL-006 Threat Analysis and PD-WRL-001 Defensive Cybersecurity · CySA+ CS0-004 Domains 1.0 Security Operations and 3.0 Incident Response and Management · MITRE ATT&CK v19 Enterprise. The concepts behind every step are in the Session 01 notes.

## Safety

> **Scope and authorisation**
>
> - The breach report is synthetic. Gulf Meridian Bank, its staff and its systems are fictional; internal addresses are private (RFC 1918) and external addresses and domains come from ranges and names reserved for documentation. Do **not** look up, resolve, scan or browse to any address or domain in the report.
> - Browse only the ATT&CK website (attack.mitre.org), ATT&CK Navigator and the public sources you cite for Part B. Do not download or run malware samples, and do not visit infrastructure named in real threat reports.
> - Navigator does not store uploaded layers on its server, but a real organisation's threat profile and coverage map are sensitive. In this course, use only fictional or public information in a layer; at work, run your own Navigator instance for internal data.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. Your lab work and the provided files are your only authorised scope in this course.

## Tool procedure

**Time:** 60 minutes (Part A: 20 minutes; Part B: 30 minutes; Part C: 10 minutes). Part B, the threat profile, is the main work product and carries the most points. If you cannot use ATT&CK Navigator, go to the next section; the work is the same.

### Environment

| Item | Value |
|---|---|
| Tool | ATT&CK Navigator, web version: https://mitre-attack.github.io/attack-navigator/ (no install). If you are not sure which ATT&CK version the hosted instance offers, ask your instructor |
| ATT&CK content | Enterprise, version 19 (v19.2 is current on attack.mitre.org). Check every ID on attack.mitre.org; IDs you remember from older versions may have been revoked |
| Input | `lab01_breach_report.txt` (attached), 14 tagged paragraphs P01–P14, of which seven are graded in Part A |
| Output | Two layer files saved as JSON, and a text extract of each pasted into the worksheet |
| Optional | jq 1.7 (https://jqlang.org) to extract the layer's techniques as text in Step 5 |

The fifteen Enterprise tactics in v19, which are the categories for every mapping: Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, Stealth, Defense Impairment, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact. Some tactics do not occur in the report, and some occur more than once.

### Step 1 — Read the report (≈5 min)

Read the whole report once before mapping anything. Note the scope section (which sources the investigators had) and the detection and response summary at the end. Each tagged paragraph describes one main adversary behaviour; the report deliberately avoids framework labels.

Expected: a list of 14 paragraph IDs, each with a one-line note of what the adversary did, in the form `<paragraph ID> — <verb> <object>` (for example, a note of the form "P99 — registered a cloud storage account").

### Step 2 — Create the mapping layer (≈2 min)

In Navigator choose **Create New Layer**, then **Enterprise**, and select version 19 if the version list offers it. Rename the layer `GMB-IR-2026-031 mapping` and set its description to the report reference.

Expected: an empty Enterprise layer showing fifteen tactic columns, with Stealth and Defense Impairment as separate columns. If you see a single Defense Evasion column instead, you have an older ATT&CK version loaded: tell your instructor and record the version you used.

### Step 3 — Map the graded paragraphs (Part A) (≈13 min)

Part A grades seven paragraphs: P03, P04, P05, P06, P08, P10 and P11. For each of them:

1. Decide the tactic from **why** the adversary did it (notes section 5).
2. Use the search (magnifier) to find candidate techniques by keyword or ID; open the technique on attack.mitre.org if the description in Navigator is not enough to choose.
3. Choose the most specific sub-technique the paragraph's evidence supports; use the parent technique only if no sub-technique fits.
4. Select the technique **in the tactic column you chose** (a technique listed under several tactics appears in each), set score `1`, and add a comment in the form `<paragraph ID>: "<quoted evidence>"`.
5. Fill the worksheet row.

| Paragraph | Tactic (v19) | Technique or sub-technique: ID and name | Evidence (quote from the paragraph) |
|---|---|---|---|
| P03 | | | |
| P04 | | | |
| P05 | | | |
| P06 | | | |
| P08 | | | |
| P10 | | | |
| P11 | | | |

Expected: 7 rows in the form `<paragraph ID> · <tactic> · <technique ID> <technique name> · "<quoted evidence>"`. The other seven paragraphs are not graded in Part A: map them quickly in the same layer (score and a short comment, no quote needed) if you want their techniques as a source for your profile, and use all fourteen for the Kill Chain grouping in Part C. One technique per paragraph is the requirement. If a paragraph also clearly supports a second technique, add it in the same cell after a semicolon with its own quote; a second technique without evidence costs nothing but earns nothing.

### Step 4 — Build the sector threat profile (Part B) (≈27 min)

Choose a sector: **UAE retail bank** or **UAE hospital**. Create a second Enterprise layer named `<sector> threat profile`.

1. **Scope.** In the layer description, write one sentence on the organisation type and its most important assets.
2. **Sources.** Use the report's techniques (Part A, and any of the other paragraphs you mapped) plus at least **two** further public sources relevant to your sector or region, for example an ATT&CK group page whose description names your sector or region, or a government advisory. In Navigator you can select every technique mapped to a group with the search panel's threat-group option, then decide which to keep.
3. **Score.** Score each technique with the rule in notes section 9 (prevalence 0–3, relevance 0–2, impact 1–3, detection gap 0–2; total 0–10). Assume the bank or hospital's detection is the one described in the breach report's root causes, and state any other assumption. Put the four factor values and the source names in the technique's comment, in the form `P<prevalence> R<relevance> I<impact> G<gap> · <source 1>; <source 2>`.
4. **Colour.** Set a scoring gradient from a low value of 0 to a high value of 10, so the highest-priority techniques stand out.
5. **Top five.** For the five highest-scoring techniques, write in the worksheet the data source you would need to detect it, whether a detection exists in the scenario, and one mitigation (an ATT&CK mitigation page is a good start).

Expected: at least 10 scored techniques, each with factor values and sources in its comment; a top-five table in the form `<rank> · <technique ID> <name> · <score> · <data source> · <detection exists: yes/no/partly> · <mitigation>`.

### Step 5 — Save and extract both layers (≈3 min)

Save each layer with the layer-download control (**download single layer as json**). Keep the files. To paste the content as text, list the annotated techniques with jq:

```bash
jq -r '.versions.attack, (.techniques[] | select(.score != null or .comment != null)
  | [.techniqueID, .tactic, .score, .comment] | map(tostring) | join("\t"))' layer.json
```

Expected: the ATT&CK version on the first line, then one row per annotated technique in the form `<technique ID> <tactic> <score> <comment>`. If you have no jq, open the JSON file in a text editor and copy each technique's `techniqueID`, `tactic`, `score` and `comment`; or use Navigator's export to Excel and copy the scored cells. Field names can differ between Navigator versions; use what your file shows.

### Step 6 — Kill Chain and Diamond (Part C) (≈10 min)

1. **Kill Chain.** Group the 14 paragraphs under the seven Kill Chain phases. Mark any paragraph that does not fit a phase cleanly and say why in one sentence. Name the earliest phase at which the bank had a realistic chance to stop the intrusion, and the course of action (detect, deny, disrupt, degrade, deceive or destroy) it would have used.
2. **Diamond.** Fill a Diamond for the event in P03, then describe **one pivot**: starting from a corner you know, which other corner would you search next, in which data, and what would you expect to find?
3. **Model choice.** In three sentences, say which of the three models you would use for (a) the board briefing on this incident, (b) clustering it with other intrusions, and (c) planning new detections, and why.

Expected: a table of `<phase> · <paragraph IDs>` rows, a Diamond in the form `Adversary: <…> · Capability: <…> · Infrastructure: <…> · Victim: <…>`, one pivot in the form `<from corner> → <to corner> · <data source> · <expected result>`, and three sentences.

### Graded parts

Answer every part with its evidence: the quoted sentence for a mapping, the factor values and sources for a score, the paragraph IDs for a Kill Chain phase. A correct value without the evidence that supports it earns half the points for that item.

| Part | What is graded | Objective | Points |
|---|---|---|---|
| A | Tactic and technique for each of the seven graded paragraphs, each with quoted evidence (4 points per paragraph) | O1.1 | 28 |
| B | Sector threat profile: scope and sources; at least 10 techniques with valid v19 IDs; scoring rule applied and justified; top-five actions | O1.3 | 52 |
| C | Kill Chain grouping with the earliest stopping point; Diamond for P03 with one pivot; model choice | O1.2 | 20 |

## No tools? Use the evidence pack

The evidence pack is the same report, `lab01_breach_report.txt`: a plain-text extract of a fictional post-incident report with a header (scope, sources, time zone), 14 tagged paragraphs `[P01]` to `[P14]` and a detection and response summary. It contains no ATT&CK IDs or tactic names. Without Navigator, you do Parts A–C in worksheet tables and look techniques up on the ATT&CK website.

**E0. Check the file.** On macOS or Linux (in Windows PowerShell, use `Select-String -Pattern '^\[P' lab01_breach_report.txt`):

```bash
grep -c '^\[P[0-9][0-9]\]' lab01_breach_report.txt
grep -o '^\[P[0-9][0-9]\]' lab01_breach_report.txt | tr '\n' ' '; echo
```

Expected: `<paragraph count>` on the first line, then the paragraph tags in order on one line.

**E1 (Steps 1 and 3). Read and map.** Print one paragraph at a time if that helps you focus (replace `P03` with the paragraph you want):

```bash
awk -v RS= '/^\[P03\]/' lab01_breach_report.txt
```

Expected: the single paragraph, as text. Map it with the same five-step method as Step 3, using these ATT&CK pages instead of Navigator's search:

| Need | Where |
|---|---|
| All fifteen tactics and their techniques | https://attack.mitre.org/tactics/enterprise/ and https://attack.mitre.org/matrices/enterprise/ |
| One technique, its sub-techniques, tactics and procedure examples | https://attack.mitre.org/techniques/ followed by the ID, for example the page for any ID you are checking |
| Search by keyword | The search box on attack.mitre.org |

Fill the same seven-row Part A worksheet as the tool route, with the same evidence rule, and note the techniques of any other paragraphs you want to use as a profile source.

**E2 (Step 4). Build the profile as a table.** Use a spreadsheet or the worksheet. One row per technique, at least 10 rows, sorted by score:

| Rank | Technique ID and name | Tactic | Prevalence (0–3) | Relevance (0–2) | Impact (1–3) | Detection gap (0–2) | Score (0–10) | Sources |
|---|---|---|---|---|---|---|---|---|
| 1 | `<technique ID> <name>` | `<tactic>` | `<0–3>` | `<0–2>` | `<1–3>` | `<0–2>` | `<total>` | `<source 1>; <source 2>` |

Expected: at least 10 rows with every factor filled, then the same top-five table as Step 4.

**E3 (Step 6).** Part C is identical on both routes.

**Checking your IDs.** For every ID in Parts A and B, open its attack.mitre.org page and confirm three things: the page exists in the current version (a revoked technique redirects or says so), the name matches what you wrote, and the tactic you chose is listed on the page. Record "checked on attack.mitre.org, <date>" once in the worksheet.

## Checkpoint questions

Answer these in the worksheet, in two to four sentences each.

1. ATT&CK v19 split Defense Evasion into Stealth and Defense Impairment. Using two paragraphs from the report, explain the difference with one example of each.
2. One paragraph in the report could be read as Initial Access or as Execution. Which paragraph, and which tactic did you choose? Defend the choice with the sentence that decided it.
3. Why does CISA's guidance say to map to a sub-technique only when the evidence supports it? Give one paragraph where you used a parent technique or considered doing so.
4. Your colleague maps P07 from the phrase "tcp/443" alone. Which of CISA's three mistake types is that risk, and what sentence in the paragraph actually supports the mapping?
5. Which two techniques in your sector profile would you expect to appear in almost any bank or hospital profile, and which one is specific to your sector? Why?
6. The report names no adversary group. Which Diamond corner does that leave empty, and why does the Diamond Model still help the bank's analysts?
7. Name one control from the report's root causes and the Kill Chain phase and ATT&CK tactic at which it would have broken the intrusion.

## Deliverable checklist

Submit the **Lab 01 deliverable** (paste text only; no screenshots or file uploads) with:

- The route you used (tool route or evidence pack), the ATT&CK version you mapped against, and for the tool route the Navigator version shown in its About panel.
- Part A: 7 rows (P03, P04, P05, P06, P08, P10, P11), each with tactic, technique ID and name, and quoted evidence.
- Part B: sector, scope sentence, the sources you used (title, publisher, date), at least 10 scored techniques with their factor values, and the top-five table. Tool route: the text extract of your profile layer from Step 5.
- Part C: Kill Chain grouping with the earliest stopping point and course of action, the P03 Diamond with one pivot, and three sentences on model choice.
- Answers to checkpoint questions 1–7.
- Confirmation that every ID was checked on attack.mitre.org, and that you looked up, resolved or contacted none of the addresses or domains in the report.
