# Lab 02 — Hybrid network critique

## Objectives

This is a **practice lab**: it is not graded and has no deliverable to submit. In 90 minutes you review the fictional Gulf Meridian Bank's hybrid network the way an architecture reviewer would: read its zones and intended segmentation policy, test a week of observed firewall flows against that policy, rate what you find, and propose a redesign with a justified control for each change. Your instructor reviews the findings with the class at the end, and you can check your work against the debrief. The same skills are graded later in the course, in the capstone report.

You work from two files attached to this lesson: `lab02_network.txt` (zones, a text diagram, hosts and the segmentation policy with its approved-flow table) and `lab02_flows.csv` (one row per observed flow). The tool route uses a spreadsheet and a diagramming tool; the evidence-pack route uses the same files with text commands or pen and paper. Each lab's evidence pack in this course is an independent synthetic scenario at the same fictional bank: host and external addresses are not consistent between packs, so do not link incidents across labs.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O2.1 | Explain the zero trust tenets of NIST SP 800-207 using a hybrid enterprise example | Understand | Step 7 |
| O2.2 | Analyse a network diagram to locate segmentation and trust-boundary weaknesses | Analyse | Steps 1–5 |
| O2.3 | Justify control placement for a hybrid on-prem/cloud architecture using defence-in-depth | Evaluate | Step 6 |

Mapping: NICE Work Roles DD-WRL-001 Cybersecurity Architecture and PD-WRL-001 Defensive Cybersecurity · CySA+ CS0-004 Domain 1.0 Security Operations · NIST SP 800-207 · NIST CSF 2.0 PR.AA and PR.IR. The concepts behind every step are in the Session 02 notes.

## Safety

> **Scope and authorisation**
>
> - Both files are synthetic. Gulf Meridian Bank and its systems are fictional; internal addresses are private (RFC 1918) and external addresses come from ranges reserved for documentation. Do **not** scan, ping, resolve or connect to any address in the files.
> - Do not run network scanners or connect to any real network to "check" a finding. Everything you need is in the files.
> - At work, network diagrams, firewall rule sets and flow logs are confidential: they show an attacker where the paths are. Never paste a real organisation's rules into an online tool or a public AI service.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. The provided files are your only scope in this course.

## Tool procedure

**Time:** 90 minutes (Steps 1–5, the critique: 50 minutes; Step 6, the redesign: 30 minutes; Step 7, zero trust: 10 minutes). If you have no spreadsheet, go to the next section; the steps are the same.

### Environment

| Item | Value |
|---|---|
| Spreadsheet | Excel, LibreOffice Calc or Google Sheets (on synthetic data only) |
| Diagram | Any diagramming tool, or text in the style of the diagram in `lab02_network.txt` |
| Inputs | `lab02_network.txt`, `lab02_flows.csv` |
| Policy | Section 4 of `lab02_network.txt`, repeated below |

### The bank's segmentation policy

The bank's Information Security Committee approved three rules and an approved-flow table:

- **P1 Default deny.** A flow between two different zones is allowed only if it matches a row in the approved-flow table (source zone and host, destination zone and host, port). `*` means any host in that zone. A rule allowing any port never matches a row.
- **P2 Encryption.** Every flow between two different zones is encrypted in transit.
- **P3 Strong authentication.** Every flow into the jump host GMB-JMP-01 uses multifactor authentication (MFA).
- Flows inside one zone are outside this policy.

| ID | Src zone | Src host | Dst zone | Dst host | Ports |
|---|---|---|---|---|---|
| A01 | INET | * | DMZ | GMB-WAF-01 | tcp/443 |
| A02 | INET | * | DMZ | GMB-VPN-01 | tcp/443 |
| A03 | INET | * | DMZ | GMB-MTA-01 | tcp/25 |
| A04 | DMZ | GMB-WAF-01 | APP | GMB-APP-01 | tcp/8443 |
| A05 | DMZ | GMB-MTA-01 | APP | GMB-EXCH-01 | tcp/25 |
| A06 | DMZ | GMB-PRX-01 | INET | * | tcp/443 |
| A07 | USR | * | DMZ | GMB-PRX-01 | tcp/8080 |
| A08 | USR | * | APP | GMB-APP-01 | tcp/443 |
| A09 | USR | * | APP | GMB-EXCH-01 | tcp/443 |
| A10 | USR | * | MGT | GMB-JMP-01 | tcp/443 |
| A11 | APP | * | CORE | GMB-CBS-DB-01 | tcp/1521 |
| A12 | APP | GMB-API-01 | CORE | GMB-CARD-01 | tcp/8443 |
| A13 | APP | GMB-EXCH-01 | DMZ | GMB-MTA-01 | tcp/25 |
| A14 | MGT | GMB-JMP-01 | DMZ | * | tcp/22, tcp/3389 |
| A15 | MGT | GMB-JMP-01 | APP | * | tcp/22, tcp/3389 |
| A16 | MGT | GMB-JMP-01 | CORE | * | tcp/22, tcp/3389 |
| A17 | MGT | GMB-JMP-01 | BKP | * | tcp/22, tcp/3389 |
| A18 | MGT | GMB-JMP-01 | CLD | * | tcp/22 |
| A19 | * | * | MGT | GMB-SIEM-01 | tcp/9997 |
| A20 | BKP | GMB-BKP-01 | APP | * | tcp/10000 |
| A21 | BKP | GMB-BKP-01 | CORE | * | tcp/10000 |
| A22 | CLD | * | APP | GMB-API-01 | tcp/443 |
| A23 | INET | * | CLD | GMB-CLB-01 | tcp/443 |
| A24 | VND | * | MGT | GMB-JMP-01 | tcp/443 |

A host written as an address range in the flows (for example a /24 inside the zone) is "any host in the zone" for matching purposes only when the approved row says `*`.

### Step 1 — Read the architecture (≈10 min)

Read `lab02_network.txt` sections 1–4. For each zone, note what it holds and how sensitive it is (low, medium, high, highest), and mark on the diagram every line where trust changes, including the supplier and cloud connections.

Expected: a zone table in the form `<zone code> · <what it holds> · <sensitivity>`, and a list of trust boundaries in the form `<zone> | <zone> · <enforcement point>`.

### Step 2 — Load and classify the flows (≈10 min)

Open `lab02_flows.csv` in the spreadsheet (it has a header row; the last column may contain commas inside quotes, which spreadsheets handle). Add a column `scope` with `cross` when `src_zone` differs from `dst_zone` and `same` otherwise; in Excel or Calc: `=IF(B2=E2,"same","cross")`. Then build a pivot table: rows `src_zone`, columns `dst_zone`, values count of `flow_id`, filtered to `cross`.

Expected: `<total flows>` rows of data, a count of `<cross-zone flows>` and `<same-zone flows>`, and a zone-to-zone matrix whose cells are `<count>`. The matrix is your first picture of which zones talk to which.

### Step 3 — Test every cross-zone flow against the policy (≈20 min)

Add three columns, `P1`, `P2`, `P3`, and fill them for every cross-zone flow:

1. **P1:** find an approved row with the same source zone, a matching source host (or `*`), the same destination zone, a matching destination host (or `*`) and the flow's port and protocol. Sorting by `dst_zone` and then `dst_host` makes this quick. No matching row: mark `P1`.
2. **P2:** `encrypted` is not `yes`: mark `P2`.
3. **P3:** `dst_host` is GMB-JMP-01 and `mfa` is not `yes`: mark `P3`.

Expected: a findings list in the form `<flow ID> · <rules broken> · <src_zone> -> <dst_zone> · <dst_port> · <business purpose>`, and a count per rule in the form `P1 <count> · P2 <count> · P3 <count>`. Some flows break more than one rule.

### Step 4 — Name the weakness and rate each finding (≈7 min)

For each finding, name the weakness pattern (notes section 2: tier skipping, administrative protocol from a user network, cleartext across a boundary, "any" port, direct supplier path, cloud workload reaching the data tier, internet-exposed administration, MFA exemption, egress from servers) and rate it: **exposure** (who can use this path: internet, supplier, every user, one host) and **sensitivity** of the destination (from Step 1). Combine them as High, Medium or Low, and write one sentence on what an attacker would gain.

Expected: `<flow ID> · <pattern> · <exposure> · <destination sensitivity> · <rating> · <attacker gain>`, then your top five findings in rank order.

### Step 5 — Look inside the zones (≈3 min)

The policy ignores flows inside one zone. List the same-zone flows and, for each, say whether the two endpoints need to talk at all and what an attacker on one could do to the other.

Expected: `<flow ID> · <zone> · <src> -> <dst>:<port> · <needed? yes/no/unknown> · <risk>`.

### Step 6 — Redesign (≈30 min)

For each of your top five findings, propose a change that keeps the business purpose but moves it to a safe path, and justify the control with the five placement questions in notes section 6.

| Finding | Change (new path or control) | Threat it stops | Boundary | Prevent / detect / correct | If it fails, the next layer | Business cost |
|---|---|---|---|---|---|---|
| `<flow ID>` | | | | | | |

Then redraw the affected part of the diagram (tool or text) and list the approved-table rows you would add, change or delete, in the form `<add/change/delete> · <row in the approved-table format> · <reason>`.

### Step 7 — Zero trust check (≈10 min)

Pick three of your changes. For each, name the NIST SP 800-207 tenet it advances and which logical component (policy engine, policy administrator or policy enforcement point) would carry it in a zero trust design.

Expected: `<change> · tenet <number>: <short name> · <component> · <one sentence on how>`.

## No tools? Use the evidence pack

The evidence pack is the two files above. `lab02_network.txt` is plain text: zones (section 1), a logical diagram (section 2), hosts with addresses and roles (section 3), the policy and approved-flow table (section 4) and a description of the flow columns (section 5). `lab02_flows.csv` has one header row and one row per flow with the columns `flow_id, src_zone, src_host, src_ip, dst_zone, dst_host, dst_ip, dst_port, protocol, encrypted, mfa, sessions_7d, rule_name, business_purpose`. Only `business_purpose` can contain commas (inside double quotes), so the first thirteen columns split safely on commas.

You can do the whole lab on paper from a printout. These commands (macOS or Linux shell) do the sorting for you. In Windows PowerShell, use `Import-Csv lab02_flows.csv` with `Where-Object` and `Format-Table`, shown after the shell commands.

**E1 (Step 2). Count flows and build the zone matrix as a list.**

```bash
awk -F, 'NR > 1 { print ($2 == $5 ? "same" : "cross") }' lab02_flows.csv | sort | uniq -c
awk -F, 'NR > 1 && $2 != $5 { print $2 " -> " $5 }' lab02_flows.csv | sort | uniq -c | sort -rn
```

Expected: two lines `<count> cross` and `<count> same`, then `<count> <src_zone> -> <dst_zone>` lines, busiest pair first.

**E2 (Step 3). List cross-zone flows grouped by destination, ready to compare with the approved table.**

```bash
awk -F, 'NR > 1 && $2 != $5 { print $5, $6, $8 "/" $9, "<-", $2, $3, "| enc=" $10, "mfa=" $11, "|", $1 }' lab02_flows.csv | sort
```

Expected: one line per cross-zone flow in the form `<dst_zone> <dst_host> <port>/<protocol> <- <src_zone> <src_host> | enc=<yes/no> mfa=<yes/no/n/a> | <flow ID>`, sorted by destination. Walk down the list next to the approved table and mark each line P1, P2 and P3 as in Step 3.

**E3 (Step 3). Quick filters for P2 and P3.**

```bash
awk -F, 'NR > 1 && $2 != $5 && $10 != "yes" { print $1, $2 " -> " $5, $8 "/" $9 }' lab02_flows.csv
awk -F, 'NR > 1 && $6 == "GMB-JMP-01" { print $1, $2, $3, "mfa=" $11 }' lab02_flows.csv
```

Expected: `<flow ID> <src_zone> -> <dst_zone> <port>/<protocol>` lines for unencrypted cross-zone flows, then `<flow ID> <src_zone> <src_host> mfa=<value>` lines for every flow into the jump host.

**E4 (Steps 4–5). Everything that reaches the most sensitive zone, and the same-zone flows.**

```bash
awk -F, 'NR > 1 && $5 == "CORE" { print $1, $2, $3, "->", $6 ":" $8, "|", $13 }' lab02_flows.csv
awk -F, 'NR > 1 && $2 == $5 { print $1, $2, $3, "->", $6 ":" $8 }' lab02_flows.csv
```

Expected: `<flow ID> <src_zone> <src_host> -> <dst_host>:<port> | <rule_name>` lines, then `<flow ID> <zone> <src_host> -> <dst_host>:<port>` lines.

**Windows PowerShell equivalents.**

```powershell
$f = Import-Csv lab02_flows.csv
$f | Group-Object { if ($_.src_zone -eq $_.dst_zone) { 'same' } else { 'cross' } } | Select-Object Count, Name
$f | Where-Object { $_.src_zone -ne $_.dst_zone } | Sort-Object dst_zone, dst_host | Format-Table flow_id, src_zone, src_host, dst_zone, dst_host, dst_port, protocol, encrypted, mfa
```

Expected: a `Count Name` table with the cross and same totals, then a table of cross-zone flows sorted by destination.

Steps 4–7 are the same on both routes: they are judgement, not tooling.

## Checkpoint questions

Answer these for yourself; your instructor discusses them in the debrief.

1. Which zones can reach the core banking zone in the observed flows, and which of those paths are approved? What does the difference tell you?
2. Pick one finding that breaks only P1 and one that breaks P1 and P2. Which is riskier, and why is "number of rules broken" a poor way to rank findings?
3. One flow is approved by the policy but you still consider it risky, or one finding is a policy violation you would rate Low. Name it and argue the case.
4. The same-zone flows are outside the policy. Should the policy change? What would micro-segmentation add here, and what would it cost?
5. Two suppliers reach the bank in different ways. Compare the two paths using the Target case study and zero trust tenets 3 and 6.
6. The cloud analytics workload pulls customer records straight from the core database. Using the shared responsibility model, who is responsible for securing that path, and what would you change?
7. Which of your redesign changes could the SOC monitor, and with which log source? (Look ahead to Sessions 04 and 05.)

## Deliverable checklist

This lab is practice and is **not graded**: there is nothing to submit on the platform. Keep your work for the debrief and for the capstone, where you will justify containment and architecture decisions to a mock CISO panel. Before the debrief, check that you have:

- A zone table with sensitivity, and the list of trust boundaries (Step 1).
- Flow counts and the zone-to-zone matrix (Step 2).
- Every cross-zone flow tested against P1, P2 and P3, with the count per rule (Step 3).
- Each finding named, rated and ranked, with your top five (Step 4), and a view on the same-zone flows (Step 5).
- A redesign table with a five-question justification for each of your top five, the redrawn diagram and the approved-table changes (Step 6).
- Three changes mapped to NIST SP 800-207 tenets and components (Step 7).
- Answers to checkpoint questions 1–7.
- Confirmation for yourself that you scanned, resolved or contacted none of the addresses in the files.
