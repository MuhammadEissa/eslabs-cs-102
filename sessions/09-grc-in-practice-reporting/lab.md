# Lab 09 — Risk, mapping and the executive page

## Objectives

In 90 minutes you turn a findings register like those you met in earlier labs into a scored risk register, map the most serious ones to NIST CSF 2.0 and to your sector's regulation, compute the SOC's detection and response metrics, and write the one-page report the bank's board risk committee will read. The data are two CSV files attached to this lesson: the bank's asset register and its findings register. There is no separate tool environment: the tool route is a spreadsheet workflow on the two files, and the evidence-pack route works the same files by hand. Both are submitted through the **Lab 09 deliverable**.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O9.1 | Conduct a qualitative risk assessment on a scenario asset register | Apply | Steps 1–4, Q1–Q2 |
| O9.2 | Map technical findings to NIST CSF 2.0 subcategories and to CBUAE ISR / ADHICS / UAE PDPL requirements | Analyse | Step 5, Q3 |
| O9.3 | Write a one-page executive risk and incident report with metrics (MTTD, MTTR) | Create | Steps 6–7, Q4–Q5 |

**Choose your sector.** Your cohort runs this lab either as **Gulf Meridian Bank** (banking: CBUAE ISR, with PCI DSS where card data is involved) or as **Al Noor Health** (healthcare: ADHICS), as your instructor announces. The scores are the same for both: each asset in `lab09_assets.csv` has a `healthcare_equivalent` column naming the matching Al Noor Health system, so a healthcare cohort reads "Electronic health record (EHR) system" where the bank reads "Core banking system". Only the regulatory mapping column in Step 5, and the organisation named in your report, change.

Mapping: NICE Work Role OG-WRL-012 Security Control Assessment · CySA+ CS0-004 Domains 2.0 Vulnerability Management and 4.0 Reporting and Communication · NIST CSF 2.0 GV.RM-06, ID.RA-04, ID.RA-05, ID.RA-06, ID.AM-05 and GV.OC-03. The concepts behind every step are in the Session 09 notes.

## Safety

> **Scope and handling**
>
> - The two files are synthetic: Gulf Meridian Bank and Al Noor Health are fictional, and the vulnerability IDs (`ESL-VULN-NNN`) are course IDs, not real CVEs. Work on your own computer.
> - Treat the files as you would a real risk register: it is confidential in a real organisation. Do not upload them, or your report, to online AI services, file converters or public sharing sites.
> - When you cite a regulation, use the official text your instructor provides or links to (below). Do not copy clause numbers from blogs, vendor pages or AI chat answers.
> - A real risk register is never shared outside the people who need it. If you reuse this lab's method at work, follow your employer's classification and approval rules.

## Tool procedure

**Time:** 90 minutes (Steps 1–4 scoring and ranking: 35 minutes; Step 5 mapping: 20 minutes; Step 6 metrics: 10 minutes; Step 7 the executive page: 25 minutes).

The tool route is a spreadsheet: Microsoft Excel 365 or 2021, LibreOffice Calc or Google Sheets. The formulas below use `XLOOKUP`, `SWITCH` and `IF`, which current versions of all three provide; if yours lacks `XLOOKUP`, use `INDEX`/`MATCH`.

| File | Holds |
|---|---|
| `lab09_assets.csv` | The asset register: `asset_id`, `asset_name`, `healthcare_equivalent`, `owner`, `business_service`, `data_classification`, `rto_hours` (recovery time objective, in hours), `personal_data` (`yes`/`no`) |
| `lab09_findings.csv` | The findings register: `finding_id`, `title`, `asset_id`, `source` (the review, scan, audit or incident record that found it), `exposure`, `exploit_status`, `compensating_control` (`yes`/`no`), `status` (`open`/`closed`), and for incidents `first_activity`, `detected`, `resolved` (UTC timestamps) |

### The bank's risk method (apply it exactly)

Gulf Meridian Bank's risk method, approved by its board risk committee, is below. Al Noor Health uses the same method. Score every finding with it, including closed incidents (their scores show the risk the incident exposed). Do not adjust a score by judgement: if you disagree with a result, say so in your report, but record the method's score.

**Likelihood** (1–5) is the exposure value, plus the exploit-status adjustment, plus the compensating-control adjustment, then kept between 1 and 5 (a result below 1 counts as 1; above 5 counts as 5).

| `exposure` | Base likelihood |
|---|---|
| `internet` | 4 |
| `internal` | 3 |
| `restricted` | 2 |

| `exploit_status` | Adjustment |
|---|---|
| `known-exploited` | +1 |
| `public-exploit` | 0 |
| `none-known` | −1 |

| Compensating control | Adjustment |
|---|---|
| `compensating_control` = `yes` | −1 |

**Impact** (1–5) comes from the finding's asset: the higher of the classification value and the availability value. If the asset holds personal data (`personal_data` = `yes`), impact is at least 4.

| `data_classification` | Classification value |
|---|---|
| `Restricted` | 5 |
| `Confidential` | 4 |
| `Internal` | 2 |
| `Public` | 1 |

| `rto_hours` | Availability value |
|---|---|
| up to 4 h | 5 |
| more than 4 h, up to 24 h | 4 |
| more than 24 h, up to 72 h | 3 |
| more than 72 h | 2 |

**Risk score** = likelihood × impact (1–25). **Band:**

| Score | Band |
|---|---|
| 1–4 | Low |
| 5–9 | Medium |
| 10–14 | High |
| 15–25 | Critical |

**Ranking:** highest score first; for equal scores, higher impact first; then by `finding_id`.

**Reporting date.** Write the register and the report as of **1 October 2026 (UTC)**: a risk is overdue if its due date is before that day.

**Risk appetite and treatment deadlines** (from detection): Critical — treat within 7 days, and report to the board risk committee; High — treat within 30 days; Medium — treatment plan within 90 days; Low — the asset owner may accept the risk, reviewed in 12 months. Only the asset owner named in the register can accept a risk or request an exception.

**Metrics definitions.** An incident is a finding with `first_activity`, `detected` and `resolved` all filled. For each incident, time to detect = `detected` − `first_activity`, and time to resolve = `resolved` − `detected`, in hours. MTTD and MTTR are the means over all incidents, rounded to one decimal place.

### Step 1 — Load and join the two files (≈8 min)

Import both CSV files as separate sheets named `assets` and `findings` (File → Import, or open each file and copy it into one workbook). Check: every finding's `asset_id` must exist in `assets`. In the `findings` sheet, with the CSV columns in A to K and the headers in row 1, add three lookup columns in L, M and N, starting in row 2, and fill them down:

```text
L  classification   =XLOOKUP(C2, assets!A:A, assets!F:F)
M  rto_hours        =XLOOKUP(C2, assets!A:A, assets!G:G)
N  personal_data    =XLOOKUP(C2, assets!A:A, assets!H:H)
```

Expected: no `#N/A`; every row shows a classification, a number of hours and `yes` or `no`.

### Step 2 — Likelihood and impact (≈12 min)

```text
O  likelihood  =MIN(5, MAX(1, SWITCH(E2,"internet",4,"internal",3,"restricted",2)
                  + SWITCH(F2,"known-exploited",1,"public-exploit",0,"none-known",-1)
                  + IF(G2="yes",-1,0)))
P  impact      =MAX(IF(N2="yes",4,0), SWITCH(L2,"Restricted",5,"Confidential",4,"Internal",2,"Public",1),
                  IF(M2<=4,5,IF(M2<=24,4,IF(M2<=72,3,2))))
```

Expected: whole numbers from 1 to 5 in both columns. Check three rows by hand against the method tables before you trust the rest: one with a compensating control, one where the clamp at 1 applies, and one where the personal-data rule raises impact. If your hand result and the formula disagree, find out why before you go on.

### Step 3 — Score and band (≈5 min)

```text
Q  score  =O2*P2
R  band   =IF(Q2>=15,"Critical",IF(Q2>=10,"High",IF(Q2>=5,"Medium","Low")))
```

Expected: one `<score> <band>` pair per finding. Then count the findings per band with a pivot table (rows: band; values: count of `finding_id`) or with `COUNTIF(R:R,"Critical")` and so on.

### Step 4 — Rank and decide treatment (≈10 min)

Sort a copy of the sheet by score (largest first), then impact (largest first), then `finding_id` (A to Z). For the top five, add the treatment response (mitigate, transfer, avoid, accept), the asset owner from `assets`, the action in one line, the due date from the treatment deadlines above (counted from `detected`), and whether it is overdue on 1 October 2026.

Expected: a table of `<rank> <finding_id> <score> <band> <response> <owner> <action> <due date> <overdue yes/no>`. A closed incident in the top five still needs an action: what treats the weakness it exposed?

### Step 5 — Map to CSF 2.0 and your sector's regulation (≈20 min)

For every Critical and High finding, fill one row of the mapping table:

| Finding | CSF 2.0 subcategory (ID and wording) | Banking: CBUAE ISR requirement (ID and title from the text) | Healthcare: ADHICS control (ID and title from the text) | Personal data involved? UAE PDPL relevance |
|---|---|---|---|---|
| `<finding_id>` | `<ID>: <wording>` | `<requirement>` or "no matching requirement found" | `<control>` or "no matching control found" | `<yes/no>`: `<one sentence>` |

Fill the column for your cohort's sector; filling both is optional practice. Choose the CSF 2.0 subcategory first (notes, section 4: pick the one or two whose wording describes the outcome that failed), then find the requirement in the regulation that asks for the same outcome (notes, section 5). For a bank finding that touches card data, you may add the PCI DSS v4.0.1 requirement as well.

Where to find the texts: the CBUAE Rulebook at https://rulebook.centralbank.ae; ADHICS on the Department of Health – Abu Dhabi website, https://www.doh.gov.ae; the UAE PDPL (Federal Decree-Law No. 45 of 2021) on https://uaelegislation.gov.ae; the CSF 2.0 core in NIST CSWP 29 (https://doi.org/10.6028/NIST.CSWP.29). Your instructor may supply copies; use the version your instructor names, and write the version or date you used in the deliverable.

### Step 6 — MTTD and MTTR (≈10 min)

Add three columns to the incident rows. Spreadsheets do not read `2026-09-15T08:10:03Z` as a date automatically, so convert each timestamp first:

```text
S  first (date-time)     =DATEVALUE(LEFT(I2,10))+TIMEVALUE(MID(I2,12,8))
T  detected (date-time)  =DATEVALUE(LEFT(J2,10))+TIMEVALUE(MID(J2,12,8))
U  resolved (date-time)  =DATEVALUE(LEFT(K2,10))+TIMEVALUE(MID(K2,12,8))
V  hours to detect       =(T2-S2)*24
W  hours to resolve      =(U2-T2)*24
```

Then `=ROUND(AVERAGE(V:V),1)` and `=ROUND(AVERAGE(W:W),1)` over the incident rows only. If `DATEVALUE` rejects the date in your locale, replace the `T` with a space and the `Z` with nothing, and try again.

Expected: one `<hours to detect> <hours to resolve>` pair per incident, then `MTTD <hours>` and `MTTR <hours>`. Also note the median and the slowest incident: does one case dominate the mean (notes, section 6)?

### Step 7 — The one-page executive report (≈25 min)

Write the report for the board risk committee of your organisation (Gulf Meridian Bank or Al Noor Health), using this skeleton. It must fit on one A4 page as plain text (about 400–500 words); technical detail goes in your worksheet, not on the page.

```text
TO: Board Risk Committee          FROM: <your name>, SOC          DATE: 1 October 2026
SUBJECT: Cyber risk position and September incidents

BOTTOM LINE (2–3 sentences): <overall position> <the decision you need>

WHAT HAPPENED: <the most serious incident in business terms; personal data involved?; contained?>

RISK POSITION: <count per band> · Top risks (one line each, business language, owner, due date):
1. <risk> 2. <risk> 3. <risk>

METRICS: MTTD <hours> and MTTR <hours> over <n> incidents (definitions: <one line>); <one-sentence interpretation, including any outlier>

DECISIONS REQUESTED: 1. <decision, cost or effort, owner, date> 2. <...>

REGULATORY POSITION: <obligations engaged (sector regulator, PDPL); what has been done; what is due>
```

### Investigation questions (graded)

Answer each question with the values **and** the working that produced them (formulas, or the rule applied for each value when working by hand). A correct value without its working earns half the points for that question.

| ID | Question | Builds on | Objective | Points |
|---|---|---|---|---|
| Q1 | The risk register: likelihood, impact, score and band for every finding, with the formulas or the rules applied, and the number of findings in each band. | Steps 1–3 | O9.1 | 30 |
| Q2 | The five highest-ranked risks with response, owner, action and due date. Explain one ranking decision the tie-break rule settled, and say whether you agree with the method's result for one finding, and why. | Step 4 | O9.1 | 15 |
| Q3 | The mapping table for every Critical and High finding: CSF 2.0 subcategory, your sector's requirement (cited from the text, with its version or date), and the personal-data assessment. | Step 5 | O9.2 | 25 |
| Q4 | MTTD and MTTR with the per-incident hours, and one observation about what the mean hides. | Step 6 | O9.3 | 10 |
| Q5 | The one-page executive report. | Step 7 | O9.3 | 20 |

## No tools? Use the evidence pack

You can complete every step with the two files open in a text editor, a calculator and paper; the method is designed to be applied by hand. Sixteen findings take about 20 minutes to score once you have done the first three.

1. **Join by hand.** Print or copy the asset register as a small table: `asset_id`, classification, `rto_hours`, `personal_data`. For each asset, work out its impact once, using the impact tables: there are only twelve assets, and every finding on the same asset has the same impact.
2. **Likelihood per finding.** For each finding row, read `exposure`, `exploit_status` and `compensating_control`, and add up the values from the tables. Write the sum and the clamped result, for example `3 + 1 − 1 = 3`.
3. **Score and band.** Multiply, then read the band from the band table. Write each line as `<finding_id>: L <n> × I <n> = <score> <band>`.
4. **Rank.** List the findings from the highest score down; for equal scores, put the higher impact first, then the lower `finding_id`.
5. **Mapping.** As Step 5 above, from the texts your instructor provides.
6. **Metrics by hand.** For each incident, count the hours between the timestamps (the dates are all in September 2026: count the days × 24, then add the hours and minutes, as a decimal). Add the hours and divide by the number of incidents.
7. **Report.** As Step 7 above.

Paste your working as text: the per-finding lines, the ranked list, the mapping table and the metric arithmetic.

## Checkpoint questions

Answer these in the worksheet, in two to four sentences each.

1. Find two findings that describe a similar kind of weakness but have very different risk scores in your register. Name them and explain which inputs of the method made the difference.
2. Pick one finding whose score or band changes because of the compensating-control rule. Should the bank trust that control without evidence? What evidence would you ask the owner for?
3. The method takes the higher of the classification and availability values for impact. Give one advantage of this rule and one situation where it understates the impact.
4. Why does the method raise impact to at least 4 for assets with personal data? Which legal and regulatory consequences does that rule stand for?
5. A closed incident still appears in the risk register with a score. Why keep it, and what should its treatment be?
6. Why must you cite a regulation's clause from the current official text rather than from a previous report or a vendor's mapping table?
7. Your MTTD is a mean over a small number of incidents. What would you add next to it in the report so the committee does not draw the wrong conclusion?
8. Which one decision in your executive report would you defend first if the chief executive had time for only one question, and why?

## Deliverable checklist

Submit the **Lab 09 deliverable** (paste text only; no screenshots or file uploads) with:

- The route you used (spreadsheet application and version, or by hand) and your cohort's sector (banking or healthcare).
- Q1: the full risk register (every finding with likelihood, impact, score and band) and the count per band, with the formulas or the rule applied per value.
- Q2: the top five with response, owner, action and due date, the tie-break explanation and your view on one score.
- Q3: the mapping table for every Critical and High finding, with the version or date of each regulatory text you used.
- Q4: per-incident hours, MTTD and MTTR, and your observation.
- Q5: the one-page executive report (plain text, one A4 page).
- Answers to checkpoint questions 1–8.
- Confirmation that you uploaded the files and your report to no online service.
