# Lab 08 — Cloud and identity investigation

## Objectives

In 90 minutes you investigate a suspected identity compromise at the fictional Gulf Meridian Bank from its exported logs: the identity provider's sign-in log, the AWS CloudTrail log of its production account, and the permission policy of the role its cloud operations team uses. You find the attack in the sign-ins, follow it into the cloud account, judge the role's policy against the team's job, and recommend containment. The bank decided to use pre-exported logs for this lab, so there is no cloud account to sign in to: both routes use the same three files attached to this lesson, and both are submitted through the **Lab 08 deliverable**.

| ID | Objective | Bloom | Lab parts |
|---|---|---|---|
| O8.1 | Investigate cloud audit and sign-in logs for indicators of identity misuse | Analyse | Steps 1–8, Q1–Q5 |
| O8.2 | Assess an IAM policy for least-privilege violations and recommend corrections | Evaluate | Step 9, Q6–Q7 |
| O8.3 | Explain the top risks in the OWASP Top 10 for LLM Applications and one control for each | Understand | Q8 |

**The situation.** At 07:45 UTC on 22 September 2026 (11:45 in the UAE), a cloud operations engineer at Gulf Meridian Bank calls the service desk: her phone showed several sign-in approval requests that morning that she did not start, and she thinks she may have approved one by mistake. The SOC exports one day of sign-in and CloudTrail logs and the policy of the role she uses, `GMB-CloudOps`, and asks you to find out what happened. You do not know her name: finding the affected identity is part of the work.

**What the bank tells you (inputs).**

- The bank's VPN service exits to the internet through `203.0.113.10`, which geolocation services place in Frankfurt am Main, Germany. Staff on the VPN appear to sign in from there.
- The SOC's impossible-travel rule: for each user, compare consecutive **successful** sign-ins; when the two are in different countries, flag the pair if the implied speed is above 1,000 km/h.
- The job of the `GMB-CloudOps` role, agreed with its owner, the Head of Cloud Operations. The team needs exactly these permissions:

| Actions the job needs | Resources |
|---|---|
| `ec2:Describe*` | `*` |
| `ec2:StartInstances`, `ec2:StopInstances`, `ec2:RebootInstances` | `*` |
| `cloudwatch:GetMetricData`, `cloudwatch:ListMetrics` | `*` |
| `logs:DescribeLogGroups`, `logs:FilterLogEvents` | `*` |
| `s3:ListAllMyBuckets` | `*` |
| `s3:ListBucket`, `s3:GetObject` | `arn:aws:s3:::gmb-app-artifacts`, `arn:aws:s3:::gmb-app-artifacts/*` |
| `sts:GetCallerIdentity` | `*` |

Mapping: NICE Work Roles PD-WRL-001 Defensive Cybersecurity and PD-WRL-003 Incident Response · CySA+ CS0-004 Domain 1.0 Security Operations · NIST CSF 2.0 PR.AA-01, PR.AA-05, PR.PS-04 and DE.CM-03 · MITRE ATT&CK v19 cloud and identity techniques (Session 08 notes, sections 3 and 6) · OWASP Top 10 for LLM Applications 2025. The concepts behind every step are in the Session 08 notes.

## Safety

> **Scope and authorisation**
>
> - Work only on the three files attached to this lesson, on your own computer. Do not run these queries against an employer's identity provider or cloud account without written authorisation.
> - The data are synthetic. Public addresses come from ranges reserved for documentation, the domain `gulfmeridian.example` is reserved, and the AWS account ID and access key IDs are the example values AWS uses in its own documentation. Do **not** look up, scan, resolve or contact any address or domain in the files, and never try an access key ID or account ID against a real AWS account.
> - Do not upload the files to online converters, AI chat services or log-analysis sites. Treat them as you would treat a real customer's logs.
> - UAE Federal Decree-Law No. 34 of 2021 on Combatting Rumours and Cybercrimes criminalises unauthorised access to information systems. The files provided are your only authorised scope in this lab.

## Tool procedure

**Time:** 90 minutes (Steps 1–6 on sign-ins: 35 minutes; Steps 7–8 on CloudTrail: 25 minutes; Step 9 policy review: 20 minutes; containment and the AI question: 10 minutes).

The tool route analyses the three files with **jq** (free, for Windows, macOS and Linux, from https://jqlang.org). If you have your own SIEM, you may load the files into it instead and answer the same questions with its query language; paste the queries you used. The commands below were written for jq 1.7 in a Bash or zsh shell; in Windows PowerShell, put each filter in a file and run `jq -r -f filter.jq <file>` to avoid quoting problems.

| File | Holds |
|---|---|
| `lab08_signins.json` | One day (UTC) of interactive sign-ins, in an Entra ID-style format: a `signIns` array, one sign-in per line |
| `lab08_cloudtrail.json` | The same day's CloudTrail-style records from AWS account `111122223333`: a `Records` array, one record per line |
| `lab08_iam_policy.json` | The identity-based policy attached to the `GMB-CloudOps` role, under `policy`. No other policy applies to the role |

Each step gives the command and the **shape** of a correct result. Your answers come from the output: paste the command and its output for every question.

### Step 1 — Check the files (≈3 min)

```bash
jq '.synthetic, (.signIns | length)' lab08_signins.json
jq '.synthetic, (.Records | length)' lab08_cloudtrail.json
jq '.synthetic, .roleArn, (.policy.Statement | length)' lab08_iam_policy.json
```

Expected: `true` and a count for each log, then `true`, the role ARN and `<number of statements>`.

### Step 2 — Sign-in results at a glance (≈4 min)

```bash
jq -r '.signIns | group_by(.status.errorCode) | map([length, .[0].status.errorCode])
  | .[] | map(tostring) | join("\t")' lab08_signins.json
```

Expected: one `<count> <errorCode>` row per result code. Use the error-code table in the notes (section 2) to name each code.

### Step 3 — Failed sign-ins by source address (T1110.003) (≈7 min)

```bash
jq -r '[.signIns[] | select(.status.errorCode != 0)] | group_by(.ipAddress)
  | map([length, (map(.userPrincipalName) | unique | length), .[0].ipAddress,
         .[0].location.countryOrRegion, (map(.createdDateTime) | min), (map(.createdDateTime) | max)])
  | sort_by(-.[1]) | .[] | map(tostring) | join("\t")' lab08_signins.json
```

Expected: `<failures> <distinct users> <ipAddress> <country> <first> <last>` rows, the address that failed for the most users first. Many users with about one failure each from one address is a spray; a few failures for one user from the user's usual place is a typing error.

### Step 4 — Read every row from the suspicious address (≈7 min)

Replace `<IP>` with the top address from Step 3.

```bash
jq -r --arg ip "<IP>" '.signIns[] | select(.ipAddress == $ip)
  | [.createdDateTime, .userPrincipalName, .status.errorCode, .appDisplayName, .clientAppUsed]
  | map(tostring) | join("\t")' lab08_signins.json
jq -r --arg ip "<IP>" '[.signIns[] | select(.ipAddress == $ip)] | group_by(.status.errorCode)
  | map([length, .[0].status.errorCode, (map(.userPrincipalName) | unique | join(","))])
  | .[] | map(tostring) | join("\t")' lab08_signins.json
```

Expected: `<time> <user> <errorCode> <app> <client>` rows in time order, then `<count> <errorCode> <users>` rows. Look for the code that is **not** the spray's usual failure code, and read what it means.

### Step 5 — One user's sign-ins in order (≈5 min)

Replace `<UPN>` with the user you identified in Step 4.

```bash
jq -r --arg u "<UPN>" '.signIns[] | select(.userPrincipalName == $u)
  | [.createdDateTime, .ipAddress, .location.city, .location.countryOrRegion, .status.errorCode,
     .appDisplayName, .conditionalAccessStatus] | map(tostring) | join("\t")' lab08_signins.json
```

Expected: `<time> <ipAddress> <city> <country> <errorCode> <app> <conditionalAccessStatus>` rows in time order. Find her normal sign-ins, the failed MFA attempts, and the first success from the suspicious address. Note which application that success was for.

### Step 6 — Impossible travel for every user (≈9 min)

Save this filter as `travel.jq`. It lists every consecutive pair of successful sign-ins in two different countries, with the haversine distance and the implied speed (notes, section 4).

```text
def rad: . * 3.141592653589793 / 180;
def km($a; $b):
  (($b.latitude - $a.latitude) | rad) as $dlat
  | (($b.longitude - $a.longitude) | rad) as $dlon
  | (($dlat / 2 | sin) * ($dlat / 2 | sin)
     + ($a.latitude | rad | cos) * ($b.latitude | rad | cos) * ($dlon / 2 | sin) * ($dlon / 2 | sin)) as $h
  | 2 * 6371 * ($h | sqrt | asin);
[.signIns[] | select(.status.errorCode == 0)] | group_by(.userPrincipalName)[]
| . as $s | range(1; length) | [$s[. - 1], $s[.]]
| select(.[0].location.countryOrRegion != .[1].location.countryOrRegion)
| km(.[0].location.geoCoordinates; .[1].location.geoCoordinates) as $d
| (((.[1].createdDateTime | fromdate) - (.[0].createdDateTime | fromdate)) / 3600) as $hours
| [.[0].userPrincipalName, .[0].createdDateTime, .[0].ipAddress, .[0].location.countryOrRegion,
   .[1].createdDateTime, .[1].ipAddress, .[1].location.countryOrRegion,
   ($d | round), ($d / $hours | round)]
| map(tostring) | join("\t")
```

```bash
jq -r -f travel.jq lab08_signins.json
```

Expected: `<user> <time 1> <ip 1> <country 1> <time 2> <ip 2> <country 2> <km> <km/h>` rows. Apply the bank's rule (above 1,000 km/h) to decide which pairs are flagged, then decide which flagged pairs the VPN explains and which it does not. Check one distance by hand with the spreadsheet formula in the notes.

### Step 7 — From the identity provider into AWS (≈10 min)

The bank federates its identity provider to AWS with SAML, so each console session starts with an `AssumeRoleWithSAML` call that returns a temporary access key ID (`ASIA...`). First see who acted in the account, then list the session starts for the user from Step 5.

```bash
jq -r '.Records | group_by(.userIdentity.type) | map([length, .[0].userIdentity.type])
  | .[] | map(tostring) | join("\t")' lab08_cloudtrail.json
jq -r --arg u "<UPN>" '.Records[] | select(.eventName == "AssumeRoleWithSAML" and .userIdentity.userName == $u)
  | [.eventTime, .sourceIPAddress, (.requestParameters.roleArn | split("/")[-1]),
     .responseElements.credentials.accessKeyId, .userAgent] | join("\t")' lab08_cloudtrail.json
```

Expected: `<count> <userIdentity.type>` rows, then one `<time> <sourceIPAddress> <role> <temporary accessKeyId> <userAgent>` row per session the user started. Decide which session belongs to the attacker and why. Both sessions have the same role ARN in `userIdentity.arn`, so from here on you filter on the access key ID.

### Step 8 — Follow the attacker's keys (≈15 min)

Replace `<KEY>` with the attacker's temporary access key ID from Step 7.

```bash
jq -r --arg k "<KEY>" '.Records[] | select(.userIdentity.accessKeyId == $k)
  | [.eventTime, .sourceIPAddress, .eventSource, .eventName, (.errorCode // "-"),
     (.requestParameters // {} | tostring), (.responseElements.accessKey.accessKeyId // "")]
  | join("\t")' lab08_cloudtrail.json
```

Expected: `<time> <sourceIPAddress> <eventSource> <eventName> <errorCode or -> <requestParameters> <new access key ID, if any>` rows in time order: the attacker's timeline in the control plane. If the timeline creates a new long-term access key (`AKIA...`), follow it the same way, then summarise what it did:

```bash
jq -r --arg k "<NEW_KEY>" '[.Records[] | select(.userIdentity.accessKeyId == $k)]
  | group_by([.sourceIPAddress, .eventName, (.requestParameters.bucketName // "-")])
  | map([length, .[0].sourceIPAddress, .[0].eventName, (.[0].requestParameters.bucketName // "-"),
         (map(.eventTime) | min), (map(.eventTime) | max)])
  | .[] | map(tostring) | join("\t")' lab08_cloudtrail.json
```

Expected: `<count> <sourceIPAddress> <eventName> <bucket or -> <first> <last>` rows. Also list every failed call in the log, so you can tell the attacker's denials from everyone else's:

```bash
jq -r '.Records[] | select(.errorCode) | [.eventTime, .userIdentity.arn, .sourceIPAddress, .eventName, .errorCode]
  | join("\t")' lab08_cloudtrail.json
```

Expected: `<time> <arn> <sourceIPAddress> <eventName> <errorCode>` rows. Read the `errorMessage` of the attacker's denial: which kind of policy statement stopped it?

### Step 9 — Review the role's policy against its job (≈20 min)

```bash
jq -r '.policy.Statement[] | [.Sid, .Effect, ([.Action] | flatten | join(", ")),
  ([.Resource] | flatten | join(", "))] | join("\t")' lab08_iam_policy.json
```

Expected: one `<Sid> <Effect> <actions> <resources>` row per statement. Compare every `Allow` statement with the job table under Objectives, using the IAM wildcard rules (`*` matches any characters, so `ec2:Describe*` covers `ec2:DescribeInstances`). An `Allow` statement violates least privilege if it grants any action, or any resource, that the job table does not. For each violation, check the Step 8 timeline: which of the attacker's successful calls did that statement make possible? Note that the IAM action for the `ListBuckets` API is `s3:ListAllMyBuckets`.

Then write a corrected policy that grants exactly the job table and keeps the existing `Deny` statement.

### Investigation questions (graded)

Answer each question with the value **and** the command (or SIEM query) that produced it. A correct value without its command earns half the points for that question.

| ID | Question | Builds on | Objective | Points |
|---|---|---|---|---|
| Q1 | Which address sprayed the bank's users? Give the number of failed sign-ins from it, the number of distinct users it tried, its first and last failed sign-in, and the ATT&CK v19 sub-technique. | Steps 2–3 | O8.1 | 10 |
| Q2 | Which identity was compromised? Show the row that gave it away during the spray and explain the error code; give the number of 50074 results for her from that address, the time of the first success from the attacker's address, the application it was for, and the ATT&CK v19 techniques for the MFA prompts and for the successful use of the account. | Steps 4–5 | O8.1 | 15 |
| Q3 | List every pair the bank's impossible-travel rule flags (user, the two times, addresses and countries, distance and speed). For each, say whether it is explained (and by what) or suspicious, with your reason. | Step 6 | O8.1 | 15 |
| Q4 | Which AWS session did the attacker open (time, source address, role, temporary access key ID), and how do you tell it from the user's own session? Give the attacker's control-plane timeline in time order: each call, whether it succeeded, and an ATT&CK v19 technique for each stage. | Steps 7–8 | O8.1 | 20 |
| Q5 | What persistence did the attacker create (user name, policy attached, access key ID), and what did the new key do: from which address, which bucket, how many objects, in what time window? | Step 8 | O8.1 | 10 |
| Q6 | Which `Allow` statements in the role's policy violate least privilege against the job table? For each, list the excess actions or resources and the attacker's successful calls it made possible. Paste a corrected policy. | Step 9 | O8.2 | 20 |
| Q7 | Recommend five containment and recovery actions in priority order, each with the evidence that justifies it. | Q1–Q6 | O8.2 | 5 |
| Q8 | The SOC plans an LLM assistant that reads these logs, writes incident summaries and can disable user accounts when an analyst asks. Name two risks from the OWASP Top 10 for LLM Applications 2025 that apply (ID and name), how each could happen with this assistant, and one control for each. | Notes, section 8 | O8.3 | 5 |

## No tools? Use the evidence pack

Both routes use the same three files. If you cannot install jq, you can answer every question with a spreadsheet and a text editor; the reasoning and the answers are the same.

**Open the files.** Each log holds one record per line, so a text editor's search (for an address, a user or an access key ID) already finds every matching row. For filtering and counting, load the arrays into a spreadsheet: in Excel, use Data → Get Data → From File → From JSON, open the `signIns` (or `Records`) list, convert it to a table and expand the record columns you need, including the nested `status`, `location`, `userIdentity`, `requestParameters` and `responseElements` columns. Google Sheets has no built-in JSON import; on a machine without Excel, read the files in a text editor and count with search, or ask your instructor for help converting them.

**Sign-ins (Steps 2–6).**

1. Build a pivot table on the sign-ins with `status.errorCode` as rows and a count of sign-ins as values (Step 2).
2. Filter to failures (`errorCode` not 0) and build a pivot with `ipAddress` as rows, the count of sign-ins and the distinct count of `userPrincipalName` as values (Step 3). In Excel, tick "Add this data to the Data Model" when you create the pivot to get a "Distinct Count" option.
3. Filter the table to the top address and sort by time; read each row's `errorCode` (Step 4). Then filter to the user you found (Step 5).
4. For travel (Step 6), filter to successful sign-ins, sort by user and then time, and in a new column put each row's previous row for the same user beside it. Compute the distance with the haversine formula in the Session 08 notes (section 4), the hours between the two times (`=(time2-time1)*24` once the times are converted to spreadsheet date-times), and the speed. Keep only pairs with different countries.

**CloudTrail (Steps 7–8).** Filter `eventName` to `AssumeRoleWithSAML`, find the user's sessions, and read each session's `responseElements.credentials.accessKeyId`. Then filter `userIdentity.accessKeyId` to the attacker's key and sort by `eventTime`. Repeat for any new key the attacker created, and use a pivot (rows: `eventName` and `requestParameters.bucketName`; values: count, minimum and maximum `eventTime`) to summarise what it did.

**Policy (Step 9).** Open `lab08_iam_policy.json` in a text editor: it is short. Copy each statement's `Sid`, `Effect`, `Action` and `Resource` into a table next to the job table and compare them line by line.

## Checkpoint questions

Answer these in the worksheet, in two to four sentences each.

1. Why does impossible-travel analysis use only successful sign-ins, while spray detection uses failures?
2. In Step 4, what does error code 50074 tell you that 50126 does not? Why does that make the row more urgent than the failures around it?
3. The impossible-travel rule ignores pairs within one country. Give one benefit and one risk of that choice for a bank whose staff work in Dubai and Abu Dhabi.
4. Why can you not filter the attacker's CloudTrail activity on `userIdentity.arn` alone? Which field did you use instead, and why is it reliable?
5. The attacker called `GetCallerIdentity` first. Why would an `Allow` or `Deny` for it in the policy make no difference, and why do attackers call it anyway?
6. The attacker stopped a trail, yet the export still shows what happened afterwards. What does that tell you about how the bank collects CloudTrail, and what would you check to be sure no evidence is missing?
7. CloudTrail data events record object reads only when they are switched on. If they had been off for the bucket in Q5, what could you still say about the data, and what could you not say?
8. The policy's `Deny` statement stopped one of the attacker's calls. Would that call have succeeded without the `Deny` statement? Why keep explicit deny statements in a least-privilege policy?

## Deliverable checklist

Submit the **Lab 08 deliverable** (paste text only; no screenshots or file uploads) with:

- The route you used (jq or your own SIEM, or spreadsheet and text editor) and the tool versions.
- Q1–Q5: each answer with the command (or query, or spreadsheet steps) that produced it and its output pasted as text.
- The impossible-travel table for Q3, with your verdict and reason for each flagged pair.
- The attacker's control-plane timeline for Q4, with an ATT&CK v19 technique for each stage, checked on attack.mitre.org.
- Q6: the violating statements, the calls each made possible, and a corrected policy as JSON.
- Q7: five prioritised containment and recovery actions with evidence; Q8: two OWASP LLM risks with a control each.
- Answers to checkpoint questions 1–8.
- Confirmation that you looked up, scanned or contacted none of the addresses, domains, account IDs or keys in the data, and uploaded the files to no online service.
